//go:build linux

package agentid

// Cage gate companion + MCP shim (design §3.1/§3.2, §20.14):
// the gate process owns the MCPWrapper and the gate socket; the
// mcp-shim (forked by pid1-shim) bridges agent stdio JSON-RPC to
// gate-socket frames after an HMAC handshake authenticated by
// cage-bound keys. Supervisor derives keys; the agent never sees
// key material. Post-handshake frames are AES-256-GCM sealed
// under per-connection HKDF session keys (salt=cage_id, info
// cage-session-c2g/g2c; derivation in cage-s2-normative-tables).

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const cageProtocolVersion = 1
const cageFrameMax = 16 << 20

var errCageFrameOversize = errors.New("cage frame oversize")

type cageGateConfig struct {
	SocketPath        string          `json:"socket_path"`
	CageID            string          `json:"cage_id"`
	MandateDigest     string          `json:"mandate_digest"`
	ProtocolVersion   int             `json:"protocol_version"`
	KClientHex        string          `json:"k_client_hex"`
	GateSignKeyHex    string          `json:"gate_sign_key_hex"`
	WrapperConfigPath string          `json:"wrapper_config_path"`
	WorkspacePath     string          `json:"workspace_path"`
	ExecAllow         []CageExecEntry `json:"exec_allow,omitempty"`
}

type cageShimConfig struct {
	SocketPath    string `json:"socket_path"`
	CageID        string `json:"cage_id"`
	MandateDigest string `json:"mandate_digest"`
	GatePubHex    string `json:"gate_pub_hex"`
	KClientHex    string `json:"k_client_hex"`
}

func cageWriteFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload)+1 > cageFrameMax {
		return errCageFrameOversize
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)+1))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.Write([]byte{typ}); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func cageReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > cageFrameMax {
		return 0, nil, errCageFrameOversize
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return buf[0], buf[1:], nil
}

func cageClientProof(kClient []byte, cageID string, nonceC, nonceG, mandateDigest []byte) []byte {
	mac := hmac.New(sha256.New, kClient)
	mac.Write([]byte(cageID))
	mac.Write(nonceC)
	mac.Write(nonceG)
	mac.Write(mandateDigest)
	return mac.Sum(nil)
}

// cageSessionKeys derives per-connection AEAD keys after mutual
// proofs (§3.1 session keys): HKDF-SHA256(IKM = K_client ||
// nonce_c || nonce_g, salt = cage_id, info per direction).
func cageSessionKeys(kClient, nonceC, nonceG []byte, cageID string) (c2s, s2c []byte, err error) {
	ikm := make([]byte, 0, len(kClient)+len(nonceC)+len(nonceG))
	ikm = append(ikm, kClient...)
	ikm = append(ikm, nonceC...)
	ikm = append(ikm, nonceG...)
	c2s, err = hkdf.Key(sha256.New, ikm, []byte(cageID), "cage-session-c2g", 32)
	if err != nil {
		return nil, nil, err
	}
	s2c, err = hkdf.Key(sha256.New, ikm, []byte(cageID), "cage-session-g2c", 32)
	return c2s, s2c, err
}

func cageAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// cageWriteSealed writes one type-0x02 sealed frame:
// payload = nonce(12) || AES-256-GCM ciphertext+tag.
func cageWriteSealed(w io.Writer, gcm cipher.AEAD, plain []byte) error {
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	body := append(nonce, gcm.Seal(nil, nonce, plain, nil)...)
	return cageWriteFrame(w, 0x02, body)
}

func cageOpenSealed(gcm cipher.AEAD, body []byte) ([]byte, error) {
	ns := gcm.NonceSize()
	if len(body) < ns {
		return nil, errCageFrameOversize
	}
	return gcm.Open(nil, body[:ns], body[ns:], nil)
}

func cageExactKeys(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func cageGateProofInput(nonceG, nonceC []byte, cageID string, mandateDigest []byte) []byte {
	h := sha256.New()
	h.Write(nonceG)
	h.Write(nonceC)
	h.Write([]byte(cageID))
	h.Write(mandateDigest)
	return h.Sum(nil)
}

// cageStartGate spawns the gate companion on a SEQPACKET control
// socketpair: writes the JSON config packet, waits for READY
// (15s). Returns the supervisor control end (kept for framed
// control messages incl. SCM_RIGHTS exec-fd registration).
func cageStartGate(binPath string, testMode bool, cfg cageGateConfig, stderr io.Writer) (*os.File, string, *exec.Cmd, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		return nil, "", nil, fmt.Errorf("socketpair: %w", err)
	}
	ctlSrvFd, ctlGateFd := pair[0], pair[1]
	ctlSrv := os.NewFile(uintptr(ctlSrvFd), "cage-control-supervisor")
	ctlGate := os.NewFile(uintptr(ctlGateFd), "cage-control-gate")
	cmd := exec.Command(binPath, cageEntryArgs("__cage-gate", "TestCageGateEntry", testMode)...)
	cmd.ExtraFiles = []*os.File{ctlGate}
	cmd.Stderr = stderr
	gateEnv := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, cageInternalPfx) {
			gateEnv = append(gateEnv, kv)
		}
	}
	cmd.Env = append(gateEnv, "AGENTID_CAGE_GATE=1")
	if err := cmd.Start(); err != nil {
		ctlSrv.Close()
		ctlGate.Close()
		return nil, "", nil, err
	}
	ctlGate.Close()
	cfgLine, _ := json.Marshal(cfg)
	if err := cageControlWritePacket(ctlSrv, append(cfgLine, '\n'), nil); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		ctlSrv.Close()
		return nil, "", nil, fmt.Errorf("gate config write: %w", err)
	}
	readyCh := make(chan error, 1)
	go func() {
		pkt, _, err := cageControlReadPacket(ctlSrv)
		if err != nil {
			readyCh <- err
			return
		}
		if strings.TrimSpace(string(pkt)) != "READY" {
			readyCh <- fmt.Errorf("unexpected gate greeting %q", pkt)
			return
		}
		readyCh <- nil
	}()
	select {
	case err := <-readyCh:
		if err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			ctlSrv.Close()
			return nil, "", nil, fmt.Errorf("gate ready: %w", err)
		}
	case <-time.After(15 * time.Second):
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		ctlSrv.Close()
		return nil, "", nil, fmt.Errorf("gate ready timeout")
	}
	return ctlSrv, cfg.SocketPath, cmd, nil
}

// cageGateMain is the gate companion entry (`__cage-gate`).
// cageGateExecState tracks supervisor control interactions:
// pending exec.spawn results and registered exec-fd conns.
type cageGateExecState struct {
	ctl       *os.File
	priv      ed25519.PrivateKey
	mu        sync.Mutex
	pending   map[uint64]chan map[string]any
	execConns map[string]*os.File // token digest hex -> conn fd
	seq       atomic.Uint64
}

func (st *cageGateExecState) dispatchResult(frame map[string]any) {
	idF, _ := frame["req_id"].(float64)
	st.mu.Lock()
	ch := st.pending[uint64(idF)]
	delete(st.pending, uint64(idF))
	st.mu.Unlock()
	if ch != nil {
		ch <- frame
	}
}

func (st *cageGateExecState) spawnAndWait(dec cageExecDecision, tok cageExecToken, argv []string) map[string]any {
	id := st.seq.Add(1)
	ch := make(chan map[string]any, 1)
	st.mu.Lock()
	if st.pending == nil {
		st.pending = map[uint64]chan map[string]any{}
	}
	st.pending[id] = ch
	st.mu.Unlock()
	frame, _ := json.Marshal(map[string]any{
		"channel": "exec.spawn", "req_id": id, "token": tok,
		"argv": argv, "cwd": dec.Cwd, "env_add": dec.EnvAdd,
		"max_output_bytes": dec.MaxOut,
	})
	if err := cageControlWriteFrame(st.ctl, 0x01, frame, nil); err != nil {
		st.mu.Lock()
		delete(st.pending, id)
		st.mu.Unlock()
		return map[string]any{"error_code": "CG-E109", "exit_code": -1}
	}
	timeout := time.Duration(dec.TimeoutMs)*time.Millisecond + 30*time.Second
	select {
	case res := <-ch:
		return res
	case <-time.After(timeout):
		st.mu.Lock()
		delete(st.pending, id)
		st.mu.Unlock()
		return map[string]any{"error_code": "CG-E305", "exit_code": -1, "timeout": true}
	}
}

func cageGateMain() int {
	ctl := os.NewFile(3, "cage-control")
	pkt, _, err := cageControlReadPacket(ctl)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-gate: read config: %v\n", err)
		return cageInfraExit
	}
	var cfg cageGateConfig
	if err := json.Unmarshal(pkt, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "cage-gate: parse config: %v\n", err)
		return cageInfraExit
	}
	wrapper, err := LoadMCPWrapper(cfg.WrapperConfigPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-gate: load wrapper: %v\n", err)
		return cageInfraExit
	}
	// Mandate anchoring (§3.2): the handshake digest must match the
	// loaded wrapper config's mandate digest when the config
	// carries one (fail-closed CG-E108 at start, not mid-run).
	if wd := wrapper.config.MandateDigest; wd != "" && wd != cfg.MandateDigest {
		fmt.Fprintf(os.Stderr, "cage-gate CG-E108 mandate digest mismatch wrapper=%s handshake=%s\n", wd, cfg.MandateDigest)
		return cageInfraExit
	}
	seed, err := hex.DecodeString(cfg.GateSignKeyHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		fmt.Fprintf(os.Stderr, "cage-gate: bad sign key\n")
		return cageInfraExit
	}
	priv := ed25519.NewKeyFromSeed(seed)
	kClient, err := hex.DecodeString(cfg.KClientHex)
	if err != nil || len(kClient) != 32 {
		fmt.Fprintf(os.Stderr, "cage-gate: bad client key\n")
		return cageInfraExit
	}
	md, err := hex.DecodeString(cfg.MandateDigest)
	if err != nil || len(md) != 32 {
		fmt.Fprintf(os.Stderr, "cage-gate: bad mandate digest\n")
		return cageInfraExit
	}
	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-gate: listen: %v\n", err)
		return cageInfraExit
	}
	defer ln.Close()
	_ = os.Chmod(cfg.SocketPath, 0o600)
	st := &cageGateExecState{ctl: ctl, priv: priv, pending: map[uint64]chan map[string]any{}, execConns: map[string]*os.File{}}
	if err := cageControlWritePacket(ctl, []byte("READY\n"), nil); err != nil {
		return cageInfraExit
	}
	// Bounded connections (agent is the adversary; gate is host
	// TCB): at most 8 concurrent conns, excess closed immediately
	// before any goroutine/buffer allocation.
	connSem := make(chan struct{}, 8)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case connSem <- struct{}{}:
				go func(c net.Conn) {
					defer func() { <-connSem }()
					cageGateServeConn(c, cfg, wrapper, priv, kClient, md, st)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	for {
		pkt, fds, err := cageControlReadPacket(ctl)
		if err != nil {
			return 0
		}
		_, payload, ferr := cageReadFrame(strings.NewReader(string(pkt)))
		if ferr != nil {
			continue
		}
		var frame map[string]any
		if err := json.Unmarshal(payload, &frame); err != nil {
			continue
		}
		switch frame["channel"] {
		case "control.shutdown":
			return 0
		case "exec.result":
			st.dispatchResult(frame)
		case "exec.fd_register":
			// Supervisor passes one end of a socketpair by
			// SCM_RIGHTS; register by token digest and ack.
			if len(fds) == 0 {
				continue
			}
			digest, _ := frame["token_digest"].(string)
			f := os.NewFile(uintptr(fds[0]), "cage-exec-fd")
			st.mu.Lock()
			st.execConns[digest] = f
			st.mu.Unlock()
			go cageGateServeExecFD(st, digest, f, wrapper)
			reqID, _ := frame["req_id"].(float64)
			ack, _ := json.Marshal(map[string]any{"channel": "exec.fd_registered", "req_id": uint64(reqID)})
			_ = cageControlWriteFrame(ctl, 0x01, ack, nil)
		}
	}
}

// cageGateServeExecFD serves one gate_access exec-fd connection:
// line-delimited JSON frames authenticated by fd possession at
// spawn (token-registered), no handshake, no session keys.
func cageGateServeExecFD(st *cageGateExecState, digest string, f *os.File, wrapper *MCPWrapper) {
	defer f.Close()
	defer func() {
		st.mu.Lock()
		delete(st.execConns, digest)
		st.mu.Unlock()
	}()
	r := bufio.NewReader(f)
	for {
		line, err := cageReadLineBounded(r, cageFrameMax)
		if len(line) == 0 && err != nil {
			return
		}
		var frame map[string]any
		if err := json.Unmarshal(line, &frame); err != nil {
			return
		}
		if frame["channel"] != "mcp.forward" {
			return
		}
		rpcMap, _ := frame["rpc"].(map[string]any)
		if rpcMap == nil {
			return
		}
		for _, k := range []string{"principal", "actor", "subject", "system"} {
			delete(rpcMap, k)
		}
		resp := wrapper.HandleRPC(context.Background(), rpcMap)
		out, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": frame["req_id"], "rpc": resp})
		if _, err := f.Write(append(out, '\n')); err != nil {
			return
		}
	}
}

func cageGateServeConn(conn net.Conn, cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, kClient, mandateDigest []byte, st *cageGateExecState) {
	defer conn.Close()
	if uc, ok := conn.(*net.UnixConn); ok {
		if sc, err := uc.SyscallConn(); err == nil {
			var ucred *unix.Ucred
			_ = sc.Control(func(fd uintptr) {
				ucred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			})
			if ucred != nil {
				fmt.Fprintf(os.Stderr, "cage-gate peer pid=%d uid=%d\n", ucred.Pid, ucred.Uid)
			}
		}
	}
	// Handshake deadline: a pre-handshake conn must not pin the
	// gate (agent is the adversary; gate is host TCB).
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fail := func(code, msg string) {
		fmt.Fprintf(os.Stderr, "cage-gate %s %s\n", code, msg)
		errFrame, _ := json.Marshal(map[string]any{"channel": "handshake", "error_code": code, "message": msg})
		_ = cageWriteFrame(conn, 0x01, errFrame)
	}
	// Handshake stage 0: client_hello.
	typ, payload, err := cageReadFrame(conn)
	if err != nil {
		if errors.Is(err, errCageFrameOversize) {
			fail("CG-E201", "oversize handshake frame")
		}
		return
	}
	if typ != 0x01 {
		fail("CG-E202", "handshake frame type")
		return
	}
	var hello map[string]any
	dec := json.NewDecoder(strings.NewReader(string(payload)))
	dec.UseNumber()
	if err := dec.Decode(&hello); err != nil || !cageExactKeys(hello, "channel", "client_hello") {
		fail("CG-E202", "malformed client_hello frame")
		return
	}
	hm, _ := hello["client_hello"].(map[string]any)
	if hm == nil || !cageExactKeys(hm, "cage_id", "mandate_digest", "protocol_version", "nonce_c") {
		fail("CG-E202", "malformed client_hello fields")
		return
	}
	if hm["cage_id"] != cfg.CageID || hm["mandate_digest"] != cfg.MandateDigest {
		fail("CG-E202", "cage_id/mandate_digest mismatch (foreign cage or wrong mandate)")
		return
	}
	pvNum, ok := hm["protocol_version"].(json.Number)
	if !ok {
		fail("CG-E202", "protocol_version mismatch")
		return
	}
	if pvInt, err := pvNum.Int64(); err != nil || pvInt != int64(cfg.ProtocolVersion) {
		fail("CG-E202", "protocol_version mismatch")
		return
	}
	nonceCHex, _ := hm["nonce_c"].(string)
	nonceC, err := hex.DecodeString(nonceCHex)
	if err != nil || len(nonceC) != 16 {
		fail("CG-E202", "bad nonce_c")
		return
	}
	nonceG := make([]byte, 16)
	if _, err := rand.Read(nonceG); err != nil {
		return
	}
	chal, _ := json.Marshal(map[string]any{"channel": "handshake", "gate_challenge": map[string]any{"nonce_g": hex.EncodeToString(nonceG)}})
	if err := cageWriteFrame(conn, 0x01, chal); err != nil {
		return
	}
	// Stage 1: client_proof.
	typ, payload, err = cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		if errors.Is(err, errCageFrameOversize) {
			fail("CG-E201", "oversize proof frame")
		} else {
			fail("CG-E202", "proof frame read/type")
		}
		return
	}
	var proofMsg map[string]any
	if err := json.Unmarshal(payload, &proofMsg); err != nil || !cageExactKeys(proofMsg, "channel", "client_proof") {
		fail("CG-E202", "malformed client_proof frame")
		return
	}
	proofHex, _ := proofMsg["client_proof"].(string)
	proof, err := hex.DecodeString(proofHex)
	if err != nil {
		fail("CG-E202", "bad client_proof encoding")
		return
	}
	expect := cageClientProof(kClient, cfg.CageID, nonceC, nonceG, mandateDigest)
	if !hmac.Equal(proof, expect) {
		fail("CG-E202", "client_proof mismatch")
		return
	}
	sig := ed25519.Sign(priv, cageGateProofInput(nonceG, nonceC, cfg.CageID, mandateDigest))
	gp, _ := json.Marshal(map[string]any{"channel": "handshake", "gate_proof": hex.EncodeToString(sig)})
	if err := cageWriteFrame(conn, 0x01, gp); err != nil {
		return
	}
	// Session keys established; switch to sealed frames.
	c2sKey, s2cKey, err := cageSessionKeys(kClient, nonceC, nonceG, cfg.CageID)
	if err != nil {
		return
	}
	gcmIn, err := cageAEAD(c2sKey)
	if err != nil {
		return
	}
	gcmOut, err := cageAEAD(s2cKey)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	// Stage 2: sealed mcp.forward frames only.
	for {
		typ, body, err := cageReadFrame(conn)
		if err != nil {
			if errors.Is(err, errCageFrameOversize) {
				fmt.Fprintln(os.Stderr, "cage-gate CG-E201 oversize sealed frame")
			}
			return
		}
		if typ != 0x02 {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 plaintext frame after handshake")
			return
		}
		plain, err := cageOpenSealed(gcmIn, body)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 sealed frame authentication failed")
			return
		}
		dec := json.NewDecoder(strings.NewReader(string(plain)))
		dec.UseNumber()
		var frame map[string]any
		if err := dec.Decode(&frame); err != nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed frame")
			return
		}
		if frame["channel"] == "exec.request" {
			cageGateHandleExec(conn, cfg, wrapper, priv, st, frame, gcmOut)
			continue
		}
		if frame["channel"] != "mcp.forward" || !cageExactKeys(frame, "channel", "req_id", "rpc") {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed/unknown forward frame")
			return
		}
		rpcMap, _ := frame["rpc"].(map[string]any)
		if rpcMap == nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 missing rpc object")
			return
		}
		// Identity binding (§3.1): agent-supplied principal/system
		// fields are stripped before HandleRPC sees the request.
		for _, k := range []string{"principal", "actor", "subject", "system"} {
			delete(rpcMap, k)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		resp := wrapper.HandleRPC(ctx, rpcMap)
		cancel()
		out, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": frame["req_id"], "rpc": resp})
		if err := cageWriteSealed(conn, gcmOut, out); err != nil {
			if errors.Is(err, errCageFrameOversize) {
				fmt.Fprintln(os.Stderr, "cage-gate CG-E201 response frame oversize")
			}
			return
		}
	}
}

// cageMCPShimMain is the mcp-shim entry (`__cage-mcp-shim`): bridges
// agent stdio (newline JSON-RPC) to gate-socket mcp.forward frames.
// Lockstep request/response (recorded limitation: pipelining
// clients are serialized, functionally correct).
func cageMCPShimMain() int {
	// Dumpable does not reliably survive exec (measured: environ
	// readable without this); shim holds K_client in memory.
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	cfgR := bufio.NewReader(os.NewFile(3, "cage-shim-config"))
	line, err := cfgR.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: read config: %v\n", err)
		return cageInfraExit
	}
	var cfg cageShimConfig
	if err := json.Unmarshal([]byte(line), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: parse config: %v\n", err)
		return cageInfraExit
	}
	pub, err := hex.DecodeString(cfg.GatePubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad gate pubkey\n")
		return cageInfraExit
	}
	kClient, err := hex.DecodeString(cfg.KClientHex)
	if err != nil || len(kClient) != 32 {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad client key\n")
		return cageInfraExit
	}
	md, err := hex.DecodeString(cfg.MandateDigest)
	if err != nil || len(md) != 32 {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad mandate digest\n")
		return cageInfraExit
	}
	conn, err := net.Dial("unix", cfg.SocketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: dial gate: %v\n", err)
		return cageInfraExit
	}
	defer conn.Close()
	nonceC := make([]byte, 16)
	if _, err := rand.Read(nonceC); err != nil {
		return cageInfraExit
	}
	hello, _ := json.Marshal(map[string]any{"channel": "handshake", "client_hello": map[string]any{
		"cage_id": cfg.CageID, "mandate_digest": cfg.MandateDigest,
		"protocol_version": cageProtocolVersion, "nonce_c": hex.EncodeToString(nonceC),
	}})
	if err := cageWriteFrame(conn, 0x01, hello); err != nil {
		return cageInfraExit
	}
	typ, payload, err := cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: handshake challenge: %v\n", err)
		return cageInfraExit
	}
	var ch map[string]any
	if err := json.Unmarshal(payload, &ch); err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad challenge JSON: %v\n", err)
		return cageInfraExit
	}
	if code, _ := ch["error_code"].(string); code != "" {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: gate handshake refused %s\n", code)
		return cageInfraExit
	}
	if !cageExactKeys(ch, "channel", "gate_challenge") {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: malformed challenge frame")
		return cageInfraExit
	}
	gc, _ := ch["gate_challenge"].(map[string]any)
	if !cageExactKeys(gc, "nonce_g") {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: malformed gate_challenge fields")
		return cageInfraExit
	}
	nonceGHex, _ := gc["nonce_g"].(string)
	nonceG, err := hex.DecodeString(nonceGHex)
	if err != nil || len(nonceG) != 16 {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: bad nonce_g in challenge")
		return cageInfraExit
	}
	proof := cageClientProof(kClient, cfg.CageID, nonceC, nonceG, md)
	pm, _ := json.Marshal(map[string]any{"channel": "handshake", "client_proof": hex.EncodeToString(proof)})
	if err := cageWriteFrame(conn, 0x01, pm); err != nil {
		return cageInfraExit
	}
	typ, payload, err = cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: handshake proof: %v\n", err)
		return cageInfraExit
	}
	var gp map[string]any
	if err := json.Unmarshal(payload, &gp); err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad gate_proof JSON: %v\n", err)
		return cageInfraExit
	}
	if code, _ := gp["error_code"].(string); code != "" {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: gate handshake refused %s\n", code)
		return cageInfraExit
	}
	if !cageExactKeys(gp, "channel", "gate_proof") {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: malformed gate_proof frame")
		return cageInfraExit
	}
	sigHex, _ := gp["gate_proof"].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), cageGateProofInput(nonceG, nonceC, cfg.CageID, md), sig) {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: gate proof verification failed")
		return cageInfraExit
	}
	// Sealed session established.
	c2sKey, s2cKey, err := cageSessionKeys(kClient, nonceC, nonceG, cfg.CageID)
	if err != nil {
		return cageInfraExit
	}
	gcmOut, err := cageAEAD(c2sKey)
	if err != nil {
		return cageInfraExit
	}
	gcmIn, err := cageAEAD(s2cKey)
	if err != nil {
		return cageInfraExit
	}
	// Readiness byte to pid1-shim (fd 4 when present).
	if _, err := os.Stat("/proc/self/fd/4"); err == nil {
		_, _ = os.NewFile(4, "cage-ready").WriteString("R")
	}
	stdin := bufio.NewReader(os.Stdin)
	var reqSeq uint64
	for {
		lineBytes, err := cageReadLineBounded(stdin, cageFrameMax)
		if len(lineBytes) == 0 && err != nil {
			return 0 // agent stdin EOF: clean shim exit
		}
		oversize := len(lineBytes) >= cageFrameMax
		var rpcObj map[string]any
		if jerr := json.Unmarshal(lineBytes, &rpcObj); jerr != nil && !oversize {
			fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad agent JSON: %v\n", jerr)
			return cageInfraExit
		}
		if rpcObj["channel"] == "exec.request" && !oversize {
			// exec.request passthrough: agent-originated gate
			// channel frame (sealed), response written verbatim.
			if _, hasID := rpcObj["req_id"]; !hasID {
				reqSeq++
				rpcObj["req_id"] = reqSeq
			}
			frame, _ := json.Marshal(rpcObj)
			if err := cageWriteSealed(conn, gcmOut, frame); err != nil {
				return cageInfraExit
			}
			typ, body, err := cageReadFrame(conn)
			if err != nil || typ != 0x02 {
				return cageInfraExit
			}
			plain, err := cageOpenSealed(gcmIn, body)
			if err != nil {
				return cageInfraExit
			}
			if _, err := os.Stdout.Write(append(plain, '\n')); err != nil {
				return cageInfraExit
			}
			continue
		}
		reqSeq++
		if oversize {
			// Coded local error instead of killing the bridge
			// (agent line discarded beyond cap by bounded reader).
			errLine, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil,
				"error": map[string]any{"code": -32600, "message": "CG-E201 oversize request"}})
			if _, err := os.Stdout.Write(append(errLine, '\n')); err != nil {
				return cageInfraExit
			}
			continue
		}
		frame, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": reqSeq, "rpc": rpcObj})
		if err := cageWriteSealed(conn, gcmOut, frame); err != nil {
			return cageInfraExit
		}
		typ, body, err := cageReadFrame(conn)
		if err != nil || typ != 0x02 {
			return cageInfraExit
		}
		plain, err := cageOpenSealed(gcmIn, body)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cage-mcp-shim: sealed response authentication failed")
			return cageInfraExit
		}
		var respFrame map[string]any
		if err := json.Unmarshal(plain, &respFrame); err != nil || !cageExactKeys(respFrame, "channel", "req_id", "rpc") {
			fmt.Fprintln(os.Stderr, "cage-mcp-shim: malformed sealed response frame")
			return cageInfraExit
		}
		rpcResp, ok := respFrame["rpc"].(map[string]any)
		if !ok {
			fmt.Fprintln(os.Stderr, "cage-mcp-shim: gate response missing rpc object")
			return cageInfraExit
		}
		outLine, _ := json.Marshal(rpcResp)
		if _, err := os.Stdout.Write(append(outLine, '\n')); err != nil {
			return cageInfraExit
		}
		if err != nil {
			return 0
		}
	}
}

// cageReadLineBounded reads one newline-terminated line up to max
// bytes (discarding beyond, still converging on the newline).
func cageReadLineBounded(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return buf, err
		}
		if b == '\n' {
			return buf, nil
		}
		if len(buf) < max {
			buf = append(buf, b)
		}
	}
}

// cageShimForkMCPShim wires the mcp-shim child into the agent's
// stdio and blocks until its gate handshake completes (CG-E109
// surface on failure). Returns a cleanup closing pid1's copies
// of the agent pipe ends (call after agent Start so EOF
// propagates on agent exit).
func cageShimForkMCPShim(spec cageBootstrapSpec, agentCmd *exec.Cmd) (func(), int, error) {
	keyFd := 4
	if v := os.Getenv(envCageKeyFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			keyFd = n
		}
	}
	kf := os.NewFile(uintptr(keyFd), "cage-key")
	if err := cageVerifySealedMemfd(kf); err != nil {
		kf.Close()
		return nil, -1, fmt.Errorf("key memfd seal verification: %w", err)
	}
	// Inherited memfd shares the supervisor's file offset (at EOF
	// after its write): seek to 0 before reading.
	if _, err := kf.Seek(0, io.SeekStart); err != nil {
		kf.Close()
		return nil, -1, fmt.Errorf("seek key memfd: %w", err)
	}
	kClient := make([]byte, 32)
	if _, err := io.ReadFull(kf, kClient); err != nil {
		kf.Close()
		return nil, -1, fmt.Errorf("read key memfd: %w", err)
	}
	kf.Close()
	shimCfg := cageShimConfig{
		SocketPath:    "/run/agentid/gate.sock",
		CageID:        spec.CageID,
		MandateDigest: spec.MandateDigest,
		GatePubHex:    os.Getenv(envCageGatePub),
		KClientHex:    hex.EncodeToString(kClient),
	}
	cfgLine, _ := json.Marshal(shimCfg)
	cfgLine = append(cfgLine, '\n')
	cfgR, cfgW, err := os.Pipe()
	if err != nil {
		return nil, -1, err
	}
	go func() {
		_, _ = cfgW.Write(cfgLine)
		cfgW.Close()
	}()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, -1, err
	}
	agentOutR, agentOutW, err := os.Pipe() // agent stdout -> shim stdin
	if err != nil {
		return nil, -1, err
	}
	agentInR, agentInW, err := os.Pipe() // shim stdout -> agent stdin
	if err != nil {
		return nil, -1, err
	}
	selfPath, err := os.Executable()
	if err != nil {
		cfgR.Close()
		readyR.Close()
		agentOutR.Close()
		agentOutW.Close()
		agentInR.Close()
		agentInW.Close()
		return nil, -1, err
	}
	testMode := os.Getenv(envCageTestMode) == "1"
	mcpCmd := exec.Command(selfPath, cageEntryArgs("__cage-mcp-shim", "TestCageMCPShimEntry", testMode)...)
	mcpCmd.Stdin = agentOutR
	mcpCmd.Stdout = agentInW
	mcpCmd.Stderr = os.Stderr
	mcpCmd.ExtraFiles = []*os.File{cfgR, readyW}
	mcpCmd.Env = append(os.Environ(), envCageMCPShim+"=1")
	if err := mcpCmd.Start(); err != nil {
		cfgR.Close()
		readyR.Close()
		readyW.Close()
		agentOutR.Close()
		agentOutW.Close()
		agentInR.Close()
		agentInW.Close()
		return nil, -1, fmt.Errorf("mcp-shim spawn: %w", err)
	}
	cfgR.Close()
	readyW.Close()
	agentOutR.Close()
	agentInW.Close()
	readyCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := io.ReadFull(readyR, buf)
		readyCh <- err
	}()
	select {
	case err := <-readyCh:
		if err != nil {
			_ = mcpCmd.Process.Kill()
			_ = mcpCmd.Wait()
			readyR.Close()
			agentInR.Close()
			agentOutW.Close()
			return nil, -1, fmt.Errorf("mcp-shim handshake failed: %w", err)
		}
	case <-time.After(10 * time.Second):
		_ = mcpCmd.Process.Kill()
		_ = mcpCmd.Wait()
		readyR.Close()
		agentInR.Close()
		agentOutW.Close()
		return nil, -1, fmt.Errorf("mcp-shim handshake timeout")
	}
	readyR.Close()
	agentCmd.Stdin = agentInR
	agentCmd.Stdout = agentOutW
	cleanup := func() {
		agentInR.Close()
		agentOutW.Close()
	}
	return cleanup, mcpCmd.Process.Pid, nil
}

// cageSealedKeyMemfd creates the K_client memfd and seals it
// (write/shrink/grow/seal) so no holder can rewrite the key
// between supervisor write and shim read (§20.14 sealed memfd).
func cageSealedKeyMemfd(key []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("cage-client", unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	if _, err := unix.Write(fd, key); err != nil {
		unix.Close(fd)
		return nil, err
	}
	seals := unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("seal key memfd: %w", err)
	}
	return os.NewFile(uintptr(fd), "cage-key"), nil
}

func cageVerifySealedMemfd(f *os.File) error {
	seals, err := unix.FcntlInt(f.Fd(), unix.F_GET_SEALS, 0)
	if err != nil {
		return err
	}
	want := unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_WRITE | unix.F_SEAL_SEAL
	if seals&want != want {
		return fmt.Errorf("key memfd not sealed (seals=0x%x)", seals)
	}
	return nil
}

// --- §3.3 exec tokens (§20.14 canonical encoding) ---------------------------

type cageExecToken struct {
	CageID      string            `json:"cage_id"`
	Binary      string            `json:"binary"`
	Argv        []string          `json:"argv"`
	Cwd         string            `json:"cwd"`
	EnvAdd      map[string]string `json:"env_add"`
	TimeoutMs   uint64            `json:"timeout_ms"`
	GateAccess  bool              `json:"gate_access"`
	EffectClass string            `json:"effect_class"`
	Expiry      int64             `json:"expiry"`
	Nonce       []byte            `json:"nonce"`
	Signature   []byte            `json:"signature"`
}

func cageExecTokenCanonical(t cageExecToken) []byte {
	// env-hash over sorted env_add entries (deviation recorded:
	// over the filtered additions map the gate minted, since the
	// supervisor-built base env is recomputed identically from
	// the same scrub inputs on both sides).
	keys := make([]string, 0, len(t.EnvAdd))
	for k := range t.EnvAdd {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	envHash := sha256.New()
	for _, k := range keys {
		envHash.Write([]byte(k + "=" + t.EnvAdd[k] + "\x00"))
	}
	ga := byte(0)
	if t.GateAccess {
		ga = 1
	}
	var tb [8]byte
	fields := [][]byte{
		[]byte(t.CageID),
		[]byte(t.Binary),
		[]byte(strings.Join(t.Argv, "\x00")),
		[]byte(t.Cwd),
		envHash.Sum(nil),
		func() []byte {
			binary.BigEndian.PutUint64(tb[:], t.TimeoutMs)
			b := make([]byte, 8)
			copy(b, tb[:])
			return b
		}(),
		{ga},
		[]byte(t.EffectClass),
		func() []byte {
			binary.BigEndian.PutUint64(tb[:], uint64(t.Expiry))
			b := make([]byte, 8)
			copy(b, tb[:])
			return b
		}(),
		t.Nonce,
	}
	var out []byte
	for _, f := range fields {
		var lb [4]byte
		binary.BigEndian.PutUint32(lb[:], uint32(len(f)))
		out = append(out, lb[:]...)
		out = append(out, f...)
	}
	return out
}

func cageMintExecToken(priv ed25519.PrivateKey, t cageExecToken) cageExecToken {
	t.Signature = ed25519.Sign(priv, cageExecTokenCanonical(t))
	return t
}

// cageVerifyExecToken checks signature, expiry, and nonce
// freshness; on success the nonce is recorded in seen.
func cageVerifyExecToken(t cageExecToken, pub ed25519.PublicKey, now time.Time, seen map[string]bool) error {
	if !ed25519.Verify(pub, cageExecTokenCanonical(t), t.Signature) {
		return fmt.Errorf("token signature invalid")
	}
	if t.Expiry <= now.Unix() {
		return fmt.Errorf("token expired")
	}
	nonceKey := hex.EncodeToString(t.Nonce)
	if seen[nonceKey] {
		return fmt.Errorf("token nonce replay")
	}
	seen[nonceKey] = true
	return nil
}

// cageResolveExecBinary resolves argv0 against the fixed in-cage
// PATH (agent PATH ignored, §3.3) and canonicalizes covered
// paths to the staged in-cage location.
func cageResolveExecBinary(argv0 string) (string, error) {
	resolved := argv0
	if !filepath.IsAbs(resolved) {
		found := ""
		for _, d := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
			cand := filepath.Join(d, resolved)
			if st, err := os.Stat(cand); err == nil && !st.IsDir() {
				found = cand
				break
			}
		}
		if found == "" {
			return "", fmt.Errorf("binary %q not found on fixed PATH", argv0)
		}
		resolved = found
	}
	if rp, err := filepath.EvalSymlinks(resolved); err == nil {
		resolved = rp
	}
	// NOTE: covered-path canonicalization (staged identity) is
	// cageCanonicalExecBinary's job, applied by callers — this
	// helper returns the plain resolved host path.
	return resolved, nil
}

// --- control channel packets (SEQPACKET + SCM_RIGHTS) -----------------------

// cageControlWritePacket sends one packet (optional fd rights).
func cageControlWritePacket(f *os.File, payload []byte, rights []int) error {
	var oob []byte
	if len(rights) > 0 {
		oob = unix.UnixRights(rights...)
	}
	return unix.Sendmsg(int(f.Fd()), payload, oob, nil, 0)
}

// cageControlWriteFrame sends one framed packet (hdr||type||payload).
func cageControlWriteFrame(f *os.File, typ byte, payload []byte, rights []int) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)+1))
	pkt := append(hdr[:], typ)
	pkt = append(pkt, payload...)
	return cageControlWritePacket(f, pkt, rights)
}

// cageControlReadPacket receives one packet plus any passed fds.
func cageControlReadPacket(f *os.File) ([]byte, []int, error) {
	buf := make([]byte, 4<<20)
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := unix.Recvmsg(int(f.Fd()), buf, oob, 0)
	if err == nil && flags&unix.MSG_TRUNC != 0 {
		return nil, nil, fmt.Errorf("control packet truncated (flags=0x%x)", flags)
	}
	if err != nil {
		return nil, nil, err
	}
	var fds []int
	if oobn > 0 {
		if msgs, err := unix.ParseSocketControlMessage(oob[:oobn]); err == nil {
			for _, m := range msgs {
				if ints, err := unix.ParseUnixRights(&m); err == nil {
					fds = append(fds, ints...)
				}
			}
		}
	}
	return buf[:n], fds, nil
}

// --- exec decision (§3.3) -----------------------------------------------------

type cageExecDecision struct {
	Entry       CageExecEntry
	Binary      string // canonical in-cage resolved path
	TimeoutMs   uint64
	MaxOut      int
	GateAccess  bool
	EffectClass string
	EnvAdd      map[string]string
	Cwd         string // canonical absolute in-cage path
}

func cagePrefixMatch(prefix, argv []string) bool {
	if len(prefix) > len(argv) {
		return false
	}
	for i, p := range prefix {
		if argv[i] != p {
			return false
		}
	}
	return true
}

// cageDecideExec evaluates one exec.request frame. Returns
// (decision, denyCode) — denyCode "" iff allowed.
// cageCanonicalExecBinary maps a resolved host binary path to
// its canonical in-cage identity: covered paths (staged by the
// bootstrap to the shared .cage-agent slot) keep distinct
// identity via a digest suffix so sibling covered binaries do
// not collapse onto one grant.
func cageCanonicalExecBinary(resolved string) string {
	if cagePathCovered(resolved) {
		h := sha256.Sum256([]byte(resolved))
		return "/run/agentid/.cage-agent#" + hex.EncodeToString(h[:])[:8]
	}
	return resolved
}

func cageFrameFloat(frame map[string]any, key string) (float64, bool) {
	switch v := frame[key].(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	}
	return 0, false
}

func cageDecideExec(cfg cageGateConfig, wrapper *MCPWrapper, frame map[string]any) (cageExecDecision, string) {
	var dec cageExecDecision
	argvRaw, _ := frame["argv"].([]any)
	if len(argvRaw) == 0 {
		return dec, "CG-E301"
	}
	argv := make([]string, 0, len(argvRaw))
	for _, a := range argvRaw {
		s, ok := a.(string)
		if !ok {
			return dec, "CG-E301"
		}
		argv = append(argv, s)
	}
	if _, hasCmd := frame["command"]; hasCmd {
		return dec, "CG-E301"
	}
	resolved, err := cageResolveExecBinary(argv[0])
	if err != nil {
		return dec, "CG-E302"
	}
	canonResolved := cageCanonicalExecBinary(resolved)
	// Basename-normalized argv for prefix matching (§20.9).
	normArgv := append([]string{filepath.Base(argv[0])}, argv[1:]...)
	type cand struct {
		e      CageExecEntry
		prefix int
	}
	var cands []cand
	for _, e := range cfg.ExecAllow {
		canon := e.Binary
		if rp, err := filepath.EvalSymlinks(canon); err == nil {
			canon = rp
		}
		canon = cageCanonicalExecBinary(canon)
		// Directory rule: resolved binary inside the entry's
		// directory matches (with basename prefix semantics).
		dirMatch := filepath.Dir(canon) == filepath.Dir(canonResolved) && !strings.Contains(canon, "#")
		if canon != canonResolved && !dirMatch {
			continue
		}
		normPrefix := e.ArgvPrefix
		if len(normPrefix) > 0 {
			normPrefix = append([]string{filepath.Base(normPrefix[0])}, normPrefix[1:]...)
		}
		plen := -1
		if len(normPrefix) == 0 || cagePrefixMatch(normPrefix, normArgv) {
			plen = len(normPrefix)
		}
		if plen >= 0 {
			cands = append(cands, cand{e, plen})
		}
	}
	if len(cands) == 0 {
		return dec, "CG-E302"
	}
	for _, c := range cands {
		for _, deny := range c.e.DenyArgvPrefix {
			nd := deny
			if len(nd) > 0 {
				nd = append([]string{filepath.Base(nd[0])}, nd[1:]...)
			}
			if cagePrefixMatch(nd, normArgv) {
				return dec, "CG-E302"
			}
		}
	}
	// Winner: longest prefix; tie -> smallest timeout (0 = largest).
	effTimeout := func(e CageExecEntry) uint64 {
		if e.TimeoutS <= 0 {
			return 1 << 62
		}
		return uint64(e.TimeoutS) * 1000
	}
	winner := cands[0]
	for _, c := range cands[1:] {
		if c.prefix > winner.prefix || (c.prefix == winner.prefix && effTimeout(c.e) < effTimeout(winner.e)) {
			winner = c
		}
	}
	dec.Entry = winner.e
	dec.Binary = resolved // supervisor resolves identically; token carries canonical below
	dec.EffectClass = winner.e.EffectClass
	if dec.EffectClass == "" || !validEffectClass(dec.EffectClass) {
		return dec, "CG-E302"
	}
	// gate_access GLOBAL deny: any matching candidate explicitly
	// false forces false, independent of prefix length (§20.14).
	dec.GateAccess = winner.e.GateAccess != nil && *winner.e.GateAccess
	for _, c := range cands {
		if c.e.GateAccess != nil && !*c.e.GateAccess {
			dec.GateAccess = false
		}
	}
	// Compound scan unless the winning entry is an interpreter.
	if !winner.e.Interpreter {
		for _, tok := range argv {
			if strings.ContainsAny(tok, ";|&><`$\n") || strings.Contains(tok, "$(") || strings.Contains(tok, "${") {
				return dec, "CG-E301"
			}
		}
	}
	// cwd jail.
	reqCwd, _ := frame["cwd"].(string)
	if reqCwd == "" {
		reqCwd = "."
	}
	if filepath.IsAbs(reqCwd) {
		return dec, "CG-E304"
	}
	joined := filepath.Join(cfg.WorkspacePath, reqCwd)
	if joined != cfg.WorkspacePath && !strings.HasPrefix(joined, cfg.WorkspacePath+"/") {
		return dec, "CG-E304"
	}
	dec.Cwd = joined
	// Timeout: min(req, entry) positive, cap 600s, default entry 30s.
	// Frame numbers arrive as json.Number (UseNumber decode).
	entryMs := effTimeout(winner.e)
	if entryMs >= 1<<62 {
		entryMs = 30000
	}
	timeoutMs := entryMs
	if rv, ok := cageFrameFloat(frame, "timeout_s"); ok && rv > 0 {
		if uint64(rv*1000) < timeoutMs {
			timeoutMs = uint64(rv * 1000)
		}
	}
	if timeoutMs > 600000 {
		timeoutMs = 600000
	}
	dec.TimeoutMs = timeoutMs
	// Output cap: entry (default 1MiB), request may lower; clamp
	// to 2MiB so base64 fits the 4MiB control packet.
	maxOut := winner.e.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 1 << 20
	}
	if rv, ok := cageFrameFloat(frame, "max_output_bytes"); ok && rv > 0 && rv <= 1<<62 && int(rv) < maxOut {
		maxOut = int(rv)
	}
	if maxOut > 2<<20 {
		maxOut = 2 << 20
	}
	dec.MaxOut = maxOut
	// Env additions filtered by entry allowlist + always-deny.
	dec.EnvAdd = map[string]string{}
	if ea, ok := frame["env_add"].(map[string]any); ok {
		allowed := map[string]bool{}
		for _, n := range winner.e.EnvAllow {
			allowed[n] = true
		}
		for k, v := range ea {
			vs, ok := v.(string)
			if ok && allowed[k] && !cageEnvDenied(k) {
				dec.EnvAdd[k] = vs
			}
		}
	}
	// Taint join before (mirror mcp.go outward-effect logic).
	if dec.EffectClass != "" && dec.EffectClass != "read" && !wrapper.shadowActive() {
		key := wrapper.taintPrincipalKey()
		if wrapper.taintTierOutsideClasses(key) {
			return dec, "TN-E002"
		}
		if wrapper.taintUntrusted(key) {
			return dec, "TN-E001"
		}
	}
	dec.Binary = canonResolved
	return dec, ""
}

func cageGateHandleExec(conn net.Conn, cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, st *cageGateExecState, frame map[string]any, gcmOut cipher.AEAD) {
	var dec cageExecDecision
	reply := func(m map[string]any) {
		if dec.Entry.Interpreter {
			m["interpreter"] = true
		}
		m["channel"] = "exec.result"
		if _, ok := m["req_id"]; !ok {
			m["req_id"] = frame["req_id"]
		}
		out, _ := json.Marshal(m)
		_ = cageWriteSealed(conn, gcmOut, out)
	}
	var deny string
	dec, deny = cageDecideExec(cfg, wrapper, frame)
	if deny != "" {
		fmt.Fprintf(os.Stderr, "cage-gate exec deny %s argv=%v\n", deny, frame["argv"])
		reply(map[string]any{"error_code": deny, "exit_code": -1})
		return
	}
	argvRaw, _ := frame["argv"].([]any)
	argv := make([]string, 0, len(argvRaw))
	for _, a := range argvRaw {
		s, _ := a.(string)
		argv = append(argv, s)
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		reply(map[string]any{"error_code": "CG-E109", "exit_code": -1})
		return
	}
	tok := cageMintExecToken(priv, cageExecToken{
		CageID:      cfg.CageID,
		Binary:      dec.Binary,
		Argv:        argv,
		Cwd:         dec.Cwd,
		EnvAdd:      dec.EnvAdd,
		TimeoutMs:   dec.TimeoutMs,
		GateAccess:  dec.GateAccess,
		EffectClass: dec.EffectClass,
		Expiry:      time.Now().Add(2 * time.Minute).Unix(),
		Nonce:       nonce,
	})
	res := st.spawnAndWait(dec, tok, argv)
	if dec.Entry.Interpreter {
		res["interpreter"] = true
	}
	// Taint join after (§3.3 rule 7): executed output (incl.
	// timeout partial output) joins the principal as untrusted.
	// Supervisor-side verify/deny errors do not observe.
	if _, hasErrCode := res["error_code"]; !hasErrCode || res["timeout"] == true {
		wrapper.observeTaint(wrapper.taintPrincipalKey(), ProvenanceUntrusted, "")
	}
	if ec, ok := res["error_code"].(string); ok && ec != "" {
		reply(map[string]any{"error_code": ec, "exit_code": -1,
			"timeout": res["timeout"], "truncated": res["truncated"],
			"stdout_b64": res["stdout_b64"], "stderr_b64": res["stderr_b64"]})
		return
	}
	if res["truncated"] == true {
		reply(map[string]any{"error_code": "CG-E306", "exit_code": res["exit_code"],
			"truncated": true, "timeout": res["timeout"],
			"stdout_b64": res["stdout_b64"], "stderr_b64": res["stderr_b64"]})
		return
	}
	successReply := map[string]any{
		"exit_code": res["exit_code"], "stdout_b64": res["stdout_b64"],
		"stderr_b64": res["stderr_b64"], "truncated": res["truncated"],
		"timeout": res["timeout"],
	}
	if res["interpreter"] == true {
		successReply["interpreter"] = true
	}
	reply(successReply)
}

// cageCapWriter caps captured output (truncation flagged, excess
// discarded like io.Discard writes).
// cageOutBudget is a shared output budget across stdout+stderr
// (max_output_bytes is a TOTAL cap; combined base64 then always
// fits the 4MiB control packet at the 2MiB clamp).
type cageOutBudget struct {
	mu  sync.Mutex
	rem int64
}

type cageCapWriter struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
	budget    *cageOutBudget // nil = per-stream limit only
}

func (w *cageCapWriter) Write(p []byte) (int, error) {
	// Reserve under the shared budget lock BEFORE writing so
	// concurrent stdout/stderr writers cannot both pass the check
	// and overshoot the total cap (S4 review race).
	if w.budget != nil {
		w.budget.mu.Lock()
		defer w.budget.mu.Unlock()
	}
	rem := w.limit - w.buf.Len()
	if w.budget != nil && int64(rem) > w.budget.rem {
		rem = int(w.budget.rem)
	}
	if rem < 0 {
		rem = 0
	}
	if len(p) > rem {
		if rem > 0 {
			w.buf.Write(p[:rem])
		}
		w.truncated = true
		if w.budget != nil {
			w.budget.rem -= int64(rem)
		}
		return len(p), nil
	}
	n, err := w.buf.Write(p)
	if w.budget != nil {
		w.budget.rem -= int64(n)
	}
	return n, err
}

// cageExecDeps anchors the supervisor-side exec spawn handler.
type cageExecDeps struct {
	ctl            *os.File
	pub            ed25519.PublicKey
	workspace      string
	cageID         string
	hostEnv        []string
	envAllow       []string
	limitsOptional bool
	limitsBackend  string
	seenMu         sync.Mutex
	seen           map[string]bool
	nonceLog       *os.File
	ackMu          sync.Mutex
	ackWaiters     map[uint64]chan struct{}
	ackSeq         atomic.Uint64
}

func (d *cageExecDeps) reply(id uint64, result map[string]any) {
	result["channel"] = "exec.result"
	result["req_id"] = id
	b, _ := json.Marshal(result)
	_ = cageControlWriteFrame(d.ctl, 0x01, b, nil)
}

func (d *cageExecDeps) handleSpawn(frame map[string]any) {
	idF, _ := frame["req_id"].(float64)
	id := uint64(idF)
	replyErr := func(code, msg string) {
		d.reply(id, map[string]any{"error_code": code, "exit_code": -1, "message": msg})
	}
	tokRaw, _ := json.Marshal(frame["token"])
	var tok cageExecToken
	if err := json.Unmarshal(tokRaw, &tok); err != nil {
		replyErr("CG-E302", "bad exec token")
		return
	}
	argv := []string{}
	if arr, ok := frame["argv"].([]any); ok {
		for _, a := range arr {
			if s, ok := a.(string); ok {
				argv = append(argv, s)
			}
		}
	}
	envAdd := map[string]string{}
	if ea, ok := frame["env_add"].(map[string]any); ok {
		for k, v := range ea {
			if s, ok := v.(string); ok {
				envAdd[k] = s
			}
		}
	}
	tok.EnvAdd = envAdd
	d.seenMu.Lock()
	verr := cageVerifyExecToken(tok, d.pub, time.Now(), d.seen)
	d.seenMu.Unlock()
	if verr != nil {
		replyErr("CG-E302", verr.Error())
		return
	}
	// Nonce append+fsync BEFORE spawn ack (§20.14 replay store);
	// any log error refuses fail-closed (no spawn).
	if d.nonceLog != nil {
		if _, err := d.nonceLog.WriteString("nonce=" + hex.EncodeToString(tok.Nonce) + " cage=" + tok.CageID + "\n"); err != nil {
			replyErr("CG-E108", "nonce log write: "+err.Error())
			return
		}
		if err := d.nonceLog.Sync(); err != nil {
			replyErr("CG-E108", "nonce log sync: "+err.Error())
			return
		}
	}
	if len(tok.Argv) == 0 || len(argv) == 0 {
		replyErr("CG-E302", "empty argv")
		return
	}
	if tok.CageID != d.cageID {
		replyErr("CG-E302", "token cage mismatch")
		return
	}
	resolved, err := cageResolveExecBinary(tok.Argv[0])
	if err != nil || cageCanonicalExecBinary(resolved) != tok.Binary {
		replyErr("CG-E302", "binary resolution mismatch")
		return
	}
	argv = tok.Argv
	var execChild *os.File
	cleanupChild := func() {}
	if tok.GateAccess {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if err != nil {
			replyErr("CG-E109", "exec fd socketpair: "+err.Error())
			return
		}
		childEnd := os.NewFile(uintptr(pair[1]), "cage-exec-child")
		gateEndFd := pair[0]
		cleanupChild = func() { childEnd.Close() }
		ackID := d.ackSeq.Add(1)
		ackCh := make(chan struct{}, 1)
		d.ackMu.Lock()
		d.ackWaiters[ackID] = ackCh
		d.ackMu.Unlock()
		sum := sha256.Sum256(tok.Signature)
		fr, _ := json.Marshal(map[string]any{"channel": "exec.fd_register", "req_id": ackID, "token_digest": hex.EncodeToString(sum[:])})
		werr := cageControlWriteFrame(d.ctl, 0x01, fr, []int{gateEndFd})
		if werr != nil {
			d.ackMu.Lock()
			delete(d.ackWaiters, ackID)
			d.ackMu.Unlock()
		}
		unix.Close(gateEndFd) // gate holds its dup via SCM_RIGHTS
		if werr != nil {
			replyErr("CG-E109", "exec fd register send: "+werr.Error())
			cleanupChild()
			return
		}
		select {
		case <-ackCh:
		case <-time.After(10 * time.Second):
			d.ackMu.Lock()
			delete(d.ackWaiters, ackID)
			d.ackMu.Unlock()
			replyErr("CG-E109", "exec fd register ack timeout")
			cleanupChild()
			return
		}
		execChild = childEnd
	}
	defer cleanupChild()
	maxOut := 1 << 20
	if fv, ok := frame["max_output_bytes"].(float64); ok && fv > 0 {
		maxOut = int(fv)
	}
	budget := &cageOutBudget{rem: int64(maxOut)}
	outW := &cageCapWriter{limit: maxOut, budget: budget}
	errW := &cageCapWriter{limit: maxOut, budget: budget}
	envLines := append([]string{}, d.hostEnv...)
	allowNames := append([]string{}, d.envAllow...)
	for k, v := range envAdd {
		envLines = append(envLines, k+"="+v)
		allowNames = append(allowNames, k)
	}
	sub := CageSpec{
		Workspace:      d.workspace,
		Cwd:            tok.Cwd,
		AgentArgv:      argv,
		HostEnv:        envLines,
		EnvAllow:       allowNames,
		LimitsOptional: true,
		// Exec sub-cages always use the direct r3 rung: the
		// systemd-run wrapper would pollute captured stderr
		// with scope noise and starve the output budget.
		LimitsBackend:   "r3",
		suppressRunLine: true,
		Stdin:           strings.NewReader(""),
		Stdout:          outW,
		Stderr:          errW,
		execFdFile:      execChild,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(tok.TimeoutMs)*time.Millisecond)
	defer cancel()
	code, rerr := runCageImpl(ctx, sub)
	res := map[string]any{
		"exit_code":  code,
		"stdout_b64": base64.StdEncoding.EncodeToString(outW.buf.Bytes()),
		"stderr_b64": base64.StdEncoding.EncodeToString(errW.buf.Bytes()),
		"truncated":  outW.truncated || errW.truncated,
		"timeout":    false,
		"error_code": "",
	}
	if ctx.Err() != nil {
		res["timeout"] = true
		res["error_code"] = "CG-E305"
		res["exit_code"] = -1
	} else if rerr != nil {
		var ce *CageError
		if errors.As(rerr, &ce) {
			res["error_code"] = ce.Code
		} else {
			res["error_code"] = "CG-E108"
		}
		res["exit_code"] = -1
	}
	if res["error_code"] == "" {
		delete(res, "error_code")
	}
	d.reply(id, res)
}
