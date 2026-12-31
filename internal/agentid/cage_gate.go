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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"net/url"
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
	ReceiptsPath      string            `json:"receipts_path,omitempty"`
	SupervisorLogPath string            `json:"supervisor_log_path,omitempty"`
	SocketPath        string            `json:"socket_path"`
	CageID            string            `json:"cage_id"`
	MandateDigest     string            `json:"mandate_digest"`
	ProtocolVersion   int               `json:"protocol_version"`
	KClientHex        string            `json:"k_client_hex"`
	GateSignKeyHex    string            `json:"gate_sign_key_hex"`
	WrapperConfigPath string            `json:"wrapper_config_path"`
	WorkspacePath     string            `json:"workspace_path"`
	ExecAllow         []CageExecEntry   `json:"exec_allow,omitempty"`
	ResolverAddr      string            `json:"resolver_addr,omitempty"`
	SupervisorDigest  string            `json:"supervisor_digest,omitempty"`
	AllowAnyPeer      bool              `json:"allow_any_peer,omitempty"`
	CAPath            string            `json:"ca_path,omitempty"`
	Egress            []CageEgressEntry `json:"egress,omitempty"`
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

// Inner sealed-payload types (inside the AEAD envelope):
// 0x01 JSON control, 0x02 DATA (streamID||bytes),
// 0x03 RST (streamID), 0x04 FIN (streamID).
const (
	cageInnerJSON = 0x01
	cageInnerData = 0x02
	cageInnerRST  = 0x03
	cageInnerFIN  = 0x04
)

func cageWriteSealedFrame(w io.Writer, gcm cipher.AEAD, innerType byte, streamID uint64, body []byte) error {
	var plain []byte
	plain = append(plain, innerType)
	if innerType != cageInnerJSON {
		var idb [8]byte
		binary.BigEndian.PutUint64(idb[:], streamID)
		plain = append(plain, idb[:]...)
	}
	plain = append(plain, body...)
	return cageWriteSealed(w, gcm, plain)
}

func cageParseInner(plain []byte) (innerType byte, streamID uint64, body []byte, err error) {
	if len(plain) == 0 {
		return 0, 0, nil, fmt.Errorf("empty sealed payload")
	}
	innerType = plain[0]
	if innerType == cageInnerJSON {
		return innerType, 0, plain[1:], nil
	}
	if len(plain) < 9 {
		return 0, 0, nil, fmt.Errorf("short stream frame")
	}
	streamID = binary.BigEndian.Uint64(plain[1:9])
	return innerType, streamID, plain[9:], nil
}

// cageGateClientConnect dials the gate socket and runs the client
// half of the handshake (shared by mcp-shim and egress-shim).
func cageGateClientConnect(cfg cageShimConfig) (net.Conn, cipher.AEAD, cipher.AEAD, error) {
	pub, err := hex.DecodeString(cfg.GatePubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, nil, nil, fmt.Errorf("bad gate pubkey")
	}
	kClient, err := hex.DecodeString(cfg.KClientHex)
	if err != nil || len(kClient) != 32 {
		return nil, nil, nil, fmt.Errorf("bad client key")
	}
	md, err := hex.DecodeString(cfg.MandateDigest)
	if err != nil || len(md) != 32 {
		return nil, nil, nil, fmt.Errorf("bad mandate digest")
	}
	conn, err := net.Dial("unix", cfg.SocketPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial gate: %w", err)
	}
	fail := func(err error) (net.Conn, cipher.AEAD, cipher.AEAD, error) {
		conn.Close()
		return nil, nil, nil, err
	}
	nonceC := make([]byte, 16)
	if _, err := rand.Read(nonceC); err != nil {
		return fail(err)
	}
	hello, _ := json.Marshal(map[string]any{"channel": "handshake", "client_hello": map[string]any{
		"cage_id": cfg.CageID, "mandate_digest": cfg.MandateDigest,
		"protocol_version": cageProtocolVersion, "nonce_c": hex.EncodeToString(nonceC),
	}})
	if err := cageWriteFrame(conn, 0x01, hello); err != nil {
		return fail(err)
	}
	typ, payload, err := cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		return fail(fmt.Errorf("handshake challenge: %v", err))
	}
	var ch map[string]any
	if err := json.Unmarshal(payload, &ch); err != nil {
		return fail(fmt.Errorf("bad challenge JSON: %v", err))
	}
	if code, _ := ch["error_code"].(string); code != "" {
		return fail(fmt.Errorf("gate handshake refused %s", code))
	}
	if !cageExactKeys(ch, "channel", "gate_challenge") {
		return fail(fmt.Errorf("malformed challenge frame"))
	}
	gc, _ := ch["gate_challenge"].(map[string]any)
	if !cageExactKeys(gc, "nonce_g") {
		return fail(fmt.Errorf("malformed gate_challenge fields"))
	}
	nonceGHex, _ := gc["nonce_g"].(string)
	nonceG, err := hex.DecodeString(nonceGHex)
	if err != nil || len(nonceG) != 16 {
		return fail(fmt.Errorf("bad nonce_g in challenge"))
	}
	proof := cageClientProof(kClient, cfg.CageID, nonceC, nonceG, md)
	pm, _ := json.Marshal(map[string]any{"channel": "handshake", "client_proof": hex.EncodeToString(proof)})
	if err := cageWriteFrame(conn, 0x01, pm); err != nil {
		return fail(err)
	}
	typ, payload, err = cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		return fail(fmt.Errorf("handshake proof: %v", err))
	}
	var gp map[string]any
	if err := json.Unmarshal(payload, &gp); err != nil {
		return fail(fmt.Errorf("bad gate_proof JSON: %v", err))
	}
	if code, _ := gp["error_code"].(string); code != "" {
		return fail(fmt.Errorf("gate handshake refused %s", code))
	}
	if !cageExactKeys(gp, "channel", "gate_proof") {
		return fail(fmt.Errorf("malformed gate_proof frame"))
	}
	sigHex, _ := gp["gate_proof"].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), cageGateProofInput(nonceG, nonceC, cfg.CageID, md), sig) {
		return fail(fmt.Errorf("gate proof verification failed"))
	}
	c2sKey, s2cKey, err := cageSessionKeys(kClient, nonceC, nonceG, cfg.CageID)
	if err != nil {
		return fail(err)
	}
	gcmOut, err := cageAEAD(c2sKey)
	if err != nil {
		return fail(err)
	}
	gcmIn, err := cageAEAD(s2cKey)
	if err != nil {
		return fail(err)
	}
	return conn, gcmIn, gcmOut, nil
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
	receipts   *cageGateReceipts
	supLogPath string
	anchorOnce sync.Once
	ctl        *os.File
	priv       ed25519.PrivateKey
	mu         sync.Mutex
	pending    map[uint64]chan map[string]any
	execConns  map[string]*os.File // token digest hex -> conn fd
	seq        atomic.Uint64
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
	if cfg.SupervisorDigest == "" {
		_ = cageControlWritePacket(ctl, []byte("CG-E106 supervisor digest missing\n"), nil)
		fmt.Fprintln(os.Stderr, "cage-gate CG-E106 supervisor digest missing (fail-closed)")
		return cageInfraExit
	}
	{
		selfPath, serr := os.Executable()
		if serr != nil {
			fmt.Fprintf(os.Stderr, "cage-gate CG-E106 supervisor digest check: %v\n", serr)
			return cageInfraExit
		}
		sb, serr := os.ReadFile(selfPath)
		if serr != nil {
			fmt.Fprintf(os.Stderr, "cage-gate CG-E106 supervisor digest read: %v\n", serr)
			return cageInfraExit
		}
		sum := sha256.Sum256(sb)
		if hex.EncodeToString(sum[:]) != cfg.SupervisorDigest {
			_ = cageControlWritePacket(ctl, []byte("CG-E106 binary digest pair mismatch\n"), nil)
			fmt.Fprintln(os.Stderr, "cage-gate CG-E106 binary digest pair mismatch")
			return cageInfraExit
		}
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
	var ca *cageGateCA
	if cfg.CAPath != "" {
		var err error
		ca, err = cageNewGateCA(cfg.CAPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cage-gate: CA generate: %v\n", err)
			return cageInfraExit
		}
	}
	defer ln.Close()
	_ = os.Chmod(cfg.SocketPath, 0o600)
	var receipts *cageGateReceipts
	if cfg.ReceiptsPath != "" {
		rf, rerr := os.OpenFile(cfg.ReceiptsPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if rerr != nil {
			fmt.Fprintf(os.Stderr, "cage-gate: receipts open: %v\n", rerr)
			return cageInfraExit
		}
		defer rf.Close()
		receipts = &cageGateReceipts{f: rf, priv: priv}
	}
	st := &cageGateExecState{ctl: ctl, priv: priv, pending: map[uint64]chan map[string]any{}, execConns: map[string]*os.File{}, receipts: receipts, supLogPath: cfg.SupervisorLogPath}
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
					defer func() {
						if r := recover(); r != nil {
							fmt.Fprintf(os.Stderr, "cage-gate CG-E402 conn handler panic recovered: %v\n", r)
						}
					}()
					cageGateServeConn(c, cfg, wrapper, priv, kClient, md, st, ca)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	for {
		pkt, fds, err := cageControlReadPacket(ctl)
		if err != nil {
			receipts.append("cage.session_end", map[string]any{"cause": "control_eof"})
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
			receipts.append("cage.session_end", map[string]any{"cause": "gate_shutdown"})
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
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "cage-gate CG-E402 execfd handler panic recovered: %v\n", r)
		}
	}()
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

// cagePeerIsShim reports whether host pid's cmdline identifies a
// cage shim process (mcp-shim or egress-shim, production or test
// entry form). CG-E203 enforcement (§20.15 pid-set): only shim
// pids may open gate-socket conns; the agent itself never dials
// (its road is stdio/fd plumbing), so any other peer is refused
// before the hello is even read.
func cagePeerIsShim(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return false
	}
	s := string(b)
	for _, marker := range []string{"__cage-mcp-shim", "__cage-egress-shim", "TestCageMCPShimEntry", "TestCageEgressShimEntry"} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func cageGateServeConn(conn net.Conn, cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, kClient, mandateDigest []byte, st *cageGateExecState, ca *cageGateCA) {
	defer conn.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "cage-gate CG-E402 handler panic recovered: %v\n", r)
		}
	}()
	if uc, ok := conn.(*net.UnixConn); ok {
		if sc, err := uc.SyscallConn(); err == nil {
			var ucred *unix.Ucred
			_ = sc.Control(func(fd uintptr) {
				ucred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			})
			peerPid := int32(0)
			if ucred != nil {
				peerPid = ucred.Pid
				fmt.Fprintf(os.Stderr, "cage-gate peer pid=%d uid=%d\n", ucred.Pid, ucred.Uid)
			}
			if !cfg.AllowAnyPeer && !(peerPid > 0 && cagePeerIsShim(int(peerPid))) {
				fmt.Fprintf(os.Stderr, "cage-gate CG-E203 unexpected peer pid=%d\n", peerPid)
				st.receipts.append("http.decision", map[string]any{"outcome": "deny", "code": "CG-E203", "cause": "unexpected_peer"})
				return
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
	// Anchoring (§20.15): first handshaked conn countersigns the
	// supervisor log's cage.start entry into the gate chain.
	st.anchorOnce.Do(func() {
		head := cageAnchorLogHead(st.supLogPath)
		st.receipts.append("cage.start", map[string]any{"log_head": head})
	})
	defer func() {
		st.receipts.append("cage.session_end", map[string]any{"cause": "agent_eof"})
	}()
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
	// Stage 2: sealed inner frames (JSON control + stream DATA/FIN/RST).
	var wmu sync.Mutex
	writeSealed := func(innerType byte, streamID uint64, body []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return cageWriteSealedFrame(conn, gcmOut, innerType, streamID, body)
	}
	writeJSON := func(payload []byte) error { return writeSealed(cageInnerJSON, 0, payload) }
	streams := map[uint64]*cageGateStream{}
	var streamsMu sync.Mutex
	var streamSeq atomic.Uint64
	defer func() {
		streamsMu.Lock()
		for _, s := range streams {
			s.closeUp()
		}
		streamsMu.Unlock()
	}()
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
		innerType, streamID, payload, perr := cageParseInner(plain)
		if perr != nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed inner frame")
			return
		}
		switch innerType {
		case cageInnerData:
			streamsMu.Lock()
			s := streams[streamID]
			streamsMu.Unlock()
			if s == nil {
				continue
			}
			select {
			case s.in <- payload:
			case <-s.fin:
			}
			continue
		case cageInnerFIN:
			streamsMu.Lock()
			s := streams[streamID]
			streamsMu.Unlock()
			if s != nil {
				s.closeIn()
			}
			continue
		case cageInnerRST:
			streamsMu.Lock()
			s := streams[streamID]
			streamsMu.Unlock()
			if s != nil {
				s.closeUp()
			}
			continue
		case cageInnerJSON:
		default:
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 unknown inner type")
			return
		}
		dec := json.NewDecoder(strings.NewReader(string(payload)))
		dec.UseNumber()
		var frame map[string]any
		if err := dec.Decode(&frame); err != nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed frame")
			return
		}
		switch frame["channel"] {
		case "exec.request":
			cageGateHandleExec(cfg, wrapper, priv, st, frame, writeJSON)
			continue
		case "http.request":
			go func() {
				defer func() {
					if r := recover(); r != nil {
						fmt.Fprintf(os.Stderr, "cage-gate CG-E402 http handler panic recovered: %v\n", r)
					}
				}()
				cageGateHandleHTTPRequest(cfg, wrapper, priv, st, frame, writeJSON)
			}()
			continue
		case "http.connect":
			go func() {
				defer func() {
					if r := recover(); r != nil {
						fmt.Fprintf(os.Stderr, "cage-gate CG-E402 connect handler panic recovered: %v\n", r)
					}
				}()
				cageGateHandleConnect(cfg, wrapper, priv, st, frame, &streams, &streamsMu, &streamSeq, writeJSON, writeSealed, ca)
			}()
			continue
		case "mcp.forward":
			if !cageExactKeys(frame, "channel", "req_id", "rpc") {
				fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed forward frame")
				return
			}
		default:
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 unknown channel")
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
		if err := writeJSON(out); err != nil {
			if errors.Is(err, errCageFrameOversize) {
				fmt.Fprintln(os.Stderr, "cage-gate CG-E201 response frame oversize")
			}
			return
		}
	}
}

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
	conn, gcmIn, gcmOut, err := cageGateClientConnect(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-mcp-shim: %v\n", err)
		return cageInfraExit
	}
	defer conn.Close()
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
		isExec := rpcObj["channel"] == "exec.request"
		var frame []byte
		if isExec {
			if _, hasID := rpcObj["req_id"]; !hasID {
				rpcObj["req_id"] = reqSeq
			}
			frame, _ = json.Marshal(rpcObj)
		} else {
			frame, _ = json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": reqSeq, "rpc": rpcObj})
		}
		if err := cageWriteSealedFrame(conn, gcmOut, cageInnerJSON, 0, frame); err != nil {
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
		innerType, _, payload, err := cageParseInner(plain)
		if err != nil || innerType != cageInnerJSON {
			return cageInfraExit
		}
		var respFrame map[string]any
		if err := json.Unmarshal(payload, &respFrame); err != nil {
			return cageInfraExit
		}
		if respFrame["channel"] == "exec.result" {
			// Exec results pass through verbatim.
			if _, err := os.Stdout.Write(append(payload, '\n')); err != nil {
				return cageInfraExit
			}
			continue
		}
		if !cageExactKeys(respFrame, "channel", "req_id", "rpc") {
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
func cageShimForkMCPShim(spec cageBootstrapSpec, agentCmd *exec.Cmd) (func(), int, int, string, error) {
	keyFd := 4
	if v := os.Getenv(envCageKeyFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			keyFd = n
		}
	}
	kf := os.NewFile(uintptr(keyFd), "cage-key")
	if err := cageVerifySealedMemfd(kf); err != nil {
		kf.Close()
		return nil, -1, -1, "", fmt.Errorf("key memfd seal verification: %w", err)
	}
	// Inherited memfd shares the supervisor's file offset (at EOF
	// after its write): seek to 0 before reading.
	if _, err := kf.Seek(0, io.SeekStart); err != nil {
		kf.Close()
		return nil, -1, -1, "", fmt.Errorf("seek key memfd: %w", err)
	}
	kClient := make([]byte, 32)
	if _, err := io.ReadFull(kf, kClient); err != nil {
		kf.Close()
		return nil, -1, -1, "", fmt.Errorf("read key memfd: %w", err)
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
		return nil, -1, -1, "", err
	}
	go func() {
		_, _ = cfgW.Write(cfgLine)
		cfgW.Close()
	}()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, -1, -1, "", err
	}
	agentOutR, agentOutW, err := os.Pipe() // agent stdout -> shim stdin
	if err != nil {
		return nil, -1, -1, "", err
	}
	agentInR, agentInW, err := os.Pipe() // shim stdout -> agent stdin
	if err != nil {
		return nil, -1, -1, "", err
	}
	selfPath, err := os.Executable()
	if err != nil {
		cfgR.Close()
		readyR.Close()
		agentOutR.Close()
		agentOutW.Close()
		agentInR.Close()
		agentInW.Close()
		return nil, -1, -1, "", err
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
		return nil, -1, -1, "", fmt.Errorf("mcp-shim spawn: %w", err)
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
			return nil, -1, -1, "", fmt.Errorf("mcp-shim handshake failed: %w", err)
		}
	case <-time.After(10 * time.Second):
		_ = mcpCmd.Process.Kill()
		_ = mcpCmd.Wait()
		readyR.Close()
		agentInR.Close()
		agentOutW.Close()
		return nil, -1, -1, "", fmt.Errorf("mcp-shim handshake timeout")
	}
	readyR.Close()
	agentCmd.Stdin = agentInR
	agentCmd.Stdout = agentOutW
	cleanup := func() {
		agentInR.Close()
		agentOutW.Close()
	}
	// Egress-shim (gate mode): loopback proxy listener forked
	// alongside mcp-shim; port reported on its ready pipe.
	egressPid := -1
	proxyURL := ""
	if spec.GateSockPath != "" {
		cfg2Line, _ := json.Marshal(shimCfg)
		cfg2Line = append(cfg2Line, '\n')
		cfg2R, cfg2W, err := os.Pipe()
		if err != nil {
			return nil, -1, -1, "", err
		}
		go func() {
			_, _ = cfg2W.Write(cfg2Line)
			cfg2W.Close()
		}()
		ready2R, ready2W, err := os.Pipe()
		if err != nil {
			return nil, -1, -1, "", err
		}
		egressCmd := exec.Command(selfPath, cageEntryArgs("__cage-egress-shim", "TestCageEgressShimEntry", testMode)...)
		egressCmd.Stderr = os.Stderr
		egressCmd.ExtraFiles = []*os.File{cfg2R, ready2W}
		egressCmd.Env = append(os.Environ(), envCageEgressShim+"=1")
		if err := egressCmd.Start(); err != nil {
			cfg2R.Close()
			readyR2Close(ready2R, ready2W)
			return nil, -1, -1, "", fmt.Errorf("egress-shim spawn: %w", err)
		}
		cfg2R.Close()
		ready2W.Close()
		type portRes struct {
			port int
			err  error
		}
		portCh := make(chan portRes, 1)
		go func() {
			line, err := bufio.NewReader(ready2R).ReadString('\n')
			if err != nil {
				portCh <- portRes{0, err}
				return
			}
			var p int
			_, serr := fmt.Sscanf(line, "PORT %d", &p)
			portCh <- portRes{p, serr}
		}()
		select {
		case pr := <-portCh:
			if pr.err != nil || pr.port == 0 {
				_ = egressCmd.Process.Kill()
				_ = egressCmd.Wait()
				return nil, -1, -1, "", fmt.Errorf("egress-shim ready: %v", pr.err)
			}
			proxyURL = fmt.Sprintf("http://127.0.0.1:%d", pr.port)
		case <-time.After(10 * time.Second):
			_ = egressCmd.Process.Kill()
			_ = egressCmd.Wait()
			return nil, -1, -1, "", fmt.Errorf("egress-shim ready timeout")
		}
		ready2R.Close()
		egressPid = egressCmd.Process.Pid
	}
	return cleanup, mcpCmd.Process.Pid, egressPid, proxyURL, nil
}

func readyR2Close(a, b *os.File) {
	a.Close()
	b.Close()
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
	if msg := cageKillSwitchHit(wrapper); msg != "" {
		return dec, "LC-E006"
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

func cageGateHandleExec(cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, st *cageGateExecState, frame map[string]any, writeJSON func([]byte) error) {
	var dec cageExecDecision
	reply := func(m map[string]any) {
		if dec.Entry.Interpreter {
			m["interpreter"] = true
		}
		{
			ec, _ := m["error_code"].(string)
			outcome := "allow"
			if ec != "" && ec != "CG-E306" {
				outcome = "deny"
			}
			if ec == "" {
				ec = "-"
			}
			effect := dec.EffectClass
			if effect == "" {
				effect = "exec"
			}
			st.receipts.append("exec.decision", map[string]any{"outcome": outcome, "code": ec, "effect": effect})
		}
		ec, _ := m["error_code"].(string)
		outcome := "allow"
		if ec != "" && ec != "CG-E306" {
			outcome = "deny"
		}
		if ec == "" {
			ec = "-"
		}
		fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=exec.decision outcome=%s code=%s\n", outcome, ec)
		m["channel"] = "exec.result"
		if _, ok := m["req_id"]; !ok {
			m["req_id"] = frame["req_id"]
		}
		out, _ := json.Marshal(m)
		_ = writeJSON(out)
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
	receiptDir     string
	limitsOptional bool
	limitsBackend  string
	seenMu         sync.Mutex
	seen           map[string]bool
	supLog         *cageSupLog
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
	// Nonce append+fsync BEFORE spawn ack (§20.14 replay store,
	// now the unified supervisor.log chain); log error refuses.
	if d.supLog != nil {
		if err := d.supLog.append("exec.nonce", map[string]any{"nonce": hex.EncodeToString(tok.Nonce), "cage": tok.CageID}); err != nil {
			replyErr("CG-E108", "nonce log: "+err.Error())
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
		ReceiptDir:     d.receiptDir,
		Workspace:      d.workspace,
		Cwd:            tok.Cwd,
		AgentArgv:      argv,
		HostEnv:        envLines,
		EnvAllow:       allowNames,
		LimitsOptional: d.limitsOptional,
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

// --- §3.4 egress: CA, SNI peek, pinned resolve -------------------------------

type cageGateCA struct {
	cert   *x509.Certificate
	key    *ecdsa.PrivateKey
	mu     sync.Mutex
	leaves map[string]tls.Certificate
}

func cageNewGateCA(path string) (*cageGateCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial := make([]byte, 16)
	_, _ = rand.Read(serial)
	tmpl := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: "agentid-cage-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if path != "" {
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
			return nil, err
		}
	}
	return &cageGateCA{cert: cert, key: key, leaves: map[string]tls.Certificate{}}, nil
}

func (ca *cageGateCA) leaf(host string) (tls.Certificate, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if c, ok := ca.leaves[host]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial := make([]byte, 16)
	_, _ = rand.Read(serial)
	tmpl := &x509.Certificate{
		SerialNumber: new(big.Int).SetBytes(serial),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	c := tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
	ca.leaves[host] = c
	return c, nil
}

// cageParseClientHelloSNI extracts SNI from the first TLS record
// in buf. complete=false means more bytes are needed (fragment -ed
// hello); ech reports an ECH extension (0xfe0d) presence.
func cageParseClientHelloSNI(buf []byte) (sni string, ech bool, complete bool, err error) {
	if len(buf) < 5 {
		return "", false, false, nil
	}
	if buf[0] != 0x16 {
		return "", false, true, fmt.Errorf("not a TLS record")
	}
	reclen := int(binary.BigEndian.Uint16(buf[3:5]))
	if len(buf) < 5+reclen {
		return "", false, false, nil
	}
	rec := buf[5 : 5+reclen]
	// Handshake: type(1) len(3) version(2) random(32) sid...
	if len(rec) < 4+2+32+1 {
		return "", false, true, fmt.Errorf("short ClientHello")
	}
	if rec[0] != 0x01 {
		return "", false, true, fmt.Errorf("not ClientHello")
	}
	hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
	if hsLen+4 > len(rec) {
		return "", false, false, nil
	}
	p := rec[4:]
	p = p[2+32:] // version + random
	if len(p) < 1 {
		return "", false, true, fmt.Errorf("short session id")
	}
	sidLen := int(p[0])
	if len(p) < 1+sidLen {
		return "", false, true, fmt.Errorf("session id overruns hello")
	}
	p = p[1+sidLen:]
	if len(p) < 2 {
		return "", false, true, fmt.Errorf("short cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if len(p) < csLen+1 {
		return "", false, true, fmt.Errorf("short cipher suites body")
	}
	p = p[csLen:]
	if len(p) < 1 {
		return "", false, true, fmt.Errorf("short compression methods")
	}
	compLen := int(p[0])
	if len(p) < 1+compLen {
		return "", false, true, fmt.Errorf("compression methods overrun hello")
	}
	p = p[1+compLen:] // compression methods
	if len(p) < 2 {
		return "", false, true, fmt.Errorf("short extensions")
	}
	extTotal := int(binary.BigEndian.Uint16(p[:2]))
	p = p[2:]
	if len(p) < extTotal {
		return "", false, true, fmt.Errorf("short extensions body")
	}
	p = p[:extTotal]
	for len(p) >= 4 {
		etype := binary.BigEndian.Uint16(p[:2])
		elen := int(binary.BigEndian.Uint16(p[2:4]))
		p = p[4:]
		if len(p) < elen {
			return "", false, true, fmt.Errorf("short extension body")
		}
		ext := p[:elen]
		switch etype {
		case 0xfe0d:
			ech = true
		case 0x0000: // server_name
			if len(ext) < 5 {
				return "", false, true, fmt.Errorf("short server_name")
			}
			listLen := int(binary.BigEndian.Uint16(ext[:2]))
			q := ext[2:]
			if listLen+2 > len(ext) || len(q) < 3 {
				return "", false, true, fmt.Errorf("short server_name list")
			}
			nameLen := int(binary.BigEndian.Uint16(q[1:3]))
			if len(q) < 3+nameLen {
				return "", false, true, fmt.Errorf("short server_name host")
			}
			sni = string(q[3 : 3+nameLen])
		}
		p = p[elen:]
	}
	return sni, ech, true, nil
}

func cageIPBlocked(ip netip.Addr) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && (b[1]&0xc0) == 0x40 {
			return true // CGNAT 100.64/10
		}
		if b[0] == 0 {
			return true // 0.0.0.0/8
		}
	}
	return false
}

// cageResolvePinned resolves host gate-side and blocks
// private/link-local/metadata ranges unless entry.AllowPrivate.
func cageResolvePinned(ctx context.Context, host string, entry CageEgressEntry, resolverAddr string) (netip.Addr, string) {
	var ip netip.Addr
	if parsed, err := netip.ParseAddr(host); err == nil {
		ip = parsed
	} else {
		res := net.DefaultResolver
		if resolverAddr != "" {
			res = &net.Resolver{PreferGo: true, Dial: func(dctx context.Context, network, address string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "udp", resolverAddr)
			}}
		}
		ips, err := res.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return netip.Addr{}, "CG-E401"
		}
		ip, _ = netipxFromAddr(ips)
	}
	if !ip.IsValid() {
		return ip, "CG-E401"
	}
	if !entry.AllowPrivate && cageIPBlocked(ip) {
		return ip, "CG-E401"
	}
	return ip, ""
}

func netipxFromAddr(ips []net.IPAddr) (netip.Addr, bool) {
	for _, a := range ips {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.Is4() {
			return ip, true
		}
	}
	for _, a := range ips {
		if ip, ok := netip.AddrFromSlice(a.IP); ok {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

func cageMatchEgress(entries []CageEgressEntry, scheme, host string, port int) *CageEgressEntry {
	for i := range entries {
		e := &entries[i]
		if e.Scheme != "" && scheme != "" && !strings.EqualFold(e.Scheme, scheme) {
			continue
		}
		if !strings.EqualFold(e.Host, host) {
			continue
		}
		ep := e.Port
		if ep == 0 {
			if strings.EqualFold(scheme, "http") {
				ep = 80
			} else {
				ep = 443
			}
		}
		if ep != port {
			continue
		}
		return e
	}
	return nil
}

// --- gate streams (http.connect tunnels) --------------------------------------

type cageGateStream struct {
	id      uint64
	in      chan []byte
	fin     chan struct{}
	finOnce sync.Once
	mu      sync.Mutex
	up      net.Conn
	closed  bool
}

func (s *cageGateStream) closeIn() {
	s.finOnce.Do(func() { close(s.fin) })
}

func (s *cageGateStream) closeUp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.up != nil && !s.closed {
		s.closed = true
		s.up.Close()
	}
}

func (s *cageGateStream) setUp(c net.Conn) {
	s.mu.Lock()
	s.up = c
	s.mu.Unlock()
}

// cageStreamAdapter adapts a gate stream to net.Conn for TLS MITM.
type cageStreamAdapter struct {
	st        *cageGateStream
	writeData func([]byte) error
	writeFIN  func() error
	finOnce   sync.Once
	rbuf      []byte
	deadline  time.Time
}

func (a *cageStreamAdapter) Read(p []byte) (int, error) {
	if len(a.rbuf) > 0 {
		n := copy(p, a.rbuf)
		a.rbuf = a.rbuf[n:]
		return n, nil
	}
	timeout := time.Second * 30
	if !a.deadline.IsZero() {
		timeout = time.Until(a.deadline)
		if timeout < 0 {
			timeout = 0
		}
	}
	select {
	case chunk := <-a.st.in:
		a.rbuf = chunk
		n := copy(p, a.rbuf)
		a.rbuf = a.rbuf[n:]
		return n, nil
	case <-a.st.fin:
		return 0, io.EOF
	case <-time.After(timeout):
		return 0, fmt.Errorf("stream read deadline")
	}
}

func (a *cageStreamAdapter) Write(p []byte) (int, error) {
	if err := a.writeData(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *cageStreamAdapter) Close() error {
	a.finOnce.Do(func() {
		if a.writeFIN != nil {
			_ = a.writeFIN()
		}
	})
	return nil
}

func (a *cageStreamAdapter) LocalAddr() net.Addr  { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *cageStreamAdapter) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (a *cageStreamAdapter) SetDeadline(t time.Time) error {
	a.deadline = t
	return nil
}
func (a *cageStreamAdapter) SetReadDeadline(t time.Time) error {
	a.deadline = t
	return nil
}
func (a *cageStreamAdapter) SetWriteDeadline(t time.Time) error { return nil }

// --- §3.4 egress: buffered http.request + CONNECT tunnels ---------------------

func cageEgressDialPinned(ctx context.Context, ip netip.Addr, port int) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(port)))
}

func cageDPoPProof(priv ed25519.PrivateKey, method, urlStr, accessToken string) string {
	jtiBytes := make([]byte, 16)
	_, _ = rand.Read(jtiBytes)
	payload := map[string]any{
		"jti": hex.EncodeToString(jtiBytes),
		"htm": method,
		"htu": urlStr,
		"iat": time.Now().Unix(),
	}
	if accessToken != "" {
		// ath binds the bare access token (scheme stripped, RFC 9449).
		tok := accessToken
		if len(tok) > 7 && strings.EqualFold(tok[:7], "bearer ") {
			tok = strings.TrimSpace(tok[7:])
		}
		ath := sha256.Sum256([]byte(tok))
		payload["ath"] = base64.RawURLEncoding.EncodeToString(ath[:])
	}
	payload["exp"] = payload["iat"].(int64) + 300
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	pub := priv.Public().(ed25519.PublicKey)
	hdr, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "EdDSA", "kid": "cage-gate",
		"jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": enc(pub)}})
	pl, _ := json.Marshal(payload)
	unsigned := enc(hdr) + "." + enc(pl)
	sig := ed25519.Sign(priv, []byte(unsigned))
	return unsigned + "." + enc(sig)
}

// cageMatchPlaceholder reports whether value matches the entry
// placeholder (trimmed; Bearer scheme case-insensitive preserved
// on replacement by caller via cageInjectValue).
func cageMatchPlaceholder(value, placeholder string) (matched bool, scheme string) {
	v := strings.TrimSpace(value)
	p := strings.TrimSpace(placeholder)
	// Scheme prefix preserved on replacement whenever the sent
	// value carries one (Bearer canonical form).
	if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
		scheme = v[:6]
	}
	if strings.EqualFold(v, p) {
		return true, scheme
	}
	strip := func(s string) string {
		if len(s) > 7 && strings.EqualFold(s[:7], "bearer ") {
			return strings.TrimSpace(s[7:])
		}
		return s
	}
	if strip(v) == strip(p) {
		return true, scheme
	}
	return false, ""
}

func cageGateHandleHTTPRequest(cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, st *cageGateExecState, frame map[string]any, writeJSON func([]byte) error) {
	reply := func(m map[string]any) {
		m["channel"] = "http.response"
		if _, ok := m["req_id"]; !ok {
			m["req_id"] = frame["req_id"]
		}
		b, _ := json.Marshal(m)
		_ = writeJSON(b)
	}
	host := ""
	deny := func(code, msg string) {
		fmt.Fprintf(os.Stderr, "cage-gate %s http.request %s\n", code, msg)
		fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=deny code=%s\n", host, code)
		if st != nil {
			st.receipts.append("http.decision", map[string]any{"host": host, "outcome": "deny", "code": code})
		}
		reply(map[string]any{"error_code": code, "message": msg, "status": 0})
	}
	headB64, _ := frame["head_b64"].(string)
	headBytes, err := base64.StdEncoding.DecodeString(headB64)
	if err != nil || len(headBytes) == 0 {
		deny("CG-E402", "bad raw head")
		return
	}
	parsed, perr := cageParseRawHead(headBytes)
	if perr != nil {
		deny("CG-E402", perr.Error())
		return
	}
	var body []byte
	if b64s, ok := frame["body_b64"].(string); ok && b64s != "" {
		body, _ = base64.StdEncoding.DecodeString(b64s)
	}
	if parsed.ContentLen >= 0 && int64(len(body)) != parsed.ContentLen {
		deny("CG-E402", "body length != Content-Length")
		return
	}
	if msg := cageKillSwitchHit(wrapper); msg != "" {
		deny("LC-E006", msg)
		return
	}
	scheme, port := parsed.Scheme, parsed.Port
	host = parsed.Hostname
	entry := cageMatchEgress(cfg.Egress, scheme, host, port)
	if entry == nil {
		deny("CG-E401", "host not allowlisted")
		return
	}
	if wrapper.reputation != nil {
		if denied, _ := wrapper.reputation.ReputationDenied([]string{host, parsed.Target}, wrapper.now()); denied {
			fmt.Fprintf(os.Stderr, "cage-gate egress reputation_denied host=%s\n", host)
			deny("CG-E401", "reputation denied")
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ip, denyCode := cageResolvePinned(ctx, host, *entry, cfg.ResolverAddr)
	if denyCode != "" {
		deny(denyCode, "resolution blocked")
		return
	}
	// Build upstream request from the VALIDATED head (hop-by-hop
	// headers stripped; injection applied on parsed headers).
	req, err := http.NewRequest(parsed.Method, parsed.Target, bytes.NewReader(body))
	if err != nil {
		deny("CG-E402", "bad upstream request")
		return
	}
	hopByHop := map[string]bool{
		"connection": true, "keep-alive": true, "transfer-encoding": true,
		"trailer": true, "upgrade": true, "proxy-connection": true,
		"proxy-authorization": true, "te": true,
	}
	injected := false
	for _, kv := range parsed.Headers {
		if hopByHop[strings.ToLower(kv[0])] {
			continue
		}
		v := kv[1]
		if entry.InjectHeader != "" && strings.EqualFold(kv[0], entry.InjectHeader) {
			if entry.Scheme != "https" && scheme != "https" {
				deny("CG-E402", "injection over non-https forbidden")
				return
			}
			if matched, schemePfx := cageMatchPlaceholder(v, entry.InjectPlaceholder); matched {
				if secret, ok := cageResolveInjectSecret(wrapper, *entry); ok {
					repl := secret
					if schemePfx != "" {
						repl = schemePfx + " " + secret
					}
					v = repl
					injected = true
				}
			}
		}
		req.Header.Set(kv[0], v)
	}
	_ = injected
	authTok := req.Header.Get("Authorization")
	if entry.DPoP {
		req.Header.Set("DPoP", cageDPoPProof(priv, parsed.Method, parsed.Target, authTok))
	}
	// Interim 1xx counting via httptrace (§20.16).
	var interimCount atomic.Int64
	trace := &httptrace.ClientTrace{
		Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
			if code < 200 {
				interimCount.Add(1)
			}
			return nil
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(ctx, trace))
	tr := &http.Transport{
		DialContext: func(ctx2 context.Context, network, addr string) (net.Conn, error) {
			return cageEgressDialPinned(ctx2, ip, port)
		},
		// §20.5: gate never follows redirects (3xx verbatim).
		TLSClientConfig: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: cageUpstreamRoots()},
	}
	client := &http.Client{
		Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		deny("CG-E402", "upstream: "+err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, (8<<20)+1))
	truncated := len(respBody) > (8 << 20)
	if truncated {
		respBody = respBody[:(8 << 20)]
	}
	// §20.16: 204 with Content-Length > 0 is protocol-invalid.
	upCL := resp.ContentLength // Go transport strips CL header into this field
	if resp.StatusCode == 204 && upCL > 0 {
		deny("CG-E402", "204 with Content-Length > 0")
		return
	}
	hdrPairs := [][2]string{}
	for k, vs := range resp.Header {
		for _, v := range vs {
			hdrPairs = append(hdrPairs, [2]string{k, v})
		}
	}
	trailersDropped := len(resp.Trailer)
	fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=allow code=- inject=%v\n", host, injected)
	if st != nil {
		st.receipts.append("http.decision", map[string]any{"host": host, "outcome": "allow", "code": "-", "inject": injected})
	}
	reply(map[string]any{
		"status":           resp.StatusCode,
		"headers":          hdrPairs,
		"content_length":   upCL,
		"trailers_dropped": trailersDropped,
		"interim_1xx":      interimCount.Load(),
		"body_b64":         base64.StdEncoding.EncodeToString(respBody),
		"truncated":        truncated,
	})
}

// cageResolveInjectSecret resolves the injection secret:
// broker binding when the entry leases one, else gate env.
func cageResolveInjectSecret(wrapper *MCPWrapper, entry CageEgressEntry) (string, bool) {
	if entry.InjectLeaseID != "" && wrapper.config.Broker != nil {
		sid, err := wrapper.sessionIDFor(entry.Host)
		if err == nil {
			secret, err := wrapper.config.Broker.SecretForBinding(entry.InjectLeaseID, entry.InjectAction, LeaseBinding{Kind: "session", Value: sid})
			if err == nil && secret != "" {
				return secret, true
			}
		}
		fmt.Fprintf(os.Stderr, "cage-gate credential.injection_miss host=%s reason=broker\n", entry.Host)
		return "", false
	}
	v := os.Getenv(entry.InjectSecretEnv)
	if v == "" && entry.InjectSecretEnv != "" {
		fmt.Fprintf(os.Stderr, "cage-gate credential.injection_miss host=%s reason=no-secret-env\n", entry.Host)
		return "", false
	}
	return v, v != ""
}

func cageGateHandleConnect(cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, estate *cageGateExecState, frame map[string]any, streams *map[uint64]*cageGateStream, streamsMu *sync.Mutex, streamSeq *atomic.Uint64, writeJSON func([]byte) error, writeSealed func(byte, uint64, []byte) error, ca *cageGateCA) {
	host := ""
	reply := func(m map[string]any) {
		if ec, ok := m["error_code"].(string); ok && ec != "" {
			fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=deny code=%s\n", host, ec)
			estate.receipts.append("http.decision", map[string]any{"host": host, "outcome": "deny", "code": ec})
		}
		m["channel"] = "http.connect"
		if _, ok := m["req_id"]; !ok {
			m["req_id"] = frame["req_id"]
		}
		b, _ := json.Marshal(m)
		_ = writeJSON(b)
	}
	hostRaw, _ := frame["host"].(string)
	host = hostRaw
	portF, _ := cageFrameFloat(frame, "port")
	port := int(portF)
	if port == 0 {
		port = 443
	}
	if msg := cageKillSwitchHit(wrapper); msg != "" {
		fmt.Fprintf(os.Stderr, "cage-gate %s connect\n", msg)
		reply(map[string]any{"error_code": "LC-E006", "message": msg})
		return
	}
	// CONNECT is TLS by construction: match https/empty-scheme
	// entries only (an http entry never matches a CONNECT).
	entry := cageMatchEgress(cfg.Egress, "https", host, port)
	if entry == nil {
		fmt.Fprintf(os.Stderr, "cage-gate CG-E401 connect host not allowlisted %s:%d\n", host, port)
		reply(map[string]any{"error_code": "CG-E401", "message": "host not allowlisted"})
		return
	}
	// Reputation before DNS (§3.4 step 3 order).
	if wrapper.reputation != nil {
		if denied, _ := wrapper.reputation.ReputationDenied([]string{host}, wrapper.now()); denied {
			fmt.Fprintf(os.Stderr, "cage-gate egress reputation_denied host=%s\n", host)
			reply(map[string]any{"error_code": "CG-E401", "message": "reputation denied"})
			return
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ip, denyCode := cageResolvePinned(ctx, host, *entry, cfg.ResolverAddr)
	if denyCode != "" {
		fmt.Fprintf(os.Stderr, "cage-gate %s connect resolution blocked host=%s\n", denyCode, host)
		reply(map[string]any{"error_code": denyCode, "message": "resolution blocked"})
		return
	}
	id := streamSeq.Add(1)
	st := &cageGateStream{id: id, in: make(chan []byte, 64), fin: make(chan struct{})}
	streamsMu.Lock()
	(*streams)[id] = st
	streamsMu.Unlock()
	replyStream := func(code string) {
		streamsMu.Lock()
		delete(*streams, id)
		streamsMu.Unlock()
		st.closeIn()
		st.closeUp()
		if code != "" {
			estate.receipts.append("http.decision", map[string]any{"host": host, "outcome": "deny", "code": code})
			_ = writeSealed(cageInnerRST, id, nil)
			fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=deny code=%s\n", host, code)
		}
	}
	reply(map[string]any{"stream_open": true, "stream_id": id})
	// SNI peek (10s / 16KiB) before forwarding any bytes (§20.11-N4).
	var peeked []byte
	var sni string
	var ech bool
	peekDeadline := time.After(10 * time.Second)
	for {
		s, e, complete, perr := cageParseClientHelloSNI(peeked)
		if perr != nil {
			fmt.Fprintf(os.Stderr, "cage-gate CG-E402 sni peek: %v\n", perr)
			replyStream("CG-E402")
			return
		}
		if complete {
			sni, ech = s, e
			break
		}
		if len(peeked) > 16<<10 {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E402 sni peek oversize")
			replyStream("CG-E402")
			return
		}
		select {
		case chunk := <-st.in:
			peeked = append(peeked, chunk...)
		case <-st.fin:
			replyStream("CG-E402")
			return
		case <-peekDeadline:
			fmt.Fprintln(os.Stderr, "cage-gate CG-E402 sni peek timeout")
			replyStream("CG-E402")
			return
		}
	}
	if ech {
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 ECH extendsion denied (cannot verify; buffered path remains)")
		replyStream("CG-E402")
		return
	}
	if !strings.EqualFold(sni, entry.Host) {
		fmt.Fprintf(os.Stderr, "cage-gate CG-E402 sni mismatch sni=%s want=%s\n", sni, entry.Host)
		replyStream("CG-E402")
		return
	}
	if entry.InjectHost {
		bound, denied := cageGateMITMRelay(st, cfg, wrapper, priv, *entry, ip, port, peeked, writeSealed, ca, replyStream)
		if bound && !denied {
			fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=allow code=- mitm=true\n", host)
			estate.receipts.append("http.decision", map[string]any{"host": host, "outcome": "allow", "code": "-", "mitm": true})
		}
		return
	}
	// Blind tunnel: dial pinned, forward peeked bytes, relay.
	up, err := cageEgressDialPinned(ctx, ip, port)
	if err != nil {
		replyStream("CG-E402")
		return
	}
	st.setUp(up)
	if _, err := up.Write(peeked); err != nil {
		replyStream("CG-E402")
		return
	}
	fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=allow code=-\n", host)
	estate.receipts.append("http.decision", map[string]any{"host": host, "outcome": "allow", "code": "-"})
	cageGateRelayBlind(st, up, writeSealed, replyStream)
}

// cageGateRelayBlind relays agent->up via st.in consumption is done
// by the caller's goroutine pattern below; upstream->agent here.
func cageGateRelayBlind(st *cageGateStream, up net.Conn, writeSealed func(byte, uint64, []byte) error, replyStream func(string)) {
	defer replyStream("")
	// agent -> upstream
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "cage-gate CG-E402 blind relay panic recovered: %v\n", r)
			}
		}()
		for {
			select {
			case chunk := <-st.in:
				if _, err := up.Write(chunk); err != nil {
					st.closeUp()
					return
				}
			case <-st.fin:
				if tc, ok := up.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
				return
			}
		}
	}()
	// upstream -> agent (inline)
	buf := make([]byte, 32<<10)
	for {
		n, err := up.Read(buf)
		if n > 0 {
			if werr := writeSealed(cageInnerData, st.id, append([]byte{}, buf[:n]...)); werr != nil {
				return
			}
		}
		if err != nil {
			_ = writeSealed(cageInnerFIN, st.id, nil)
			return
		}
	}
}

func cageGateMITMRelay(st *cageGateStream, cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, entry CageEgressEntry, ip netip.Addr, port int, peeked []byte, writeSealed func(byte, uint64, []byte) error, ca *cageGateCA, replyStream func(string)) (bool, bool) {
	bound := false
	denied := false
	defer replyStream("")
	if ca == nil {
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 MITM requested but no cage CA configured")
		replyStream("CG-E402")
		return bound, true
	}
	leaf, err := ca.leaf(entry.Host)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 leaf issue: "+err.Error())
		replyStream("CG-E402")
		return bound, true
	}
	adapter := &cageStreamAdapter{st: st, rbuf: peeked, writeData: func(b []byte) error {
		return writeSealed(cageInnerData, st.id, b)
	}, writeFIN: func() error {
		return writeSealed(cageInnerFIN, st.id, nil)
	}}
	tlsConn := tls.Server(adapter, &tls.Config{
		Certificates: []tls.Certificate{leaf},
		MinVersion:   tls.VersionTLS12,
	})
	hsDone := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				hsDone <- fmt.Errorf("mitm handshake panic: %v", r)
			}
		}()
		hsDone <- tlsConn.Handshake()
	}()
	select {
	case herr := <-hsDone:
		if herr != nil {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E402 mitm handshake: "+herr.Error())
			replyStream("CG-E402")
			return bound, denied
		}
	case <-time.After(10 * time.Second):
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 mitm handshake timeout")
		replyStream("CG-E402")
		_ = tlsConn.Close()
		return bound, denied
	}
	// Dial upstream TLS pinned.
	upTCP, err := cageEgressDialPinned(context.Background(), ip, port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 mitm upstream dial: "+err.Error())
		replyStream("CG-E402")
		return bound, denied
	}
	defer upTCP.Close()
	upTLS := tls.Client(upTCP, &tls.Config{ServerName: entry.Host, MinVersion: tls.VersionTLS12, RootCAs: cageUpstreamRoots()})
	if err := upTLS.Handshake(); err != nil {
		fmt.Fprintln(os.Stderr, "cage-gate CG-E402 upstream tls: "+err.Error())
		replyStream("CG-E402")
		return bound, denied
	}
	st.setUp(upTLS)
	bound = true
	fmt.Fprintf(os.Stderr, "CAGE_RECEIPT kind=http.decision host=%s outcome=allow code=- mitm=true\n", entry.Host)
	// (file receipt emitted by relay caller via replyStream-once semantics;
	// bind succeeded: upstream TLS established.)
	_ = entry
	defer upTLS.Close()
	// Upstream -> client pump (responses encrypt via tlsConn).
	pumpDone := make(chan struct{})
	go func() {
		defer func() {
			if r := recover(); r != nil {
				fmt.Fprintf(os.Stderr, "cage-gate CG-E402 mitm pump panic recovered: %v\n", r)
			}
		}()
		defer close(pumpDone)
		_, _ = io.Copy(tlsConn, upTLS)
		_ = tlsConn.CloseWrite()
		_ = tlsConn.Close()
	}()
	br := bufio.NewReader(tlsConn)
	for {
		if msg := cageKillSwitchHit(wrapper); msg != "" {
			fmt.Fprintf(os.Stderr, "cage-gate %s mitm loop\n", msg)
			replyStream("LC-E006")
			denied = true
			return bound, denied
		}
		headStr, parsed, herr := cageReadMITMHead(br)
		if herr != nil {
			return bound, denied
		}
		// Inner Host binding (§20.14): inner Host must match the
		// CONNECT/SNI entry host, else secret could land on a
		// mismatched vhost of the pinned IP.
		innerHost := parsed.HostHeader
		if idx := strings.LastIndex(innerHost, ":"); idx > 0 {
			if _, err := strconv.Atoi(innerHost[idx+1:]); err == nil {
				innerHost = innerHost[:idx]
			}
		}
		if !strings.EqualFold(innerHost, entry.Host) {
			replyStream("CG-E402")
			denied = true
			fmt.Fprintf(os.Stderr, "cage-gate CG-E402 mitm inner Host mismatch %q want %s\n", parsed.HostHeader, entry.Host)
			return bound, denied
		}
		if entry.InjectHeader != "" {
			headStr = cageInjectHeaderLine(headStr, entry, wrapper)
		}
		if entry.DPoP {
			headStr = cageInsertDPoPLine(headStr, priv, entry, parsed)
		}
		if _, err := upTLS.Write([]byte(headStr)); err != nil {
			return bound, denied
		}
		if parsed.HasTE {
			if err := cageRelayChunkedRaw(br, upTLS); err != nil {
				return bound, denied
			}
		} else if parsed.ContentLen > 0 {
			if _, err := io.CopyN(upTLS, br, parsed.ContentLen); err != nil {
				return bound, denied
			}
		}
		if cageHeadCloseAfter(parsed) {
			// Drain the in-flight response before teardown
			// (returning now would close upTCP mid-response).
			<-pumpDone
			return bound, denied
		}
	}
}

func cageHeadCloseAfter(p cageRawHeadParsed) bool {
	for _, kv := range p.Headers {
		if strings.EqualFold(kv[0], "Connection") && strings.Contains(strings.ToLower(kv[1]), "close") {
			return true
		}
	}
	return false
}

// cageReadMITMHead reads one raw request head (lines until blank,
// cap 1MiB) and validates it with the gate parser.
func cageReadMITMHead(br *bufio.Reader) (string, cageRawHeadParsed, error) {
	var raw strings.Builder
	for {
		line, err := br.ReadString('\n')
		raw.WriteString(line)
		if raw.Len() > 1<<20 {
			return "", cageRawHeadParsed{}, fmt.Errorf("head too large")
		}
		if line == "\r\n" || line == "\n" {
			break
		}
		if err != nil {
			return "", cageRawHeadParsed{}, err
		}
	}
	parsed, perr := cageParseRawHead([]byte(raw.String()))
	if perr != nil {
		fmt.Fprintf(os.Stderr, "cage-gate CG-E402 mitm head: %v\n", perr)
		return "", parsed, perr
	}
	return raw.String(), parsed, nil
}

// cageInsertDPoPLine appends a DPoP header before the blank line.
func cageInsertDPoPLine(head string, priv ed25519.PrivateKey, entry CageEgressEntry, parsed cageRawHeadParsed) string {
	// ath binds the POST-injection Authorization value: re-read
	// it from the injected head lines.
	authTok := ""
	for _, ln := range strings.Split(head, "\n") {
		if strings.HasPrefix(strings.ToLower(ln), "authorization:") {
			authTok = strings.TrimSpace(ln[strings.Index(ln, ":")+1:])
		}
	}
	proof := cageDPoPProof(priv, parsed.Method, "https://"+entry.Host+parsed.Target, authTok)
	idx := strings.LastIndex(head, "\r\n\r\n")
	if idx < 0 {
		return head
	}
	return head[:idx+2] + "DPoP: " + proof + "\r\n" + head[idx+2:]
}

// cageRelayChunkedRaw relays a chunked body verbatim (sizes,
// data, trailers) until the terminal chunk.
func cageRelayChunkedRaw(br *bufio.Reader, w io.Writer) error {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := w.Write([]byte(line)); err != nil {
			return err
		}
		sizeStr := strings.TrimSpace(strings.SplitN(line, ";", 2)[0])
		n, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("bad chunk size")
		}
		if n == 0 {
			// Trailers until blank line.
			for {
				tl, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if _, err := w.Write([]byte(tl)); err != nil {
					return err
				}
				if tl == "\r\n" || tl == "\n" {
					return nil
				}
			}
		}
		if _, err := io.CopyN(w, br, n+2); err != nil { // data + CRLF
			return err
		}
	}

}

// cageInjectHeaderLine replaces the placeholder value on the
// named header line inside a raw HTTP head (MITM path).
func cageInjectHeaderLine(head string, entry CageEgressEntry, wrapper *MCPWrapper) string {
	secret, ok := cageResolveInjectSecret(wrapper, entry)
	if !ok {
		return head
	}
	lines := strings.SplitAfter(head, "\n")
	for i, ln := range lines {
		trimmed := strings.TrimRight(ln, "\r\n")
		colon := strings.Index(trimmed, ":")
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(trimmed[:colon])
		if !strings.EqualFold(name, entry.InjectHeader) {
			continue
		}
		value := strings.TrimSpace(trimmed[colon+1:])
		if matched, schemePfx := cageMatchPlaceholder(value, entry.InjectPlaceholder); matched {
			repl := secret
			if schemePfx != "" {
				repl = schemePfx + " " + secret
			}
			lines[i] = name + ": " + repl + "\r\n"
		}
	}
	return strings.Join(lines, "")
}

// --- egress-shim (loopback proxy bridge) --------------------------------------

type cageEgressShimState struct {
	conn    net.Conn
	gcmOut  cipher.AEAD
	wmu     sync.Mutex
	seq     atomic.Uint64
	mu      sync.Mutex
	pending map[uint64]chan map[string]any
	streams map[uint64]net.Conn
}

func (s *cageEgressShimState) writeJSON(payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return cageWriteSealedFrame(s.conn, s.gcmOut, cageInnerJSON, 0, payload)
}

func (s *cageEgressShimState) writeData(streamID uint64, b []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return cageWriteSealedFrame(s.conn, s.gcmOut, cageInnerData, streamID, b)
}

func (s *cageEgressShimState) writeInner(innerType byte, streamID uint64) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	return cageWriteSealedFrame(s.conn, s.gcmOut, innerType, streamID, nil)
}

// cageEgressShimMain is the egress-shim entry (`__cage-egress-shim`):
// loopback TCP listener classifying CONNECT / absolute-form / raw.
func cageEgressShimMain() int {
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
	cfgR := bufio.NewReader(os.NewFile(3, "cage-shim-config"))
	line, err := cfgR.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-egress-shim: read config: %v\n", err)
		return cageInfraExit
	}
	var cfg cageShimConfig
	if err := json.Unmarshal([]byte(line), &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "cage-egress-shim: parse config: %v\n", err)
		return cageInfraExit
	}
	conn, gcmIn, gcmOut, err := cageGateClientConnect(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-egress-shim: %v\n", err)
		return cageInfraExit
	}
	defer conn.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-egress-shim: listen: %v\n", err)
		return cageInfraExit
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	if _, err := os.Stat("/proc/self/fd/4"); err == nil {
		_, _ = fmt.Fprintf(os.NewFile(4, "cage-ready"), "PORT %d\n", port)
	}
	st := &cageEgressShimState{
		conn: conn, gcmOut: gcmOut,
		pending: map[uint64]chan map[string]any{},
		streams: map[uint64]net.Conn{},
	}
	go cageEgressDispatch(st, gcmIn)
	for {
		c, err := ln.Accept()
		if err != nil {
			return cageInfraExit
		}
		go cageEgressHandleConn(st, c)
	}
}

func cageEgressDispatch(st *cageEgressShimState, gcmIn cipher.AEAD) {
	for {
		typ, body, err := cageReadFrame(st.conn)
		if err != nil || typ != 0x02 {
			return
		}
		plain, err := cageOpenSealed(gcmIn, body)
		if err != nil {
			return
		}
		innerType, streamID, payload, err := cageParseInner(plain)
		if err != nil {
			return
		}
		switch innerType {
		case cageInnerJSON:
			var frame map[string]any
			if err := json.Unmarshal(payload, &frame); err != nil {
				continue
			}
			idF, _ := frame["req_id"].(float64)
			st.mu.Lock()
			ch := st.pending[uint64(idF)]
			st.mu.Unlock()
			if ch != nil {
				ch <- frame
			}
		case cageInnerData:
			st.mu.Lock()
			c := st.streams[streamID]
			st.mu.Unlock()
			if c != nil {
				_, _ = c.Write(payload)
			}
		case cageInnerFIN, cageInnerRST:
			st.mu.Lock()
			c := st.streams[streamID]
			delete(st.streams, streamID)
			st.mu.Unlock()
			if c != nil {
				c.Close()
			}
		}
	}
}

// cageEgressRegisterPending must be called BEFORE sending the
// request frame (a fast gate reply would otherwise arrive before
// registration and be dropped by dispatch).
func cageEgressRegisterPending(st *cageEgressShimState, reqID uint64) chan map[string]any {
	ch := make(chan map[string]any, 1)
	st.mu.Lock()
	st.pending[reqID] = ch
	st.mu.Unlock()
	return ch
}

func cageEgressWaitResponse(st *cageEgressShimState, reqID uint64, ch chan map[string]any, timeout time.Duration) (map[string]any, bool) {
	defer func() {
		st.mu.Lock()
		delete(st.pending, reqID)
		st.mu.Unlock()
	}()
	select {
	case resp := <-ch:
		return resp, true
	case <-time.After(timeout):
		return nil, false
	}
}

func cageEgress502(conn net.Conn) {
	_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}

func cageEgressHandleConn(st *cageEgressShimState, conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		firstLine, err := cageReadLineBounded(br, 8192)
		if len(firstLine) == 0 && err != nil {
			return
		}
		fields := strings.Fields(string(firstLine))
		if len(fields) >= 2 && fields[0] == "CONNECT" {
			// Consume remaining CONNECT headers (Host:, blank line)
			// BEFORE tunneling, else they poison the SNI peek.
			for i := 0; i < 64; i++ {
				l, err := cageReadLineBounded(br, 8192)
				if len(l) == 0 && err != nil {
					return
				}
				if strings.TrimRight(string(l), "\r\n") == "" {
					break
				}
			}
			if !cageEgressConnect(st, conn, br, fields[1]) {
				return
			}
			return // tunnel owns conn until EOF both ways (helper blocks)
		}
		if len(fields) >= 3 && strings.Contains(fields[1], "://") {
			if !cageEgressBuffered(st, conn, br, firstLine, fields) {
				return
			}
			continue // keep-alive next request
		}
		cageEgress502(conn)
		return
	}
}

// cageEgressConnect handles one CONNECT tunnel; returns when the
// tunnel ends (always false: conn is consumed).
func cageEgressConnect(st *cageEgressShimState, conn net.Conn, br *bufio.Reader, authority string) bool {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
		portStr = "443"
	}
	var port int
	fmt.Sscanf(portStr, "%d", &port)
	reqID := st.seq.Add(1)
	respCh := cageEgressRegisterPending(st, reqID)
	frame, _ := json.Marshal(map[string]any{"channel": "http.connect", "req_id": reqID, "host": host, "port": port})
	if err := st.writeJSON(frame); err != nil {
		cageEgress502(conn)
		return false
	}
	resp, ok := cageEgressWaitResponse(st, reqID, respCh, 15*time.Second)
	if !ok {
		cageEgress502(conn)
		return false
	}
	if resp["error_code"] != nil {
		cageEgress502(conn)
		return false
	}
	sidF, _ := resp["stream_id"].(float64)
	streamID := uint64(sidF)
	st.mu.Lock()
	st.streams[streamID] = conn
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		delete(st.streams, streamID)
		st.mu.Unlock()
	}()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return false
	}
	// Client -> gate DATA (inline; gate->client via dispatch).
	buf := make([]byte, 32<<10)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(120 * time.Second))
		n, err := br.Read(buf)
		if n > 0 {
			if werr := st.writeData(streamID, append([]byte{}, buf[:n]...)); werr != nil {
				return false
			}
		}
		if err != nil {
			_ = st.writeInner(cageInnerFIN, streamID)
			// Half-close drain: gate may still be sending response
			// bytes for this stream; wait (bounded) for its FIN/RST
			// removal before the deferred conn.Close destroys the
			// read side.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				st.mu.Lock()
				_, alive := st.streams[streamID]
				st.mu.Unlock()
				if !alive {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			return false
		}
	}
}

// cageEgressBuffered handles one absolute-form request; returns
// false when the client connection should close.
func cageEgressBuffered(st *cageEgressShimState, conn net.Conn, br *bufio.Reader, firstLine []byte, firstFields []string) bool {
	method := firstFields[0]
	rawHead := append([]byte{}, firstLine...)
	rawHead = append(rawHead, '\n')
	contentLen := 0
	hasCL := false
	chunked := false
	expect100 := false
	closeAfter := false
	for {
		line, err := cageReadLineBounded(br, 64<<10)
		if len(line) == 0 && err != nil {
			return false
		}
		rawHead = append(rawHead, line...)
		rawHead = append(rawHead, '\n')
		if len(rawHead) > 64<<10 {
			cageEgress502(conn)
			return false
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if trimmed == "" {
			break
		}
		colon := strings.Index(trimmed, ":")
		if colon < 0 {
			cageEgress502(conn)
			return false
		}
		name := strings.TrimSpace(trimmed[:colon])
		value := strings.TrimSpace(trimmed[colon+1:])
		switch {
		case strings.EqualFold(name, "Content-Length") && !hasCL:
			hasCL = true
			fmt.Sscanf(value, "%d", &contentLen)
		case strings.EqualFold(name, "Transfer-Encoding") && strings.Contains(strings.ToLower(value), "chunked"):
			chunked = true
		case strings.EqualFold(name, "Expect") && strings.Contains(strings.ToLower(value), "100-continue"):
			expect100 = true
		case strings.EqualFold(name, "Connection") && strings.Contains(strings.ToLower(value), "close"):
			closeAfter = true
		}
	}
	if expect100 {
		// Buffered path deviation (recorded): 100 emitted
		// pre-decision; gate may still deny with a final 502.
		_, _ = conn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n"))
	}
	var body []byte
	if chunked {
		var err error
		body, err = cageReadChunkedBody(br, 8<<20)
		if err != nil {
			cageEgress502(conn)
			return false
		}
	} else {
		if contentLen < 0 || contentLen > 8<<20 {
			cageEgress502(conn)
			return false
		}
		body = make([]byte, contentLen)
		if contentLen > 0 {
			if _, err := io.ReadFull(br, body); err != nil {
				return false
			}
		}
	}
	reqID := st.seq.Add(1)
	respCh := cageEgressRegisterPending(st, reqID)
	frame, _ := json.Marshal(map[string]any{
		"channel": "http.request", "req_id": reqID,
		"head_b64": base64.StdEncoding.EncodeToString(rawHead),
		"body_b64": base64.StdEncoding.EncodeToString(body),
	})
	if err := st.writeJSON(frame); err != nil {
		cageEgress502(conn)
		return false
	}
	resp, ok := cageEgressWaitResponse(st, reqID, respCh, 35*time.Second)
	if !ok || resp["error_code"] != nil {
		cageEgress502(conn)
		return false
	}
	statusF, _ := resp["status"].(float64)
	status := int(statusF)
	respBody, _ := base64.StdEncoding.DecodeString(fmt.Sprint(resp["body_b64"]))
	upCL := int64(-1)
	if clF, ok := resp["content_length"].(float64); ok {
		upCL = int64(clF)
	}
	truncated := resp["truncated"] == true
	var sb strings.Builder
	fmt.Fprintf(&sb, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	if raw, ok := resp["headers"].([]any); ok {
		for _, h := range raw {
			if pair, ok := h.([]any); ok && len(pair) == 2 {
				k, _ := pair[0].(string)
				v, _ := pair[1].(string)
				if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Connection") {
					continue
				}
				fmt.Fprintf(&sb, "%s: %s\r\n", k, v)
			}
		}
	}
	// §20.16 write rules.
	switch {
	case truncated:
		sb.WriteString("x-agentid-truncated: 1\r\nConnection: close\r\n")
		closeAfter = true
	case method == "HEAD" || status == 304:
		if upCL >= 0 {
			fmt.Fprintf(&sb, "Content-Length: %d\r\n", upCL)
		} else {
			sb.WriteString("Content-Length: 0\r\n") // synthesize-0 determinate keepalive (§20.16)
		}
	case status == 204 || (status >= 100 && status < 200):
		sb.WriteString("Content-Length: 0\r\n")
	default:
		fmt.Fprintf(&sb, "Content-Length: %d\r\n", len(respBody))
	}
	sb.WriteString("\r\n")
	if _, err := conn.Write([]byte(sb.String())); err != nil {
		return false
	}
	if method != "HEAD" && len(respBody) > 0 {
		if _, err := conn.Write(respBody); err != nil {
			return false
		}
	}
	return !closeAfter
}

// cageReadChunkedBody reads a chunked request body (dechunked
// accumulation bounded by max) for the buffered shim path.
func cageReadChunkedBody(br *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	for {
		sizeLine, err := cageReadLineBounded(br, 8192)
		if err != nil {
			return nil, err
		}
		sizeStr := strings.TrimSpace(strings.SplitN(string(sizeLine), ";", 2)[0])
		n, err := strconv.ParseInt(sizeStr, 16, 64)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad chunk size")
		}
		if n == 0 {
			// Trailers until blank line.
			for {
				tl, terr := cageReadLineBounded(br, 8192)
				if terr != nil {
					return out, terr
				}
				if strings.TrimRight(string(tl), "\r\n") == "" {
					break
				}
			}
			return out, nil
		}
		if int64(len(out))+n > int64(max) {
			return nil, fmt.Errorf("chunked body over cap")
		}
		chunk := make([]byte, n+2) // data + CRLF
		if _, err := io.ReadFull(br, chunk); err != nil {
			return nil, err
		}
		out = append(out, chunk[:n]...)
	}
}

func cageUpstreamRoots() *x509.CertPool {
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if f := os.Getenv("SSL_CERT_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			pool.AppendCertsFromPEM(b)
		}
	}
	return pool
}

// --- §20.14 raw-head parsing (gate-authoritative) ----------------------------

type cageRawHeadParsed struct {
	Method     string
	Target     string
	Scheme     string
	Host       string
	Port       int
	Hostname   string
	HostHeader string
	Headers    [][2]string
	ContentLen int64 // -1 absent
	HasTE      bool
}

func cageCanonHostPort(hostport, scheme string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	if strings.HasSuffix(h, ":80") && scheme == "http" {
		h = strings.TrimSuffix(h, ":80")
	}
	if strings.HasSuffix(h, ":443") && scheme == "https" {
		h = strings.TrimSuffix(h, ":443")
	}
	return h
}

// cageParseRawHead parses a forwarded raw HTTP request head
// (shim forwards verbatim). Rules (§20.14): CRLF line endings
// only, absolute-form target required, userinfo rejected,
// CL+TE both present rejected, duplicate single-value headers
// (Host/Content-Length/Transfer-Encoding) rejected, Host must
// equal the absolute-URI authority (canonicalized).
func cageValidHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("!#$%&'*+-.^_`|~", c):
		default:
			return false
		}
	}
	return true
}

func cageParseRawHead(head []byte) (cageRawHeadParsed, error) {
	var out cageRawHeadParsed
	out.ContentLen = -1
	// Bare-LF rejection: every \n must be preceded by \r.
	for i := 0; i < len(head); i++ {
		if head[i] == '\n' && (i == 0 || head[i-1] != '\r') {
			return out, fmt.Errorf("bare LF in head")
		}
	}
	lines := strings.Split(string(head), "\r\n")
	if len(lines) < 3 || lines[len(lines)-1] != "" || lines[len(lines)-2] != "" {
		return out, fmt.Errorf("head not CRLF terminated")
	}
	lines = lines[:len(lines)-2]
	if len(lines) == 0 {
		return out, fmt.Errorf("empty head")
	}
	parts := strings.Fields(lines[0])
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/") {
		return out, fmt.Errorf("bad request line")
	}
	out.Method = parts[0]
	out.Target = parts[1]
	u, err := url.Parse(out.Target)
	if err != nil {
		return out, fmt.Errorf("bad target: %w", err)
	}
	if u.User != nil {
		return out, fmt.Errorf("userinfo in target rejected")
	}
	originForm := strings.HasPrefix(out.Target, "/")
	if !originForm && (u.Scheme == "" || u.Host == "") {
		return out, fmt.Errorf("absolute-form required")
	}
	out.Scheme = strings.ToLower(u.Scheme)
	out.Host = u.Host
	out.Hostname = u.Hostname()
	out.Port = cageURLPort(u)
	single := map[string]int{}
	var hostHdr string
	for _, ln := range lines[1:] {
		colon := strings.IndexByte(ln, ':')
		if colon <= 0 {
			return out, fmt.Errorf("bad header line")
		}
		name := strings.TrimSpace(ln[:colon])
		if !cageValidHeaderName(name) {
			return out, fmt.Errorf("invalid header name %q", name)
		}
		value := strings.TrimSpace(ln[colon+1:])
		lname := strings.ToLower(name)
		switch lname {
		case "host", "content-length", "transfer-encoding":
			single[lname]++
			if single[lname] > 1 {
				return out, fmt.Errorf("duplicate %s header", lname)
			}
		}
		if lname == "host" {
			hostHdr = value
		}
		if lname == "content-length" {
			cl, err := strconv.ParseInt(value, 10, 64)
			if err != nil || cl < 0 {
				return out, fmt.Errorf("bad Content-Length")
			}
			out.ContentLen = cl
		}
		if lname == "transfer-encoding" {
			out.HasTE = true
		}
		out.Headers = append(out.Headers, [2]string{name, value})
	}
	if out.HasTE && out.ContentLen >= 0 {
		return out, fmt.Errorf("Content-Length and Transfer-Encoding both present")
	}
	out.HostHeader = hostHdr
	if hostHdr == "" {
		return out, fmt.Errorf("missing Host header")
	}
	if originForm {
		// Origin-form (MITM inner): authority is the Host header.
		out.Host = hostHdr
		if hn, pn, serr := net.SplitHostPort(hostHdr); serr == nil {
			out.Hostname = hn
			fmt.Sscanf(pn, "%d", &out.Port)
		} else {
			out.Hostname = hostHdr
			out.Port = 443
		}
		return out, nil
	}
	if cageCanonHostPort(hostHdr, out.Scheme) != cageCanonHostPort(u.Host, out.Scheme) {
		return out, fmt.Errorf("Host header mismatch vs absolute URI")
	}
	return out, nil
}

func cageURLPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		var n int
		fmt.Sscanf(p, "%d", &n)
		return n
	}
	if strings.EqualFold(u.Scheme, "http") {
		return 80
	}
	return 443
}

// --- gate receipt chain (§7/§20.15: gate-signed, hash-chained) ----------------

type cageGateReceipts struct {
	f       *os.File
	priv    ed25519.PrivateKey
	mu      sync.Mutex
	prev    string
	seq     int
	dropped int
}

func (r *cageGateReceipts) append(kind string, fields map[string]any) {
	if r == nil || r.f == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	droppedSnap := r.dropped
	if droppedSnap > 0 {
		if fields == nil {
			fields = map[string]any{}
		}
		fields["_dropped_before"] = droppedSnap
	}
	entry := map[string]any{"seq": r.seq, "ts": time.Now().Unix(), "kind": kind, "fields": fields, "prev": r.prev}
	canon, _ := json.Marshal(entry)
	sig := ed25519.Sign(r.priv, canon)
	entry["sig"] = hex.EncodeToString(sig)
	line, _ := json.Marshal(entry)
	if _, err := r.f.Write(append(line, '\n')); err != nil {
		r.dropped++
		fmt.Fprintf(os.Stderr, "cage-gate receipt write: %v (dropped=%d)\n", err, r.dropped)
		return
	}
	_ = r.f.Sync()
	if droppedSnap > 0 {
		r.dropped -= droppedSnap
	}
	r.prev = entry["sig"].(string)
	r.seq++
}

// cageAnchorLogHead finds the cage.start entry MAC in the
// supervisor log (anchoring target for the gate countersignature).
func cageAnchorLogHead(supLogPath string) string {
	data, err := os.ReadFile(supLogPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		if e["kind"] == "cage.start" {
			if mac, ok := e["mac"].(string); ok {
				return mac
			}
		}
	}
	return ""
}

// cageKillSwitchHit mirrors the mcp.go kill-switch gate: any hit
// or unreadable state denies (LC-E006), empty when inactive.
func cageKillSwitchHit(wrapper *MCPWrapper) string {
	if wrapper.config.KillSwitches == nil {
		return ""
	}
	rec, hit, kerr := wrapper.config.KillSwitches.Check(wrapper.chainAgentIDs(), wrapper.config.MandateDigest)
	switch {
	case kerr != nil:
		return fmt.Sprintf("LC-E006 kill switch state unreadable/corrupt: %v", kerr)
	case hit:
		return fmt.Sprintf("LC-E006 kill switch active scope=%s receipt=%s", rec.Scope, rec.ReceiptID)
	}
	return ""
}

// --- embedded stub launch channel (§6.3, fd 3) --------------------------------

type cageEmbeddedSpec struct {
	Workspace      string            `json:"workspace"`
	Argv           []string          `json:"argv"`
	EnvAllow       []string          `json:"env_allow,omitempty"`
	HostEnv        []string          `json:"host_env,omitempty"`
	LimitsOptional bool              `json:"limits_optional,omitempty"`
	ReceiptDir     string            `json:"receipt_dir,omitempty"`
	GateConfig     string            `json:"gate_config,omitempty"`
	MandateDigest  string            `json:"mandate_digest,omitempty"`
	ExecAllow      []CageExecEntry   `json:"exec_allow,omitempty"`
	Egress         []CageEgressEntry `json:"egress,omitempty"`
	LimitsBackend  string            `json:"limits_backend,omitempty"`
	WorkspaceExec  bool              `json:"workspace_exec,omitempty"`
}

type cageEmbeddedResult struct {
	ExitCode  int    `json:"exit_code"`
	ErrorCode string `json:"error_code,omitempty"`
	Error     string `json:"error,omitempty"`
}

// cageEmbeddedMain is the embedded-host supervisor entry
// (`__cage-embedded`): reads one JSON spec line from fd 3, runs
// the cage, writes one JSON result line back on fd 3. The host
// process (which may be an in-process library caller that cannot
// fork/exec a supervisor itself is NOT this path — this entry IS
// the supervisor process, spawned by the host with fd 3 =
// launch channel socketpair end).
func cageEmbeddedMain() int {
	ch := os.NewFile(3, "cage-launch")
	r := bufio.NewReader(ch)
	line, err := cageReadLineBounded(r, 1<<16)
	if err != nil && len(line) == 0 {
		fmt.Fprintf(os.Stderr, "cage-embedded: read spec: %v\n", err)
		return cageInfraExit
	}
	var espec cageEmbeddedSpec
	if err := json.Unmarshal(line, &espec); err != nil {
		fmt.Fprintf(os.Stderr, "cage-embedded: parse spec: %v\n", err)
		return cageInfraExit
	}
	spec := CageSpec{
		Workspace:      espec.Workspace,
		AgentArgv:      espec.Argv,
		HostEnv:        espec.HostEnv,
		EnvAllow:       espec.EnvAllow,
		LimitsOptional: espec.LimitsOptional,
		LimitsBackend:  espec.LimitsBackend,
		WorkspaceExec:  espec.WorkspaceExec,
		ReceiptDir:     espec.ReceiptDir,
		Stdin:          os.Stdin,
		Stdout:         os.Stdout,
		Stderr:         os.Stderr,
	}
	if espec.GateConfig != "" {
		spec.Gate = &CageGateSpec{
			ConfigPath: espec.GateConfig, MandateDigest: espec.MandateDigest,
			ExecAllow: espec.ExecAllow, Egress: espec.Egress,
		}
	}
	code, rerr := RunCage(context.Background(), spec)
	res := cageEmbeddedResult{ExitCode: code}
	if rerr != nil {
		var ce *CageError
		if errors.As(rerr, &ce) {
			res.ErrorCode = ce.Code
			res.Error = ce.Msg
		} else {
			res.Error = rerr.Error()
		}
		res.ExitCode = cageInfraExit
	}
	out, _ := json.Marshal(res)
	_, _ = ch.Write(append(out, '\n'))
	if code < 0 || code > 255 {
		return cageInfraExit
	}
	return code
}

// cageProbeMain is the namespace-availability probe entry
// (`__cage-probe`): reaching main under the probe cloneflags is
// itself the proof (supervisor preflight, CG-E105).
func cageProbeMain() int {
	return 0
}
