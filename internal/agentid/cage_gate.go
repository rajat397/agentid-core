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
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const cageProtocolVersion = 1
const cageFrameMax = 16 << 20

var errCageFrameOversize = errors.New("cage frame oversize")

type cageGateConfig struct {
	SocketPath        string `json:"socket_path"`
	CageID            string `json:"cage_id"`
	MandateDigest     string `json:"mandate_digest"`
	ProtocolVersion   int    `json:"protocol_version"`
	KClientHex        string `json:"k_client_hex"`
	GateSignKeyHex    string `json:"gate_sign_key_hex"`
	WrapperConfigPath string `json:"wrapper_config_path"`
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

// cageStartGate spawns the gate companion on a control socketpair:
// writes the JSON config line, waits for READY (15s). Returns the
// supervisor control end (kept for SHUTDOWN).
func cageStartGate(binPath string, testMode bool, cfg cageGateConfig, stderr io.Writer) (*os.File, string, *exec.Cmd, error) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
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
	if _, err := ctlSrv.Write(append(cfgLine, '\n')); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		ctlSrv.Close()
		return nil, "", nil, fmt.Errorf("gate config write: %w", err)
	}
	readyCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(ctlSrv).ReadString('\n')
		if err != nil {
			readyCh <- err
			return
		}
		if strings.TrimSpace(line) != "READY" {
			readyCh <- fmt.Errorf("unexpected gate greeting %q", line)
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
func cageGateMain() int {
	ctl := os.NewFile(3, "cage-control")
	r := bufio.NewReader(ctl)
	line, err := r.ReadString('\n')
	if err != nil {
		fmt.Fprintf(os.Stderr, "cage-gate: read config: %v\n", err)
		return cageInfraExit
	}
	var cfg cageGateConfig
	if err := json.Unmarshal([]byte(line), &cfg); err != nil {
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
	if _, err := ctl.WriteString("READY\n"); err != nil {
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
					cageGateServeConn(c, cfg, wrapper, priv, kClient, md)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
	for {
		line, err := r.ReadString('\n')
		if err != nil || strings.TrimSpace(line) == "SHUTDOWN" {
			return 0
		}
	}
}

func cageGateServeConn(conn net.Conn, cfg cageGateConfig, wrapper *MCPWrapper, priv ed25519.PrivateKey, kClient, mandateDigest []byte) {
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
		if err := dec.Decode(&frame); err != nil || !cageExactKeys(frame, "channel", "req_id", "rpc") {
			fmt.Fprintln(os.Stderr, "cage-gate CG-E202 malformed forward frame")
			return
		}
		if frame["channel"] != "mcp.forward" {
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
