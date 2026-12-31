//go:build linux

package agentid

// Cage gate companion + MCP shim (design §3.1/§3.2, §20.14):
// the gate process owns the MCPWrapper and the gate socket; the
// mcp-shim (forked by pid1-shim) bridges agent stdio JSON-RPC to
// gate-socket frames after an HMAC handshake authenticated by
// cage-bound keys. Supervisor derives keys; the agent never sees
// key material. Transport encryption is NOT implemented in S3
// (socket lives in a 0700 runtime dir, bind-mounted only into
// the cage; session-key derivation deferred — see LIMITATIONS).

import (
	"bufio"
	"context"
	"crypto/ed25519"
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
	cmd.Env = append(os.Environ(), "AGENTID_CAGE_GATE=1")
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
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go cageGateServeConn(conn, cfg, wrapper, priv, kClient, md)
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
	// Handshake stage 0: client_hello.
	typ, payload, err := cageReadFrame(conn)
	if err != nil || typ != 0x01 {
		return
	}
	var hello map[string]any
	if err := json.Unmarshal(payload, &hello); err != nil {
		return
	}
	hm, _ := hello["client_hello"].(map[string]any)
	if hm == nil || hm["cage_id"] != cfg.CageID || hm["mandate_digest"] != cfg.MandateDigest {
		return
	}
	if pv, ok := hm["protocol_version"].(float64); !ok || int(pv) != cfg.ProtocolVersion {
		return
	}
	nonceCHex, _ := hm["nonce_c"].(string)
	nonceC, err := hex.DecodeString(nonceCHex)
	if err != nil || len(nonceC) != 16 {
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
		return
	}
	var proofMsg map[string]any
	if err := json.Unmarshal(payload, &proofMsg); err != nil {
		return
	}
	proofHex, _ := proofMsg["client_proof"].(string)
	proof, err := hex.DecodeString(proofHex)
	if err != nil {
		return
	}
	expect := cageClientProof(kClient, cfg.CageID, nonceC, nonceG, mandateDigest)
	if !hmac.Equal(proof, expect) {
		return
	}
	sig := ed25519.Sign(priv, cageGateProofInput(nonceG, nonceC, cfg.CageID, mandateDigest))
	gp, _ := json.Marshal(map[string]any{"channel": "handshake", "gate_proof": hex.EncodeToString(sig)})
	if err := cageWriteFrame(conn, 0x01, gp); err != nil {
		return
	}
	// Stage 2: mcp.forward frames.
	for {
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 {
			return
		}
		var frame map[string]any
		if err := json.Unmarshal(payload, &frame); err != nil {
			return
		}
		if frame["channel"] != "mcp.forward" {
			return
		}
		rpcMap, _ := frame["rpc"].(map[string]any)
		if rpcMap == nil {
			return
		}
		resp := wrapper.HandleRPC(context.Background(), rpcMap)
		out, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": frame["req_id"], "rpc": resp})
		if err := cageWriteFrame(conn, 0x01, out); err != nil {
			return
		}
	}
}

// cageMCPShimMain is the mcp-shim entry (`__cage-mcp-shim`): bridges
// agent stdio (newline JSON-RPC) to gate-socket mcp.forward frames.
// Lockstep request/response (recorded limitation: pipelining
// clients are serialized, functionally correct).
func cageMCPShimMain() int {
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
		return cageInfraExit
	}
	gc, _ := ch["gate_challenge"].(map[string]any)
	nonceGHex, _ := gc["nonce_g"].(string)
	nonceG, err := hex.DecodeString(nonceGHex)
	if err != nil || len(nonceG) != 16 {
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
		return cageInfraExit
	}
	sigHex, _ := gp["gate_proof"].(string)
	sig, err := hex.DecodeString(sigHex)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pub), cageGateProofInput(nonceG, nonceC, cfg.CageID, md), sig) {
		fmt.Fprintln(os.Stderr, "cage-mcp-shim: gate proof verification failed")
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
		var rpcObj map[string]any
		if jerr := json.Unmarshal(lineBytes, &rpcObj); jerr != nil {
			fmt.Fprintf(os.Stderr, "cage-mcp-shim: bad agent JSON: %v\n", jerr)
			return cageInfraExit
		}
		reqSeq++
		frame, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": reqSeq, "rpc": rpcObj})
		if err := cageWriteFrame(conn, 0x01, frame); err != nil {
			return cageInfraExit
		}
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 {
			return cageInfraExit
		}
		var respFrame map[string]any
		if err := json.Unmarshal(payload, &respFrame); err != nil {
			return cageInfraExit
		}
		rpcResp, _ := respFrame["rpc"].(map[string]any)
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
func cageShimForkMCPShim(spec cageBootstrapSpec, agentCmd *exec.Cmd) (func(), error) {
	keyFd := 4
	if v := os.Getenv(envCageKeyFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			keyFd = n
		}
	}
	kf := os.NewFile(uintptr(keyFd), "cage-key")
	// Inherited memfd shares the supervisor's file offset (at EOF
	// after its write): seek to 0 before reading.
	if _, err := kf.Seek(0, io.SeekStart); err != nil {
		kf.Close()
		return nil, fmt.Errorf("seek key memfd: %w", err)
	}
	kClient := make([]byte, 32)
	if _, err := io.ReadFull(kf, kClient); err != nil {
		kf.Close()
		return nil, fmt.Errorf("read key memfd: %w", err)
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
		return nil, err
	}
	go func() {
		_, _ = cfgW.Write(cfgLine)
		cfgW.Close()
	}()
	readyR, readyW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	agentOutR, agentOutW, err := os.Pipe() // agent stdout -> shim stdin
	if err != nil {
		return nil, err
	}
	agentInR, agentInW, err := os.Pipe() // shim stdout -> agent stdin
	if err != nil {
		return nil, err
	}
	selfPath, err := os.Executable()
	if err != nil {
		return nil, err
	}
	testMode := os.Getenv(envCageTestMode) == "1"
	mcpCmd := exec.Command(selfPath, cageEntryArgs("__cage-mcp-shim", "TestCageMCPShimEntry", testMode)...)
	mcpCmd.Stdin = agentOutR
	mcpCmd.Stdout = agentInW
	mcpCmd.Stderr = os.Stderr
	mcpCmd.ExtraFiles = []*os.File{cfgR, readyW}
	mcpCmd.Env = append(os.Environ(), envCageMCPShim+"=1")
	if err := mcpCmd.Start(); err != nil {
		return nil, fmt.Errorf("mcp-shim spawn: %w", err)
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
			return nil, fmt.Errorf("mcp-shim handshake failed: %w", err)
		}
	case <-time.After(10 * time.Second):
		_ = mcpCmd.Process.Kill()
		return nil, fmt.Errorf("mcp-shim handshake timeout")
	}
	readyR.Close()
	agentCmd.Stdin = agentInR
	agentCmd.Stdout = agentOutW
	cleanup := func() {
		agentInR.Close()
		agentOutW.Close()
	}
	return cleanup, nil
}
