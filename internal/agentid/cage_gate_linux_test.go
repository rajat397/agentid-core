package agentid

// S3 cage gate falsifiers (docs/architecture/cage-design.md §12 S3):
// gate socket + handshake + mcp.forward verdict parity;
// foreign-cage handshake rejection; core binary cgo-free.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- entry points -----------------------------------------------------------

func TestCageGateEntry(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_GATE") == "1" {
		os.Exit(cageGateMain())
	}
}

func TestCageMCPShimEntry(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_MCP_SHIM") == "1" {
		os.Exit(cageMCPShimMain())
	}
}

func TestCageMCPProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_MCP_AGENT") != "1" {
		return
	}
	os.Exit(cageMCPProbeMain())
}

var cageMCPProbeRequests = []string{
	`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
	`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}`,
	`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"definitely-not-a-tool","arguments":{}}}`,
}

func cageMCPProbeMain() int {
	out := bufio.NewWriter(os.Stdout)
	in := bufio.NewReader(os.Stdin)
	responses := []string{}
	for _, req := range cageMCPProbeRequests {
		fmt.Fprintln(out, req)
		out.Flush()
		line, err := in.ReadString('\n')
		if err != nil {
			responses = append(responses, "READERR:"+err.Error())
			break
		}
		responses = append(responses, strings.TrimSpace(line))
	}
	js, _ := json.Marshal(responses)
	fmt.Fprintf(os.Stderr, "CAGE_MCP_REPORT=%s\n", js)
	return 0
}

// --- harness -----------------------------------------------------------------

func cageGateMintConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	return filepath.Join(dir, "mcp.json")
}

func cageGateTestDigest() string {
	h := sha256.Sum256([]byte("cage-s3-test-mandate"))
	return hex.EncodeToString(h[:])
}

func runCageGateProbe(t *testing.T) ([]map[string]any, string) {
	t.Helper()
	configPath := cageGateMintConfig(t)
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: t.TempDir(),
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageMCPProbeEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/usr/bin:/bin",
			"HOME=/home/rajat",
			"CAGE_MCP_AGENT=1",
		},
		EnvAllow:       []string{"CAGE_MCP_AGENT"},
		LimitsOptional: true,
		ExecAllow:      []string{"/bin/sh"},
		Stdout:         &stdout,
		Stderr:         &stderr,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-s3-test",
			MandateDigest: cageGateTestDigest(),
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	code, err := RunCage(ctx, spec)
	if err != nil {
		t.Fatalf("RunCage code=%d err=%v\nstdout:\n%s\nstderr:\n%s", code, err, stdout.String(), stderr.String())
	}
	if code != 0 {
		t.Fatalf("agent exit code=%d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_MCP_REPORT=") {
			var raws []string
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_MCP_REPORT=")), &raws); err != nil {
				t.Fatalf("bad report json: %v", err)
			}
			resps := make([]map[string]any, 0, len(raws))
			for _, r := range raws {
				var m map[string]any
				if err := json.Unmarshal([]byte(r), &m); err != nil {
					t.Fatalf("bad response json %q: %v", r, err)
				}
				resps = append(resps, m)
			}
			return resps, configPath
		}
	}
	t.Fatalf("no CAGE_MCP_REPORT in output:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	return nil, configPath
}

// --- falsifiers ---------------------------------------------------------------

func TestCageMCPForwardVerdictParity(t *testing.T) {
	resps, configPath := runCageGateProbe(t)
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(resps) != len(cageMCPProbeRequests) {
		t.Fatalf("responses=%d, want %d (%v)", len(resps), len(cageMCPProbeRequests), resps)
	}
	for i, raw := range cageMCPProbeRequests {
		var req map[string]any
		if err := json.Unmarshal([]byte(raw), &req); err != nil {
			t.Fatal(err)
		}
		direct := wrapper.HandleRPC(context.Background(), req)
		cageResp := resps[i]
		_, directHasResult := direct["result"]
		_, cageHasResult := cageResp["result"]
		_, directHasError := direct["error"]
		_, cageHasError := cageResp["error"]
		if directHasResult != cageHasResult || directHasError != cageHasError {
			t.Fatalf("request %d verdict mismatch: direct(result=%v error=%v) cage(result=%v error=%v)\ndirect=%v\ncage=%v",
				i, directHasResult, directHasError, cageHasResult, cageHasError, direct, cageResp)
		}
	}
	// tools/list must succeed through the cage (HandleRPC advertises
	// names); initialize is method-not-found on BOTH sides (parity
	// loop above already asserts equality for it).
	if _, ok := resps[0]["result"]; !ok {
		t.Fatalf("tools/list through cage has no result: %v", resps[0])
	}
	// At least the unknown-tool call must be an error through the cage.
	if _, ok := resps[2]["error"]; !ok {
		t.Fatalf("unknown-tool call through cage has no error: %v", resps[2])
	}
}

func TestCageHandshakeRejectsForeignCage(t *testing.T) {
	configPath := cageGateMintConfig(t)
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "gate.sock")
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kClient := make([]byte, 32)
	if _, err := rand.Read(kClient); err != nil {
		t.Fatal(err)
	}
	cfg := cageGateConfig{
		SocketPath:        sockPath,
		CageID:            "cage-real",
		MandateDigest:     cageGateTestDigest(),
		ProtocolVersion:   1,
		KClientHex:        hex.EncodeToString(kClient),
		GateSignKeyHex:    hex.EncodeToString(priv.Seed()),
		WrapperConfigPath: configPath,
	}
	ctl, _, gateCmd, err := cageStartGate(os.Args[0], true, cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("start gate: %v", err)
	}
	defer func() {
		_, _ = ctl.WriteString("SHUTDOWN\n")
		_ = gateCmd.Process.Kill()
		_ = gateCmd.Wait()
	}()

	tryHandshake := func(cageID string) (proofOK bool, closed bool) {
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial gate: %v", err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		nonceC := make([]byte, 16)
		rand.Read(nonceC)
		hello := map[string]any{"channel": "handshake", "client_hello": map[string]any{
			"cage_id": cageID, "mandate_digest": cageGateTestDigest(),
			"protocol_version": 1, "nonce_c": hex.EncodeToString(nonceC),
		}}
		hb, _ := json.Marshal(hello)
		if err := cageWriteFrame(conn, 0x01, hb); err != nil {
			return false, true
		}
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 {
			return false, true
		}
		var ch map[string]any
		if err := json.Unmarshal(payload, &ch); err != nil {
			return false, true
		}
		gc, _ := ch["gate_challenge"].(map[string]any)
		nonceGHext, _ := gc["nonce_g"].(string)
		nonceG, _ := hex.DecodeString(nonceGHext)
		md, _ := hex.DecodeString(cageGateTestDigest())
		mac := hmac.New(sha256.New, kClient)
		mac.Write([]byte(cageID))
		mac.Write(nonceC)
		mac.Write(nonceG)
		mac.Write(md)
		proof := map[string]any{"channel": "handshake", "client_proof": hex.EncodeToString(mac.Sum(nil))}
		pb, _ := json.Marshal(proof)
		if err := cageWriteFrame(conn, 0x01, pb); err != nil {
			return false, true
		}
		typ, payload, err = cageReadFrame(conn)
		if err != nil || typ != 0x01 {
			return false, true
		}
		var gp map[string]any
		if err := json.Unmarshal(payload, &gp); err != nil {
			return false, true
		}
		sigHex, _ := gp["gate_proof"].(string)
		sig, _ := hex.DecodeString(sigHex)
		h := sha256.New()
		h.Write(nonceG)
		h.Write(nonceC)
		h.Write([]byte(cageID))
		h.Write(md)
		return ed25519.Verify(pub, h.Sum(nil), sig), false
	}

	if ok, closed := tryHandshake("cage-foreign"); ok || !closed {
		t.Fatalf("foreign cage handshake: proofOK=%v closed=%v, want rejected+closed", ok, closed)
	}
	if ok, closed := tryHandshake("cage-real"); !ok {
		t.Fatalf("real cage handshake: proofOK=%v closed=%v, want verified proof", ok, closed)
	}
}

func TestCageCoreBinaryCGOFree(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Skip("cannot locate source file")
	}
	root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
	out := filepath.Join(t.TempDir(), "agentid-cgofree")
	cmd := exec.Command("go", "build", "-o", out, "./cmd/agentid")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("CGO_ENABLED=0 build of core binary failed: %v\n%s", err, b)
	}
	vout, err := exec.Command(out, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(vout), "agentid") {
		t.Fatalf("cgofree binary version check: out=%q err=%v", vout, err)
	}
}
