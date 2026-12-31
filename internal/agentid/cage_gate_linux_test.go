//go:build linux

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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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
	`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"lookup_ticket","arguments":{"ticket_id":"T-1"}}}`,
	`{"jsonrpc":"2.0","id":5,"method":"tools/call","principal":"spoofed-admin","params":{"name":"lookup_ticket","arguments":{"ticket_id":"T-1"}}}`,
}

func cageFindShimPid() int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "TestCageMCPShimEntry") || strings.Contains(string(b), "__cage-mcp-shim") {
			return pid
		}
	}
	return -1
}

func cageMCPProbeShimEnvironErr() string {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return "err:readdir:" + err.Error()
	}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "TestCageMCPShimEntry") || strings.Contains(string(b), "__cage-mcp-shim") {
			st, serr := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
			if serr != nil {
				return "err:status:" + serr.Error()
			}
			var hits []string
			for _, line := range strings.Split(string(st), "\n") {
				if strings.HasPrefix(line, "Dumpable:") || strings.HasPrefix(line, "Uid:") || strings.HasPrefix(line, "Name:") {
					hits = append(hits, line)
				}
			}
			if _, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ")); err != nil {
				return "err:" + strings.Join(hits, "|") + " " + err.Error()
			}
			return "READABLE " + strings.Join(hits, "|")
		}
	}
	return "notfound"
}

func cageMCPProbeMain() int {
	if os.Getenv("CAGE_KILL_SHIM") == "1" {
		pid := cageFindShimPid()
		fmt.Fprintf(os.Stderr, "KILLED_SHIM pid=%d\n", pid)
		if pid > 0 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(30 * time.Second)
		return 0
	}
	fmt.Fprintf(os.Stderr, "CAGE_SHIM_ENVIRON=%s\n", cageMCPProbeShimEnvironErr())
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
		if os.Getenv("CAGE_AGENT_SIGTERM") == "1" {
			_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
			time.Sleep(5 * time.Second)
		}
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

func runCageGateProbe(t *testing.T) ([]map[string]any, string, string) {
	t.Helper()
	configPath := cageGateMintConfig(t)
	// Patch the first tool's downstream to a local stub so the
	// allowed tools/call exercises a REAL gated downstream call
	// (receipted) identically on direct and cage paths.
	var stubAuth atomic.Value // string
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stubAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ticket_id":"T-1","status":"ok"}`))
	}))
	t.Cleanup(func() {
		if v, _ := stubAuth.Load().(string); !strings.Contains(v, "test-token") {
			t.Errorf("downstream stub Authorization = %q, want containing test-token (credential presentation broken)", v)
		}
	})
	t.Cleanup(stub.Close)
	t.Setenv("TRYIT_DOWNSTREAM_TOKEN", "test-token")
	{
		data, err := os.ReadFile(configPath)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		tools, _ := doc["tools"].([]any)
		if len(tools) == 0 {
			t.Fatal("mint config has no tools")
		}
		tools[0].(map[string]any)["downstream_url"] = stub.URL + "/"
		patched, _ := json.Marshal(doc)
		if err := os.WriteFile(configPath, patched, 0o644); err != nil {
			t.Fatal(err)
		}
	}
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
			shimEnv := ""
			for _, l := range strings.Split(stderr.String(), "\n") {
				if strings.HasPrefix(l, "CAGE_SHIM_ENVIRON=") {
					shimEnv = strings.TrimPrefix(l, "CAGE_SHIM_ENVIRON=")
				}
			}
			return resps, configPath, shimEnv
		}
	}
	t.Fatalf("no CAGE_MCP_REPORT in output:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	return nil, configPath, ""
}

// --- falsifiers ---------------------------------------------------------------

func cageFindReceiptID(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if k == "receipt_id" {
				return true
			}
			if cageFindReceiptID(val) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if cageFindReceiptID(e) {
				return true
			}
		}
	}
	return false
}

func cageToolNames(resp map[string]any) []string {
	res, _ := resp["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	names := []string{}
	for _, it := range tools {
		if m, ok := it.(map[string]any); ok {
			if n, ok := m["name"].(string); ok {
				names = append(names, n)
			}
		}
	}
	sort.Strings(names)
	return names
}

func TestCageMCPForwardVerdictParity(t *testing.T) {
	resps, configPath, shimEnviron := runCageGateProbe(t)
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
		// Deep parity: id echo, error code, tool names, receipt presence.
		if fmt.Sprint(direct["id"]) != fmt.Sprint(cageResp["id"]) {
			t.Fatalf("request %d id mismatch: direct=%v cage=%v", i, direct["id"], cageResp["id"])
		}
		if directHasError {
			dErr, _ := direct["error"].(map[string]any)
			cErr, _ := cageResp["error"].(map[string]any)
			if fmt.Sprint(dErr["code"]) != fmt.Sprint(cErr["code"]) {
				t.Fatalf("request %d error code mismatch: direct=%v cage=%v", i, dErr["code"], cErr["code"])
			}
		}
		if i == 0 {
			dn, cn := cageToolNames(direct), cageToolNames(cageResp)
			if strings.Join(dn, ",") != strings.Join(cn, ",") || len(dn) == 0 {
				t.Fatalf("tools/list names mismatch: direct=%v cage=%v", dn, cn)
			}
		}
		if cageFindReceiptID(direct) != cageFindReceiptID(cageResp) {
			t.Fatalf("request %d receipt_id presence mismatch: direct=%v cage=%v", i, direct, cageResp)
		}
	}
	if shimEnviron == "READABLE" || shimEnviron == "notfound" || shimEnviron == "" {
		t.Fatalf("mcp-shim environ probe = %q, want permission-denied style err (dumpable=0)", shimEnviron)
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
	// The allowed downstream call must succeed through the cage.
	if _, ok := resps[3]["result"]; !ok {
		t.Fatalf("allowed lookup_ticket call through cage has no result: %v", resps[3])
	}
	// Principal-injected call: gate strips top-level principal
	// fields; result must match the clean call's success.
	if _, ok := resps[4]["result"]; !ok {
		t.Fatalf("principal-injected call has no result (stripping broke the call?): %v", resps[4])
	}
}

// TestCageMCPForwardRepeatStable: simultaneous-exit ordering must
// never false-fire CG-E110 (shim reap race regression loop).
func TestCageMCPForwardRepeatStable(t *testing.T) {
	for i := 0; i < 5; i++ {
		resps, _, _ := runCageGateProbe(t)
		if _, ok := resps[0]["result"]; !ok {
			t.Fatalf("iteration %d: tools/list through cage failed: %v", i, resps[0])
		}
	}
}

// cageSyncBuffer is a mutex-guarded buffer for racing
// gate-stderr writers vs test pollers.
type cageSyncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *cageSyncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *cageSyncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func cageSelfDigest(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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
		SupervisorDigest:  cageSelfDigest(t),
		AllowAnyPeer:      true, // test-process dials are not shim processes (enforcement falsified separately)
		SocketPath:        sockPath,
		CageID:            "cage-real",
		MandateDigest:     cageGateTestDigest(),
		ProtocolVersion:   1,
		KClientHex:        hex.EncodeToString(kClient),
		GateSignKeyHex:    hex.EncodeToString(priv.Seed()),
		WrapperConfigPath: configPath,
	}
	var gateLog cageSyncBuffer
	ctl, _, gateCmd, err := cageStartGate(os.Args[0], true, cfg, &gateLog)
	if err != nil {
		t.Fatalf("start gate: %v", err)
	}
	defer func() {
		_ = cageControlWriteFrame(ctl, 0x01, []byte(`{"channel":"control.shutdown"}`), nil)
		_ = gateCmd.Process.Kill()
		_ = gateCmd.Wait()
	}()

	// tryHandshake runs hello/challenge/proof; tamper=true flips a
	// byte in the first sealed frame after a valid handshake.
	tryHandshake := func(cageID string, version int, badProof, tamper bool) (proofOK bool, closed bool) {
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
			"protocol_version": version, "nonce_c": hex.EncodeToString(nonceC),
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
		if ch["error_code"] != nil {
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
		proofBytes := mac.Sum(nil)
		if badProof {
			proofBytes = make([]byte, 32)
		}
		proof := map[string]any{"channel": "handshake", "client_proof": hex.EncodeToString(proofBytes)}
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
		if gp["error_code"] != nil {
			return false, true // coded refusal frame, then gate closes
		}
		sigHex, _ := gp["gate_proof"].(string)
		sig, _ := hex.DecodeString(sigHex)
		h := sha256.New()
		h.Write(nonceG)
		h.Write(nonceC)
		h.Write([]byte(cageID))
		h.Write(md)
		if !ed25519.Verify(pub, h.Sum(nil), sig) {
			return false, false
		}
		if !tamper {
			return true, false
		}
		// Tamper: one flipped byte in a sealed frame must close.
		c2sKey, _, serr := cageSessionKeys(kClient, nonceC, nonceG, cageID)
		if serr != nil {
			t.Fatal(serr)
		}
		gcm, serr := cageAEAD(c2sKey)
		if serr != nil {
			t.Fatal(serr)
		}
		var buf bytes.Buffer
		plain, _ := json.Marshal(map[string]any{"channel": "mcp.forward", "req_id": 1, "rpc": map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}})
		if err := cageWriteSealed(&buf, gcm, plain); err != nil {
			t.Fatal(err)
		}
		body := buf.Bytes()
		body[len(body)-1] ^= 0xff
		// body currently holds full frame w/ header from a buffer-
		// only write? cageWriteSealed writes header+type+body to buf;
		// send raw header-stripped: easier to write frame manually.
		_ = body
		var raw bytes.Buffer
		nonce := make([]byte, gcm.NonceSize())
		rand.Read(nonce)
		sealed := append(nonce, gcm.Seal(nil, nonce, plain, nil)...)
		sealed[len(sealed)-1] ^= 0xff
		if err := cageWriteFrame(&raw, 0x02, sealed); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(raw.Bytes()); err != nil {
			return true, true
		}
		_, _, err = cageReadFrame(conn)
		return true, err != nil
	}

	if ok, closed := tryHandshake("cage-foreign", 1, false, false); ok || !closed {
		t.Fatalf("foreign cage handshake: proofOK=%v closed=%v, want rejected+closed", ok, closed)
	}
	if ok, closed := tryHandshake("cage-real", 2, false, false); ok || !closed {
		t.Fatalf("version-2 handshake: proofOK=%v closed=%v, want rejected+closed", ok, closed)
	}
	if ok, closed := tryHandshake("cage-real", 1, true, false); ok || !closed {
		t.Fatalf("bad-proof handshake: proofOK=%v closed=%v, want rejected+closed", ok, closed)
	}
	if ok, closed := tryHandshake("cage-real", 1, false, false); !ok {
		t.Fatalf("real cage handshake: proofOK=%v closed=%v, want verified proof", ok, closed)
	}
	if _, closed := tryHandshake("cage-real", 1, false, true); !closed {
		t.Fatal("tampered sealed frame: gate did not close connection")
	}
	// Version 1.9 (float): int-exact parse must reject CG-E202.
	{
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		rawHello := fmt.Sprintf(`{"channel":"handshake","client_hello":{"cage_id":"cage-real","mandate_digest":"%s","protocol_version":1.9,"nonce_c":"%s"}}`, cageGateTestDigest(), strings.Repeat("ab", 16))
		_ = cageWriteFrame(conn, 0x01, []byte(rawHello))
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 || !strings.Contains(string(payload), "CG-E202") {
			t.Fatalf("version 1.9: got typ=%d err=%v payload=%s, want CG-E202 refusal", typ, err, payload)
		}
	}
	// Version 1.9 (float): int-exact parse must reject CG-E202.
	{
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		rawHello := fmt.Sprintf(`{"channel":"handshake","client_hello":{"cage_id":"cage-real","mandate_digest":"%s","protocol_version":1.9,"nonce_c":"%s"}}`, cageGateTestDigest(), strings.Repeat("ab", 16))
		_ = cageWriteFrame(conn, 0x01, []byte(rawHello))
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 || !strings.Contains(string(payload), "CG-E202") {
			t.Fatalf("version 1.9: got typ=%d err=%v payload=%s, want CG-E202 refusal", typ, err, payload)
		}
	}
	// Oversize: header advertising >cap length must close + CG-E201.
	{
		conn, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], cageFrameMax+1)
		_, _ = conn.Write(hdr[:])
		typ, payload, err := cageReadFrame(conn)
		if err != nil || typ != 0x01 || !strings.Contains(string(payload), "CG-E201") {
			t.Fatalf("oversize frame: want CG-E201 error frame then close, got typ=%d err=%v payload=%s", typ, err, payload)
		}
		if _, _, err := cageReadFrame(conn); err == nil {
			t.Fatal("oversize frame: gate did not close connection after CG-E201")
		}
	}
	// Coded logs must have reached gate stderr.
	deadline := time.Now().Add(3 * time.Second)
	for {
		logs := gateLog.String()
		if strings.Contains(logs, "CG-E202") && strings.Contains(logs, "CG-E201") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gate log missing CG-E201/CG-E202 codes:\n%s", logs)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestCageSealedMemfd(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	f, err := cageSealedKeyMemfd(key)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := cageVerifySealedMemfd(f); err != nil {
		t.Fatalf("verify seals: %v", err)
	}
	if _, err := f.WriteAt([]byte("x"), 0); err == nil {
		t.Fatal("write after seal succeeded, want EPERM")
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(key))
	if _, err := io.ReadFull(f, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != string(key) {
		t.Fatalf("key roundtrip mismatch: %q", got)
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

func cageFindGatePid() int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil {
			continue
		}
		if strings.Contains(string(b), "TestCageGateEntry") || strings.Contains(string(b), "__cage-gate") {
			return pid
		}
	}
	return -1
}

func TestCageGateDeathDetected(t *testing.T) {
	configPath := cageGateMintConfig(t)
	ws := t.TempDir()
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > started.marker; sleep 30"},
		LimitsOptional: true,
		ExecAllow:      []string{"/bin/sh", "/usr/bin/sleep"},
		Stdout:         &stdout,
		Stderr:         &stderr,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-death-test",
			MandateDigest: cageGateTestDigest(),
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := RunCage(ctx, spec)
		done <- err
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(ws, "started.marker")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("agent never started (stderr=%q)", stderr.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	gatePid := cageFindGatePid()
	if gatePid <= 0 {
		t.Fatalf("gate pid not found")
	}
	if err := syscall.Kill(gatePid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		var ce *CageError
		if !errors.As(err, &ce) || ce.Code != "CG-E110" {
			t.Fatalf("err=%v, want CG-E110 gate-death (stderr=%q)", err, stderr.String())
		}
	case <-time.After(25 * time.Second):
		t.Fatal("RunCage did not return after gate death (control-eof detection missing)")
	}
}

func TestCageShimDeathDetected(t *testing.T) {
	configPath := cageGateMintConfig(t)
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: t.TempDir(),
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageMCPProbeEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/usr/bin:/bin",
			"CAGE_MCP_AGENT=1",
			"CAGE_KILL_SHIM=1",
		},
		EnvAllow:       []string{"CAGE_MCP_AGENT", "CAGE_KILL_SHIM"},
		LimitsOptional: true,
		Stdout:         &stdout,
		Stderr:         &stderr,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-shimdeath-test",
			MandateDigest: cageGateTestDigest(),
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	start := time.Now()
	_, err := RunCage(ctx, spec)
	var ce *CageError
	if !errors.As(err, &ce) || ce.Code != "CG-E110" {
		t.Fatalf("err=%v, want CG-E110 shim-death (stderr=%q)", err, stderr.String())
	}
	if el := time.Since(start); el > 25*time.Second {
		t.Fatalf("shim-death detection took %v, want bounded (<25s)", el)
	}
	if !strings.Contains(stderr.String(), "KILLED_SHIM") {
		t.Fatalf("agent kill marker missing (stderr=%q)", stderr.String())
	}
}

func TestCageGateConnectionCap(t *testing.T) {
	configPath := cageGateMintConfig(t)
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "gate.sock")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kClient := make([]byte, 32)
	_, _ = rand.Read(kClient)
	cfg := cageGateConfig{
		SupervisorDigest:  cageSelfDigest(t),
		SocketPath:        sockPath,
		CageID:            "cage-cap-test",
		MandateDigest:     cageGateTestDigest(),
		ProtocolVersion:   1,
		KClientHex:        hex.EncodeToString(kClient),
		GateSignKeyHex:    hex.EncodeToString(priv.Seed()),
		WrapperConfigPath: configPath,
	}
	var gateLog bytes.Buffer
	ctl, _, gateCmd, err := cageStartGate(os.Args[0], true, cfg, &gateLog)
	if err != nil {
		t.Fatalf("start gate: %v", err)
	}
	defer func() {
		_ = cageControlWriteFrame(ctl, 0x01, []byte(`{"channel":"control.shutdown"}`), nil)
		_ = gateCmd.Process.Kill()
		_ = gateCmd.Wait()
	}()
	var conns []net.Conn
	for i := 0; i < 11; i++ {
		c, err := net.Dial("unix", sockPath)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	closed := 0
	for _, c := range conns {
		c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
		buf := make([]byte, 1)
		_, err := c.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // still-open slot holder
			}
			closed++
		}
	}
	if closed < 3 {
		t.Fatalf("only %d excess conns closed by cap (want >=3 of 11 with cap 8)", closed)
	}
}

func TestCageGateMandateAnchoring(t *testing.T) {
	configPath := cageGateMintConfig(t)
	// Stamp a known mandate digest into the wrapper config.
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	wantDigest := strings.Repeat("aa", 32)
	doc["mandate_digest"] = wantDigest
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kClient := make([]byte, 32)
	_, _ = rand.Read(kClient)
	mkCfg := func(digest string) cageGateConfig {
		return cageGateConfig{
			SupervisorDigest:  cageSelfDigest(t),
			SocketPath:        filepath.Join(t.TempDir(), "gate.sock"),
			CageID:            "cage-anchor-test",
			MandateDigest:     digest,
			ProtocolVersion:   1,
			KClientHex:        hex.EncodeToString(kClient),
			GateSignKeyHex:    hex.EncodeToString(priv.Seed()),
			WrapperConfigPath: configPath,
		}
	}
	var gateLog bytes.Buffer
	// Mismatch: gate must refuse before READY.
	if ctl, _, cmd, err := cageStartGate(os.Args[0], true, mkCfg(strings.Repeat("bb", 32)), &gateLog); err == nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		ctl.Close()
		t.Fatal("mismatched mandate digest: gate started, want refused pre-READY")
	}
	if !strings.Contains(gateLog.String(), "CG-E108") {
		t.Fatalf("mismatch log missing CG-E108:\n%s", gateLog.String())
	}
	// Match: gate starts.
	ctl, _, cmd, err := cageStartGate(os.Args[0], true, mkCfg(wantDigest), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("matching digest: start failed: %v", err)
	}
	_ = cageControlWriteFrame(ctl, 0x01, []byte(`{"channel":"control.shutdown"}`), nil)
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

// Signaled-agent simultaneous exit: agent dies by signal right
// as the shim exits cleanly (stdin EOF). Pid1 must report the
// AGENT's signal (128+15=143), never the shim's clean exit.
func TestCageAgentSignaledExitAttribution(t *testing.T) {
	configPath := cageGateMintConfig(t)
	for i := 0; i < 3; i++ {
		var stdout, stderr bytes.Buffer
		spec := CageSpec{
			Workspace: t.TempDir(),
			AgentArgv: []string{os.Args[0], "-test.run=^TestCageMCPProbeEntry$", "-test.v=false"},
			HostEnv: []string{
				"PATH=/usr/bin:/bin",
				"CAGE_MCP_AGENT=1",
				"CAGE_AGENT_SIGTERM=1",
			},
			EnvAllow:       []string{"CAGE_MCP_AGENT", "CAGE_AGENT_SIGTERM"},
			LimitsOptional: true,
			Stdout:         &stdout,
			Stderr:         &stderr,
			Gate: &CageGateSpec{
				ConfigPath:    configPath,
				CageID:        "cage-sig-test",
				MandateDigest: cageGateTestDigest(),
			},
		}
		code, err := RunCage(context.Background(), spec)
		if err != nil {
			t.Fatalf("iter %d: err=%v (stderr=%q)", i, err, stderr.String())
		}
		if code != 143 {
			t.Fatalf("iter %d: code=%d, want 143 (128+SIGTERM agent-attributed)", i, code)
		}
	}
}
