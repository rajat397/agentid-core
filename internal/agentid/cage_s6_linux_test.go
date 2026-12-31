//go:build linux

package agentid

// S6 falsifiers (docs/architecture/cage-design.md §12 S6, §7 receipt rule,
// §20.11-N5): supervisor log chain + gate anchoring, supervisor
// kill-9 tree collapse, killswitch denies all channels.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// cageReadSupLogForTest parses supervisor.log entries.
func cageReadSupLogForTest(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad sup log line: %v", err)
		}
		out = append(out, e)
	}
	return out
}

func cageFindRunSubdir(t *testing.T, receiptDir string) string {
	t.Helper()
	entries, err := os.ReadDir(receiptDir)
	if err != nil {
		t.Fatal(err)
	}
	// Exec sub-cages persist their own run dirs too; the OUTER
	// run's dir is the one holding gate-receipts.jsonl.
	for _, e := range entries {
		if e.IsDir() {
			if _, err := os.Stat(filepath.Join(receiptDir, e.Name(), "gate-receipts.jsonl")); err == nil {
				return filepath.Join(receiptDir, e.Name())
			}
		}
	}
	t.Fatalf("no run subdir with gate-receipts.jsonl under %s", receiptDir)
	return ""
}

func TestCageReceiptsAnchoredChain(t *testing.T) {
	receiptDir := t.TempDir()
	_ = runCageExecProbe(t, func(spec *CageSpec) {
		spec.ReceiptDir = receiptDir
	})
	runDir := cageFindRunSubdir(t, receiptDir)
	supEntries := cageReadSupLogForTest(t, filepath.Join(runDir, "supervisor.log"))
	if len(supEntries) == 0 || supEntries[0]["kind"] != "cage.start" {
		t.Fatalf("supervisor.log first entry=%v, want cage.start first", supEntries)
	}
	// Chain linkage: each prev == previous mac.
	for i := 1; i < len(supEntries); i++ {
		if supEntries[i]["prev"] != supEntries[i-1]["mac"] {
			t.Fatalf("sup chain break at %d: prev=%v want %v", i, supEntries[i]["prev"], supEntries[i-1]["mac"])
		}
	}
	if supEntries[len(supEntries)-1]["kind"] != "cage.session_end" {
		t.Fatalf("supervisor.log last=%v, want cage.session_end", supEntries[len(supEntries)-1])
	}
	startMAC, _ := supEntries[0]["mac"].(string)
	// Gate receipts: anchored cage.start + decision lines present.
	gdata, err := os.ReadFile(filepath.Join(runDir, "gate-receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var gateEntries []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(gdata)), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		gateEntries = append(gateEntries, e)
	}
	if len(gateEntries) == 0 || gateEntries[0]["kind"] != "cage.start" {
		t.Fatalf("gate receipts first=%v, want anchored cage.start", gateEntries)
	}
	fields, _ := gateEntries[0]["fields"].(map[string]any)
	if fields["log_head"] != startMAC {
		t.Fatalf("anchor log_head=%v want cage.start mac %s", fields["log_head"], startMAC)
	}
	// Verify gate signature chain with published key.
	pubPEM, err := os.ReadFile(filepath.Join(runDir, "gate.pub"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pubPEM)
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pub := pubAny.(ed25519.PublicKey)
	prev := ""
	for i, e := range gateEntries {
		sigHex, _ := e["sig"].(string)
		sig, err := hex.DecodeString(sigHex)
		if err != nil {
			t.Fatal(err)
		}
		canonEntry := map[string]any{}
		for k, v := range e {
			if k != "sig" {
				canonEntry[k] = v
			}
		}
		canon, _ := json.Marshal(canonEntry)
		if !ed25519.Verify(pub, canon, sig) {
			t.Fatalf("gate receipt %d signature invalid", i)
		}
		if fmt.Sprint(e["prev"]) != prev {
			t.Fatalf("gate chain break at %d", i)
		}
		prev = sigHex
	}
	kinds := map[string]bool{}
	for _, e := range gateEntries {
		kinds[fmt.Sprint(e["kind"])] = true
	}
	if !kinds["exec.decision"] {
		t.Fatalf("gate receipts missing exec.decision kinds: %v", kinds)
	}
}

// --- kill-9 collapse via CLI subprocess ----------------------------------------

var (
	cageCLIOnce sync.Once
	cageCLIBin  string
	cageCLIErr  error
)

func cageBuildCLIForTest(t *testing.T) string {
	t.Helper()
	cageCLIOnce.Do(func() {
		_, thisFile, _, ok := runtime.Caller(0)
		if !ok {
			cageCLIErr = fmt.Errorf("no caller")
			return
		}
		root := filepath.Dir(filepath.Dir(filepath.Dir(thisFile)))
		out := filepath.Join(os.TempDir(), "agentid-cage-cli-test")
		cmd := exec.Command("go", "build", "-o", out, "./cmd/agentid")
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			cageCLIErr = fmt.Errorf("build: %v\n%s", err, b)
			return
		}
		cageCLIBin = out
	})
	if cageCLIErr != nil {
		t.Fatal(cageCLIErr)
	}
	return cageCLIBin
}

func TestCageSupervisorKill9CollapsesTree(t *testing.T) {
	bin := cageBuildCLIForTest(t)
	ws := t.TempDir()
	cmd := exec.Command(bin, "cage", "run", "--workspace", ws, "--limits", "optional", "--limits-backend", "r3", "--allow-exec", "/usr/bin/sleep",
		"--", "/bin/sh", "-c", "printf x > started.marker; sleep 30")
	cmd.Stdout = &bytes.Buffer{}
	var stderrBuf cageSyncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Wait for agent start marker.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(ws, "started.marker")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("agent never started (stderr=%q)", stderrBuf.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	findSleepPids := func() []int {
		var pids []int
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			pid, err := strconv.Atoi(e.Name())
			if err != nil {
				continue
			}
			b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
			if err != nil {
				continue
			}
			cmdline := strings.ReplaceAll(string(b), "\x00", " ")
			if strings.Contains(cmdline, "sleep 30") {
				pids = append(pids, pid)
			}
		}
		return pids
	}
	var before []int
	for i := 0; i < 50 && len(before) == 0; i++ {
		before = findSleepPids()
		if len(before) == 0 {
			time.Sleep(100 * time.Millisecond)
		}
	}
	if len(before) == 0 {
		t.Fatal("sleep agent pid not found before kill")
	}
	if err := cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	// Poll: sleep pids must vanish (pidns collapse on shim death).
	deadline = time.Now().Add(10 * time.Second)
	for {
		alive := []int{}
		for _, pid := range before {
			if err := syscall.Kill(pid, 0); err != nil {
				continue
			}
			// Zombies are dead (awaiting reaper); treat as gone.
			if st, err := os.ReadFile(filepath.Join("/proc", fmt.Sprint(pid), "stat")); err == nil {
				fields := strings.Fields(string(st))
				if len(fields) > 2 && fields[2] != "Z" {
					alive = append(alive, pid)
				}
			} else {
				alive = append(alive, pid)
			}
		}
		if len(alive) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sleep pids %v survived supervisor kill-9 (tree not collapsed)", alive)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// --- killswitch denies exec + http ----------------------------------------------

func TestCageKillSwitchDeniesChannels(t *testing.T) {
	configPath := cageGateMintConfig(t)
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Corrupt store state -> Check error -> LC-E006 deny (fail-closed).
	if err := os.WriteFile(filepath.Join(dir, "kill-switches.json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper.config.KillSwitches = NewKillSwitchStore(dir, nil)
	if msg := cageKillSwitchHit(wrapper); !strings.Contains(msg, "LC-E006") {
		t.Fatalf("killswitch hit msg=%q want LC-E006 (corrupt state denies)", msg)
	}
	cfg := cageGateConfig{
		CageID: "cage-ks-test", WorkspacePath: t.TempDir(),
		ExecAllow: []CageExecEntry{{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, EffectClass: "write"}},
	}
	frame := map[string]any{"channel": "exec.request", "req_id": 1,
		"argv": []any{"/bin/sh", "-c", "printf EXEC-OK"}, "cwd": "."}
	if _, deny := cageDecideExec(cfg, wrapper, frame); deny != "LC-E006" {
		t.Fatalf("exec decide deny=%q want LC-E006", deny)
	}
	// Buffered HTTP handler also denies LC-E006 (direct call).
	{
		var captured []byte
		head := "GET https://localhost:443/x HTTP/1.1\r\nHost: localhost\r\n\r\n"
		frame := map[string]any{"channel": "http.request", "req_id": 1,
			"head_b64": base64.StdEncoding.EncodeToString([]byte(head)), "body_b64": ""}
		cfg := cageGateConfig{CageID: "cage-ks-test", WorkspacePath: t.TempDir()}
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		cageGateHandleHTTPRequest(cfg, wrapper, priv, nil, frame, func(b []byte) error {
			captured = b
			return nil
		})
		var resp map[string]any
		if err := json.Unmarshal(captured, &resp); err != nil {
			t.Fatalf("bad buffered reply: %v (%s)", err, captured)
		}
		if resp["error_code"] != "LC-E006" {
			t.Fatalf("buffered killswitch reply=%v want LC-E006", resp)
		}
	}
	// Valid active fleet switch (signed) also denies.
	activator, _ := newSigner(t, "cage_ks_activator")
	store := NewKillSwitchStore(t.TempDir(), p4cTrustedKeys(activator))
	if _, err := store.Activate("fleet", p4bPrincipal("alice"), activator); err != nil {
		t.Fatal(err)
	}
	wrapper.config.KillSwitches = store
	if msg := cageKillSwitchHit(wrapper); !strings.Contains(msg, "LC-E006") {
		t.Fatalf("fleet kill switch msg=%q want LC-E006 active", msg)
	}
}

func TestCageProbeEntry(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_PROBE") == "1" {
		os.Exit(cageProbeMain())
	}
}

func TestCageNamespaceProbeClassifies(t *testing.T) {
	if code := cageProbeNamespaces("/nonexistent-cage-bin-xyz", false); code != "CG-E105" {
		t.Fatalf("bogus bin probe code=%q want CG-E105", code)
	}
	if code := cageProbeNamespaces(os.Args[0], true); code != "" {
		t.Fatalf("self probe code=%q want ok (host supports namespaces)", code)
	}
}

func TestCageDigestPairMismatchIsCG_E106(t *testing.T) {
	configPath := cageGateMintConfig(t)
	cfg := cageGateConfig{
		SocketPath:        filepath.Join(t.TempDir(), "gate.sock"),
		CageID:            "cage-e106-test",
		MandateDigest:     cageGateTestDigest(),
		ProtocolVersion:   1,
		KClientHex:        "00",
		GateSignKeyHex:    "00",
		WrapperConfigPath: configPath,
		SupervisorDigest:  strings.Repeat("00", 32),
	}
	_, _, _, err := cageStartGate(os.Args[0], true, cfg, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "CG-E106") {
		t.Fatalf("start err=%v want CG-E106 digest-pair refusal", err)
	}
}

// CONNECT-path denials (SNI peek/ECH/mismatch) must land in the
// SIGNED gate receipt chain as http.decision deny entries, and
// the successful MITM must produce exactly one allow entry.
func TestCageConnectDenialReceipts(t *testing.T) {
	receiptDir := t.TempDir()
	_, _, _, _, _ = runCageEgressProbe(t, func(spec *CageSpec) {
		spec.ReceiptDir = receiptDir
	})
	runDir := cageFindRunSubdir(t, receiptDir)
	data, err := os.ReadFile(filepath.Join(runDir, "gate-receipts.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var denies, mitmAllows int
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var e map[string]any
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		if e["kind"] != "http.decision" {
			continue
		}
		fields, _ := e["fields"].(map[string]any)
		if fields["outcome"] == "deny" {
			denies++
		}
		if fields["mitm"] == true && fields["outcome"] == "allow" {
			mitmAllows++
		}
	}
	if denies == 0 {
		t.Fatalf("no signed http.decision deny entries in gate-receipts.jsonl:\n%s", data)
	}
	if mitmAllows != 1 {
		t.Fatalf("mitm allow entries=%d want exactly 1 (no false allows after denies)", mitmAllows)
	}
}
