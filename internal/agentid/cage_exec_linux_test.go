//go:build linux

package agentid

// S4 exec-service falsifiers (docs/architecture/cage-design.md §3.3, §20.14):
// compound reject, allowlist/prefix, cwd jail, timeout, truncation,
// env filtering, gate_access fd, taint join, token replay.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"time"
)

// --- probe agent (inside cage, speaks exec.request via mcp-shim) -----------

var cageExecProbeRequests = []map[string]any{
	{"channel": "exec.request", "req_id": 1, "argv": []string{"/bin/sh", "-c", "printf EXEC-OK"}, "cwd": ".", "timeout_s": 5},
	{"channel": "exec.request", "req_id": 2, "argv": []string{"/bin/sh", "-c", "echo hi; touch x"}, "cwd": "."},
	{"channel": "exec.request", "req_id": 3, "argv": []string{"/usr/bin/true"}, "cwd": "."},
	{"channel": "exec.request", "req_id": 4, "argv": []string{"/bin/sh", "-c", "printf OTHER"}, "cwd": "."},
	{"channel": "exec.request", "req_id": 5, "argv": []string{"/bin/sh", "-c", "printf EXEC-OK"}, "cwd": "../outside"},
	{"channel": "exec.request", "req_id": 6, "argv": []string{"/usr/bin/env"}, "cwd": ".", "env_add": map[string]string{"FOO": "bar", "SECRET_X": "nope"}},
	{"channel": "exec.request", "req_id": 7, "argv": []string{"/bin/sh", "-c", "sleep 5"}, "cwd": ".", "timeout_s": 1},
	{"channel": "exec.request", "req_id": 10, "argv": []string{"/bin/sh", "-c", "printf EXEC-OK", "EXTRA"}, "cwd": "."},
	{"channel": "exec.request", "req_id": 11, "argv": []string{"sh", "-c", "printf EXEC-OK"}, "cwd": "."},
	{"channel": "exec.request", "req_id": 12, "argv": []string{"/bin/sh", "-c", "printf INTERP; printf OK"}, "cwd": "."},
}

func TestCageExecProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_EXEC_AGENT") != "1" {
		return
	}
	os.Exit(cageExecProbeMain())
}

func cageExecProbeMain() int {
	if os.Getenv("CAGE_EXEC_SUBSET") == "flood" {
		cageExecProbeRequests = []map[string]any{
			{"channel": "exec.request", "req_id": 1, "argv": []string{"/bin/sh", "-c", "i=0; while [ $i -lt 200 ]; do printf X; printf Y >&2; i=$((i+1)); done"}, "cwd": "."},
		}
	}
	if mode := os.Getenv("CAGE_EXEC_SUBSET"); mode == "timeout1" || mode == "timeout2" {
		sleepReq := map[string]any{"channel": "exec.request", "req_id": 1, "argv": []string{"/usr/bin/sleep", "5"}, "cwd": "."}
		if mode == "timeout1" {
			sleepReq["timeout_s"] = 1
			// Second request: write-effect exec after the timed-out
			// sleep must TN-deny (timeout output taints principal).
			cageExecProbeRequests = []map[string]any{
				sleepReq,
				{"channel": "exec.request", "req_id": 2, "argv": []string{"/bin/sh", "-c", "printf EXEC-OK"}, "cwd": "."},
			}
		} else {
			cageExecProbeRequests = []map[string]any{
				sleepReq,
				{"channel": "exec.request", "req_id": 2, "argv": []string{"/usr/bin/env"}, "cwd": ".", "max_output_bytes": 16},
			}
		}
	}
	if p := os.Getenv("CAGE_FDPROBE_PATH"); p != "" && os.Getenv("CAGE_EXEC_SUBSET") == "" {
		cageExecProbeRequests = append(cageExecProbeRequests,
			map[string]any{"channel": "exec.request", "req_id": 8, "argv": []string{p, "withfd"}, "cwd": "."},
			map[string]any{"channel": "exec.request", "req_id": 9, "argv": []string{p, "nofd"}, "cwd": "."},
		)
	}
	if p := os.Getenv("CAGE_FDPROBE2_PATH"); p != "" && os.Getenv("CAGE_EXEC_SUBSET") == "" {
		cageExecProbeRequests = append(cageExecProbeRequests,
			map[string]any{"channel": "exec.request", "req_id": 13, "argv": []string{p, "withfd"}, "cwd": "."},
		)
	}
	out := bufio.NewWriter(os.Stdout)
	in := bufio.NewReader(os.Stdin)
	results := []map[string]any{}
	for _, req := range cageExecProbeRequests {
		line, _ := json.Marshal(req)
		fmt.Fprintln(out, string(line))
		out.Flush()
		respLine, err := in.ReadString('\n')
		if err != nil {
			results = append(results, map[string]any{"read_err": err.Error()})
			break
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(respLine), &m); err != nil {
			results = append(results, map[string]any{"bad_json": respLine})
			continue
		}
		results = append(results, m)
	}
	js, _ := json.Marshal(results)
	fmt.Fprintf(os.Stderr, "CAGE_EXEC_REPORT=%s\n", js)
	return 0
}

// --- fd probe (runs as exec child) ------------------------------------------

// --- fdprobe binary builder (tiny Go program, built once per test) ----------

const cageFDProbeSrc = `package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func main() {
	mode := "read"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	if mode == "nofd" {
		if _, err := os.Stat("/proc/self/fd/4"); err != nil {
			c, derr := net.DialTimeout("unix", "/run/agentid/gate.sock", 2*time.Second)
			if derr != nil {
				fmt.Println("FDPROBE-NOSOCK")
			} else {
				c.Close()
				fmt.Println("FDPROBE-SOCKOPEN")
			}
			return
		}
		fmt.Println("FDPROBE-HASFD")
		return
	}
	if _, err := os.Stat("/proc/self/fd/4"); err != nil {
		fmt.Println("FDPROBE-NOFD")
		return
	}
	f := os.NewFile(4, "gate-fd")
	if f == nil {
		fmt.Println("FDPROBE-NOFD")
		return
	}
	// Handshake-free frame on the registered exec fd.
	req := "{\"channel\":\"mcp.forward\",\"req_id\":99,\"rpc\":{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"tools/list\"}}\n"
	if _, err := f.WriteString(req); err != nil {
		fmt.Println("FDPROBE-WRITEERR")
		return
	}
	_ = f.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(f).ReadString('\n')
	if err != nil {
		fmt.Println("FDPROBE-READERR")
		return
	}
	_ = line
	fmt.Println("FDPROBE-OK")
	_ = syscall.Getpid
}
`

func cageBuildFDProbe(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte(cageFDProbeSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fdprobe")
	cmd := exec.Command("go", "build", "-o", bin, src)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fdprobe: %v\n%s", err, out)
	}
	return bin
}

// --- harness ------------------------------------------------------------------

func runCageExecProbe(t *testing.T, mutate func(*CageSpec)) []map[string]any {
	t.Helper()
	configPath := cageGateMintConfig(t)
	fdprobe := cageBuildFDProbe(t)
	fdprobe2 := filepath.Join(filepath.Dir(fdprobe), "fdprobe2")
	if data, err := os.ReadFile(fdprobe); err == nil {
		_ = os.WriteFile(fdprobe2, data, 0o755)
	}
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: t.TempDir(),
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageExecProbeEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/usr/bin:/bin",
			"CAGE_EXEC_AGENT=1",
			"CAGE_FDPROBE_PATH=" + fdprobe,
			"CAGE_FDPROBE2_PATH=" + fdprobe2,
		},
		EnvAllow:       []string{"CAGE_EXEC_AGENT", "CAGE_FDPROBE_PATH", "CAGE_FDPROBE2_PATH"},
		LimitsOptional: true,
		ExecAllow:      []string{"/bin/sh"},
		Stdout:         &stdout,
		Stderr:         &stderr,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-s4-test",
			MandateDigest: cageGateTestDigest(),
			ExecAllow: []CageExecEntry{
				{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, EffectClass: "write", TimeoutS: 5},
				{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "sleep 5"}, EffectClass: "write", TimeoutS: 1},
				{Binary: "/usr/bin/env", ArgvPrefix: []string{"/usr/bin/env"}, EffectClass: "read", EnvAllow: []string{"FOO"}},
				{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, DenyArgvPrefix: [][]string{{"/bin/sh", "-c", "printf EXEC-OK", "EXTRA"}}, EffectClass: "write"},
				{Binary: fdprobe, ArgvPrefix: []string{fdprobe, "withfd"}, EffectClass: "read", GateAccess: boolp(true)},
				{Binary: fdprobe, ArgvPrefix: []string{fdprobe}, EffectClass: "read", GateAccess: boolp(false)},
				{Binary: fdprobe, ArgvPrefix: []string{fdprobe, "nofd"}, EffectClass: "read"},
				{Binary: fdprobe2, ArgvPrefix: []string{fdprobe2, "withfd"}, EffectClass: "read", GateAccess: boolp(true)},
				{Binary: "/bin/sh", ArgvPrefix: []string{"sh", "-c", "printf EXEC-OK"}, EffectClass: "read", TimeoutS: 1},
				{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "echo hi; touch x"}, EffectClass: "read"},
				{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf INTERP; printf OK"}, EffectClass: "read", Interpreter: true},
			},
		},
	}
	if mutate != nil {
		mutate(&spec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	code, err := RunCage(ctx, spec)
	if err != nil {
		t.Fatalf("RunCage code=%d err=%v\nstderr:\n%s", code, err, stderr.String())
	}
	if code != 0 {
		t.Fatalf("agent exit=%d\nstderr:\n%s", code, stderr.String())
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_EXEC_REPORT=") {
			var res []map[string]any
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_EXEC_REPORT=")), &res); err != nil {
				t.Fatalf("bad exec report: %v", err)
			}
			return res
		}
	}
	t.Fatalf("no CAGE_EXEC_REPORT in stderr:\n%s", stderr.String())
	return nil
}

func execStdout(t *testing.T, resp map[string]any) string {
	t.Helper()
	b64, _ := resp["stdout_b64"].(string)
	b, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("bad stdout_b64: %v (%v)", err, resp)
	}
	return string(b)
}

func boolp(b bool) *bool { return &b }

func TestCageExecServiceOutcomes(t *testing.T) {
	res := runCageExecProbe(t, nil)
	if len(res) != 13 {
		t.Fatalf("results=%d want 13 (10 base + 3 fdprobe): %v", len(res), res)
	}
	// 1: allowed printf EXEC-OK (first write-effect exec taints principal after)
	if eb, _ := base64.StdEncoding.DecodeString(fmt.Sprint(res[0]["stderr_b64"])); string(eb) != "" {
		t.Fatalf("allowed exec stderr=%q want empty (no supervisor noise in captured child stderr)", string(eb))
	}
	if got := execStdout(t, res[0]); got != "EXEC-OK" {
		t.Fatalf("allowed exec stdout=%q want EXEC-OK (resp=%v)", got, res[0])
	}
	// 2: compound rejected CG-E301
	if res[1]["error_code"] != "CG-E301" {
		t.Fatalf("compound resp=%v want CG-E301", res[1])
	}
	// 3: not allowlisted CG-E302
	if res[2]["error_code"] != "CG-E302" {
		t.Fatalf("nonallowlisted resp=%v want CG-E302", res[2])
	}
	// 4: prefix mismatch CG-E302
	if res[3]["error_code"] != "CG-E302" {
		t.Fatalf("prefix mismatch resp=%v want CG-E302", res[3])
	}
	// 5: cwd escape CG-E304
	if res[4]["error_code"] != "CG-E304" {
		t.Fatalf("cwd escape resp=%v want CG-E304", res[4])
	}
	// 6: env filtered: FOO present, SECRET_X absent (read effect: allowed
	// even though principal now tainted by request 1's write exec)
	envOut := execStdout(t, res[5])
	if !strings.Contains(envOut, "FOO=bar") || strings.Contains(envOut, "SECRET_X") {
		t.Fatalf("env exec stdout missing FOO or leaked SECRET_X:\n%s", envOut)
	}
	// 7: sleep is a write effect and request 1 already tainted the
	// principal (exec output joins untrusted) -> TN-E001 pre-deny.
	if res[6]["error_code"] != "TN-E001" {
		t.Fatalf("sleep exec resp=%v want TN-E001 (taint join)", res[6])
	}
	// 8 (req 10): deny_argv beats allow for the EXTRA-token argv.
	if res[7]["error_code"] != "CG-E302" {
		t.Fatalf("deny_argv resp=%v want CG-E302", res[7])
	}
	// 11: basename-normalized argv0 + basename prefix entry matches.
	if got := execStdout(t, res[8]); got != "EXEC-OK" {
		t.Fatalf("basename exec stdout=%q want EXEC-OK (resp=%v)", got, res[8])
	}
	// 12: interpreter entry exempts compound scan, flagged in result.
	if got := execStdout(t, res[9]); got != "INTERPOK" || res[9]["interpreter"] != true {
		t.Fatalf("interpreter exec resp=%v want INTERPOK + interpreter:true", res[9])
	}
	// fdprobe withfd: global gate_access deny (short-prefix false
	// entry) wins over the longer-prefix true entry.
	if got := execStdout(t, res[10]); got != "FDPROBE-NOFD\n" {
		t.Fatalf("global-deny gate_access stdout=%q want FDPROBE-NOFD (resp=%v)", got, res[10])
	}
	// fdprobe nofd: no fd AND no gate socket dialable.
	if got := execStdout(t, res[11]); got != "FDPROBE-NOSOCK\n" {
		t.Fatalf("no-gate-access exec stdout=%q want FDPROBE-NOSOCK (resp=%v)", got, res[11])
	}
	// fdprobe2 withfd: gate_access fd functional.
	if got := execStdout(t, res[12]); got != "FDPROBE-OK\n" {
		t.Fatalf("gate_access exec stdout=%q want FDPROBE-OK (resp=%v)", got, res[12])
	}
}

// Fresh cage (untainted principal): request timeout below entry
// timeout wins (req cap); tie-break picks smallest entry timeout;
// env output truncates at request cap with CG-E306 flag.
func TestCageExecTimeoutAndTruncate(t *testing.T) {
	run := func(t *testing.T, mode string, entries []CageExecEntry) []map[string]any {
		t.Helper()
		return runCageExecProbe(t, func(spec *CageSpec) {
			spec.Gate.ExecAllow = entries
			spec.HostEnv = append(spec.HostEnv, "CAGE_EXEC_SUBSET="+mode)
			spec.EnvAllow = append(spec.EnvAllow, "CAGE_EXEC_SUBSET")
		})
	}
	sleepEntry := func(timeoutS int) CageExecEntry {
		return CageExecEntry{Binary: "/usr/bin/sleep", ArgvPrefix: []string{"/usr/bin/sleep", "5"}, EffectClass: "read", TimeoutS: timeoutS}
	}
	envEntry := CageExecEntry{Binary: "/usr/bin/env", ArgvPrefix: []string{"/usr/bin/env"}, EffectClass: "read"}

	// mode=timeout1: entry 30s, request timeout_s=1 -> req cap wins;
	// the timed-out exec taints the principal, so the following
	// write-effect exec denies TN-E001.
	printfEntry := CageExecEntry{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, EffectClass: "write", TimeoutS: 5}
	res := run(t, "timeout1", []CageExecEntry{sleepEntry(30), printfEntry})
	if len(res) != 2 || res[0]["timeout"] != true {
		t.Fatalf("req-cap sleep resp=%v want timeout=true (req 1s < entry 30s)", res)
	}
	if res[1]["error_code"] != "TN-E001" {
		t.Fatalf("write-after-timeout resp=%v want TN-E001 (timeout output taints)", res[1])
	}

	// mode=timeout2: entries 30s+1s tie on prefix -> smallest wins.
	res = run(t, "timeout2", []CageExecEntry{sleepEntry(30), sleepEntry(1), envEntry})
	if len(res) != 2 || res[0]["timeout"] != true {
		t.Fatalf("tie-break sleep resp=%v want timeout=true (smallest entry timeout wins)", res)
	}
	if res[1]["truncated"] != true || res[1]["error_code"] != "CG-E306" {
		t.Fatalf("env resp=%v want truncated + CG-E306", res[1])
	}
	if got := execStdout(t, res[1]); len(got) != 16 {
		t.Fatalf("truncated stdout len=%d want 16 (%q) resp=%v", len(got), got, res[1])
	}
}

func TestCageExecTokenReplayDenied(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	tok := cageExecToken{
		CageID:      "cage-replay-test",
		Binary:      "/bin/sh",
		Argv:        []string{"/bin/sh", "-c", "printf EXEC-OK"},
		Cwd:         "/tmp/ws",
		EnvAdd:      map[string]string{"FOO": "bar"},
		TimeoutMs:   5000,
		GateAccess:  false,
		EffectClass: "write",
		Expiry:      time.Now().Add(time.Minute).Unix(),
		Nonce:       nonce,
	}
	tok.Signature = ed25519.Sign(priv, cageExecTokenCanonical(tok))
	seen := map[string]bool{}
	if err := cageVerifyExecToken(tok, pub, time.Now(), seen); err != nil {
		t.Fatalf("first verify: %v", err)
	}
	if err := cageVerifyExecToken(tok, pub, time.Now(), seen); err == nil {
		t.Fatal("replay verify: want error, got nil")
	}
	// Tampered argv breaks signature.
	tok2 := tok
	tok2.Argv = []string{"/bin/sh", "-c", "printf PWNED"}
	if err := cageVerifyExecToken(tok2, pub, time.Now(), map[string]bool{}); err == nil {
		t.Fatal("tampered token verified, want signature error")
	}
	// Expired token rejected.
	tok3 := tok
	tok3.Nonce = make([]byte, 16)
	_, _ = rand.Read(tok3.Nonce)
	tok3.Expiry = time.Now().Add(-time.Minute).Unix()
	tok3.Signature = ed25519.Sign(priv, cageExecTokenCanonical(tok3))
	if err := cageVerifyExecToken(tok3, pub, time.Now(), map[string]bool{}); err == nil {
		t.Fatal("expired token verified, want expiry error")
	}
	_ = hex.EncodeToString
}

func TestCageDecideExecUnit(t *testing.T) {
	configPath := cageGateMintConfig(t)
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := cageGateConfig{
		CageID:        "cage-unit",
		WorkspacePath: t.TempDir(),
		ExecAllow: []CageExecEntry{
			{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, EffectClass: "write", TimeoutS: 5},
		},
	}
	frame := map[string]any{"channel": "exec.request", "req_id": 1,
		"argv": []any{"/bin/sh", "-c", "printf EXEC-OK"}, "cwd": "."}
	dec, deny := cageDecideExec(cfg, wrapper, frame)
	t.Logf("decide deny=%q dec=%+v", deny, dec)
	if deny != "" {
		t.Fatalf("deny=%q want allow", deny)
	}
}

func TestCageDecideExecCoveredBinaryUnit(t *testing.T) {
	configPath := cageGateMintConfig(t)
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "fdprobe")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	tru, fal := true, false
	cfg := cageGateConfig{
		CageID:        "cage-unit",
		WorkspacePath: t.TempDir(),
		ExecAllow: []CageExecEntry{
			{Binary: bin, ArgvPrefix: []string{bin, "withfd"}, EffectClass: "read", GateAccess: &tru},
			{Binary: bin, ArgvPrefix: []string{bin}, EffectClass: "read", GateAccess: &fal},
		},
	}
	frame := map[string]any{"channel": "exec.request", "req_id": 8,
		"argv": []any{bin, "withfd"}, "cwd": "."}
	dec, deny := cageDecideExec(cfg, wrapper, frame)
	t.Logf("deny=%q dec.Binary=%q gateAccess=%v", deny, dec.Binary, dec.GateAccess)
	if deny != "" {
		t.Fatalf("deny=%q want allow (global gate_access deny still allows exec, drops fd)", deny)
	}
	if dec.GateAccess {
		t.Fatal("gate_access=true, want false (global deny wins over longer prefix)")
	}
	// Sibling covered binary keeps its OWN identity (digest suffix),
	// not the first covered binary's grant.
	bin2 := filepath.Join(t.TempDir(), "fdprobe2")
	if err := os.WriteFile(bin2, []byte("y"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.ExecAllow = append(cfg.ExecAllow, CageExecEntry{Binary: bin2, ArgvPrefix: []string{bin2, "x"}, EffectClass: "read", TimeoutS: 7})
	frame2 := map[string]any{"channel": "exec.request", "req_id": 9,
		"argv": []any{bin2, "x"}, "cwd": "."}
	dec2, deny2 := cageDecideExec(cfg, wrapper, frame2)
	if deny2 != "" || dec2.Entry.Binary != bin2 || dec2.TimeoutMs != 7000 {
		t.Fatalf("sibling covered: deny=%q entry=%q timeoutMs=%d, want bin2 entry at 7000ms", deny2, dec2.Entry.Binary, dec2.TimeoutMs)
	}
}

func TestCageGateInvalidEffectClassRefused(t *testing.T) {
	configPath := cageGateMintConfig(t)
	_, err := RunCage(context.Background(), CageSpec{
		Workspace:      t.TempDir(),
		AgentArgv:      []string{"/bin/true"},
		LimitsOptional: true,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-eff-test",
			MandateDigest: cageGateTestDigest(),
			ExecAllow:     []CageExecEntry{{Binary: "/bin/sh", EffectClass: "bogus"}},
		},
	})
	var ce *CageError
	if !errors.As(err, &ce) || ce.Code != "CG-E108" {
		t.Fatalf("err=%v, want CG-E108 (invalid effect_class refused at gate start)", err)
	}
}

func TestCageExecCombinedBudgetCap(t *testing.T) {
	res := runCageExecProbe(t, func(spec *CageSpec) {
		script := "i=0; while [ $i -lt 200 ]; do printf X; printf Y >&2; i=$((i+1)); done"
		spec.Gate.ExecAllow = []CageExecEntry{
			{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", script}, EffectClass: "read", Interpreter: true, MaxOutputBytes: 100},
		}
		spec.HostEnv = append(spec.HostEnv, "CAGE_EXEC_SUBSET=flood")
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_EXEC_SUBSET")
	})
	if len(res) != 1 {
		t.Fatalf("results=%d want 1: %v", len(res), res)
	}
	outLen := len(execStdout(t, res[0]))
	errB64, _ := res[0]["stderr_b64"].(string)
	errBytes, _ := base64.StdEncoding.DecodeString(errB64)
	if outLen+len(errBytes) > 100 {
		t.Fatalf("combined output %d+%d > 100 cap (budget race)", outLen, len(errBytes))
	}
	if res[0]["truncated"] != true || res[0]["interpreter"] != true || res[0]["error_code"] != "CG-E306" {
		t.Fatalf("flood resp=%v want truncated+interpreter+CG-E306", res[0])
	}
}

func TestCageIgnoresTermEntry(t *testing.T) {
	if os.Getenv("CAGE_IGNORE_TERM") != "1" {
		return
	}
	signal.Ignore(syscall.SIGTERM)
	fmt.Println("IGNORE_TERM_READY")
	time.Sleep(60 * time.Second)
}

// Observable contract: a TERM-ignoring agent under ctx timeout
// is killed bounded (TERM->grace->KILL ladder in supervisor;
// intermediate bootstrap/shim die on TERM and pidns collapse
// finishes the agent — either path must return promptly, never
// hang for the agent's 60s sleep).
func TestCageTermGraceEscalatesToKill(t *testing.T) {
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	code, err := RunCage(ctx, CageSpec{
		Workspace: t.TempDir(),
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageIgnoresTermEntry$", "-test.v=false"},
		HostEnv:   []string{"PATH=/usr/bin:/bin", "CAGE_IGNORE_TERM=1"},
		EnvAllow:  []string{"CAGE_IGNORE_TERM"},
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	el := time.Since(start)
	if err == nil {
		t.Fatalf("code=%d err=nil, want ctx cancel after TERM grace escalation", code)
	}
	if el < 1500*time.Millisecond || el > 20*time.Second {
		t.Fatalf("elapsed=%v, want bounded kill window [1.5s,20s] (ctx 2s + ladder)", el)
	}
}

func TestCageExecNonceLogFailureRefuses(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// ctl socketpair: supervisor end + test read end.
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET, 0)
	if err != nil {
		t.Fatal(err)
	}
	ctlSrv := os.NewFile(uintptr(pair[0]), "ctl-srv")
	ctlGate := os.NewFile(uintptr(pair[1]), "ctl-gate")
	defer ctlSrv.Close()
	defer ctlGate.Close()
	// Read-only log file: writes fail EBADF.
	lf, err := os.Open(os.TempDir())
	if err != nil {
		// Opening a dir read-only succeeds on Linux; writes via
		// WriteString on the *os.File still fail (EBADF/EISDIR).
		t.Skipf("cannot open dir: %v", err)
	}
	defer lf.Close()
	deps := &cageExecDeps{
		ctl: ctlSrv, pub: pub, workspace: t.TempDir(), cageID: "cage-nonce-test",
		seen: map[string]bool{}, ackWaiters: map[uint64]chan struct{}{},
		supLog: &cageSupLog{f: lf, key: []byte("test-log-key"), prev: ""},
	}
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	tok := cageMintExecToken(priv, cageExecToken{
		CageID: "cage-nonce-test", Binary: "/bin/sh",
		Argv: []string{"/bin/sh", "-c", "printf EXEC-OK"}, Cwd: "/tmp",
		EnvAdd: map[string]string{}, TimeoutMs: 5000, EffectClass: "write",
		Expiry: time.Now().Add(time.Minute).Unix(), Nonce: nonce,
	})
	frame := map[string]any{"channel": "exec.spawn", "req_id": 7,
		"token": tok, "argv": tok.Argv, "cwd": tok.Cwd, "env_add": tok.EnvAdd}
	done := make(chan struct{})
	go func() {
		deps.handleSpawn(frame)
		close(done)
	}()
	ctlGate.SetReadDeadline(time.Now().Add(10 * time.Second))
	pkt, _, err := cageControlReadPacket(ctlGate)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	_, payload, err := cageReadFrame(bytes.NewReader(pkt))
	if err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.Unmarshal(payload, &reply); err != nil {
		t.Fatal(err)
	}
	if reply["error_code"] != "CG-E108" {
		t.Fatalf("reply=%v, want CG-E108 nonce-log refusal (no spawn)", reply)
	}
	<-done
}
