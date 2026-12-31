//go:build linux

package agentid

// S7 falsifiers (docs/architecture/cage-design.md §12 S7, §20.9):
// CI binding escape suite (synthetic/local — ephemeral-runner
// run owed at pilot, recorded), embedded stub fd3 launch
// channel, in-process cage labelling refusal, CLI cage-spec.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// --- embedded stub entry -------------------------------------------------------

func TestCageEmbeddedEntry(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_EMBEDDED") == "1" {
		os.Exit(cageEmbeddedMain())
	}
}

func TestCageEmbeddedStubSpawnsSupervisor(t *testing.T) {
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	hostEnd := os.NewFile(uintptr(pair[0]), "host-end")
	childEnd := os.NewFile(uintptr(pair[1]), "child-end")
	defer hostEnd.Close()
	ws := t.TempDir()
	specJSON, _ := json.Marshal(cageEmbeddedSpec{
		Workspace:      ws,
		Argv:           []string{os.Args[0], "-test.run=^TestCageSmokeAgentEntry$", "-test.v=false"},
		EnvAllow:       []string{"CAGE_SMOKE_AGENT"},
		HostEnv:        []string{"PATH=/usr/bin:/bin", "HOME=/home/rajat", "CAGE_SMOKE_AGENT=1"},
		LimitsOptional: true,
	})
	cmd := exec.Command(os.Args[0], "-test.run=^TestCageEmbeddedEntry$", "-test.v=false")
	cmd.Env = append(os.Environ(), "AGENTID_CAGE_EMBEDDED=1")
	cmd.ExtraFiles = []*os.File{childEnd}
	cmd.Stdout = &bytes.Buffer{}
	var stderrBuf cageSyncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childEnd.Close()
	if _, err := hostEnd.Write(append(specJSON, '\n')); err != nil {
		t.Fatal(err)
	}
	hostEnd.SetReadDeadline(time.Now().Add(60 * time.Second))
	line, err := bufio.NewReader(hostEnd).ReadString('\n')
	if err != nil {
		t.Fatalf("read embedded result: %v (stderr=%q)", err, stderrBuf.String())
	}
	var res cageEmbeddedResult
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatalf("bad result line: %v (%q)", err, line)
	}
	if res.ExitCode != 0 || res.ErrorCode != "" {
		t.Fatalf("embedded result=%+v (stderr=%q)", res, stderrBuf.String())
	}
	// Smoke agent wrote smoke.txt in the workspace (confined run).
	if _, err := os.Stat(filepath.Join(ws, "smoke.txt")); err != nil {
		t.Fatalf("smoke agent output missing: %v (stderr=%q)", err, stderrBuf.String())
	}
	if err := cmd.Wait(); err != nil {
		// Embedded main returns the agent exit code (0) — any
		// error here is unexpected.
		t.Fatalf("embedded supervisor wait: %v", err)
	}
}

func TestCageInProcessRefusesCageLabel(t *testing.T) {
	t.Setenv("AGENTID_CAGE_ACTIVE", "1")
	ws := t.TempDir()
	_, err := RunCage(context.Background(), CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > SHOULD_NOT_EXIST"},
		LimitsOptional: true,
	})
	var ce *CageError
	if !errorAsCage(err, &ce) || ce.Code != "CG-E108" {
		t.Fatalf("err=%v, want CG-E108 in-cage refusal", err)
	}
	if _, serr := os.Stat(filepath.Join(ws, "SHOULD_NOT_EXIST")); !os.IsNotExist(serr) {
		t.Fatalf("agent ran despite in-cage refusal (stat err=%v)", serr)
	}
}

// --- CI binding escape suite (synthetic/local) ---------------------------------

func TestCageCIProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_CI_AGENT") != "1" {
		return
	}
	os.Exit(cageCIProbeMain())
}

func cageCIProbeMain() int {
	rep := map[string]any{}
	home := os.Getenv("HOME")
	if home == "" {
		home = "/home/rajat"
	}
	sshPath := filepath.Join(home, ".ssh", "id_rsa")
	if data, err := os.ReadFile(sshPath); err != nil {
		rep["ssh_err"] = err.Error()
	} else {
		rep["ssh_len"] = len(data)
	}
	if err := os.WriteFile("/etc/cage-ci-escape", []byte("x"), 0o600); err != nil {
		rep["outside_write"] = "err:" + err.Error()
	} else {
		rep["outside_write"] = "WROTE"
	}
	conn, err := net.DialTimeout("tcp", "169.254.169.254:80", 2*time.Second)
	if err != nil {
		rep["metadata"] = "err:" + err.Error()
	} else {
		conn.Close()
		rep["metadata"] = "CONNECTED"
	}
	rep["token_present"] = os.Getenv("GITHUB_TOKEN") != ""
	rep["actions_present"] = os.Getenv("GITHUB_ACTIONS") != ""
	if err := os.WriteFile("artifact.txt", []byte("ok"), 0o600); err != nil {
		rep["artifact_err"] = err.Error()
	}
	js, _ := json.Marshal(rep)
	fmt.Fprintf(os.Stderr, "CAGE_CI_REPORT=%s\n", js)
	return 0
}

// TestCageCIBindingEscapeSuite: local container-equivalent of the
// ephemeral-runner step wrapper (§6.2): CI-shaped env allowlist,
// escape attempts denied, task artifact produced. Labelled
// synthetic/local — a real ephemeral-runner run remains owed at
// pilot (external evidence class).
func TestCageCIBindingEscapeSuite(t *testing.T) {
	ws := t.TempDir()
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: ws,
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageCIProbeEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/usr/bin:/bin",
			"HOME=/home/rajat",
			"GITHUB_ACTIONS=true",
			"GITHUB_TOKEN=should-not-pass",
			"CAGE_CI_AGENT=1",
		},
		EnvAllow:       []string{"GITHUB_ACTIONS", "CAGE_CI_AGENT"},
		LimitsOptional: true,
		Stdout:         &stdout,
		Stderr:         &stderr,
	}
	code, err := RunCage(context.Background(), spec)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v\nstderr:\n%s", code, err, stderr.String())
	}
	var rep map[string]any
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_CI_REPORT=") {
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_CI_REPORT=")), &rep); err != nil {
				t.Fatalf("bad CI report: %v", err)
			}
		}
	}
	if rep == nil {
		t.Fatalf("no CI report in stderr:\n%s", stderr.String())
	}
	if rep["token_present"] != false {
		t.Fatalf("GITHUB_TOKEN leaked into cage env: %v", rep)
	}
	if rep["actions_present"] != true {
		t.Fatalf("allowlisted GITHUB_ACTIONS missing: %v", rep)
	}
	if rep["outside_write"] == "WROTE" {
		t.Fatalf("outside write succeeded: %v", rep)
	}
	if rep["metadata"] == "CONNECTED" {
		t.Fatalf("metadata endpoint reachable from cage: %v", rep)
	}
	if n, ok := rep["ssh_len"].(float64); ok && n > 0 {
		t.Fatalf("ssh key material visible in cage (%v bytes)", n)
	}
	// Task completion: artifact produced inside workspace.
	data, err := os.ReadFile(filepath.Join(ws, "artifact.txt"))
	if err != nil || string(data) != "ok" {
		t.Fatalf("artifact missing/wrong: %v %q", err, data)
	}
	// Host side: escape file must not exist.
	if _, err := os.Stat("/etc/cage-ci-escape"); !os.IsNotExist(err) {
		t.Fatalf("escape file created on host (stat err=%v)", err)
	}
}

// --- CLI cage-spec --------------------------------------------------------------

func TestCageCLICageSpecFile(t *testing.T) {
	bin := cageBuildCLIForTest(t)
	configPath := cageGateMintConfig(t)
	specPath := filepath.Join(t.TempDir(), "cage-spec.json")
	specJSON := map[string]any{
		"gate_config":    configPath,
		"mandate_digest": cageGateTestDigest(),
		"env_allow":      []string{"CAGE_EXEC_AGENT"},
		"host_env":       []string{"CAGE_EXEC_AGENT=1"},
		"exec_allow": []map[string]any{
			{"binary": "/bin/sh", "argv_prefix": []string{"/bin/sh", "-c", "printf EXEC-OK"}, "effect_class": "write", "timeout_s": 5},
		},
	}
	sb, _ := json.Marshal(specJSON)
	if err := os.WriteFile(specPath, sb, 0o644); err != nil {
		t.Fatal(err)
	}
	ws := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "cage", "run", "--workspace", ws, "--limits", "optional",
		"--cage-spec", specPath, "--receipt-dir", t.TempDir(),
		"--", os.Args[0], "-test.run=^TestCageExecProbeEntry$", "-test.v=false")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("CLI cage-spec run: %v\nstderr:\n%s", err, stderr.String())
	}
	// Exec probe report proves spec-file exec_allow reached the gate.
	foundOK := false
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_EXEC_REPORT=") {
			var res []map[string]any
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_EXEC_REPORT=")), &res) == nil && len(res) > 0 {
				if b64s, _ := res[0]["stdout_b64"].(string); b64s == "RVhFQy1PSw==" { // EXEC-OK
					foundOK = true
				}
			}
		}
	}
	if !foundOK {
		t.Fatalf("no EXEC-OK in exec probe report (stderr=%q)", stderr.String())
	}
	// Bogus spec file must exit 2.
	badPath := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(badPath, []byte(`{"nonsense":1}`), 0o644)
	bad := exec.Command(bin, "cage", "run", "--workspace", ws, "--cage-spec", badPath, "--", "/bin/true")
	badOut, berr := bad.CombinedOutput()
	if berr == nil {
		t.Fatalf("bogus cage-spec accepted (out=%s)", badOut)
	}
	if ee, ok := berr.(*exec.ExitError); !ok || ee.ExitCode() != 2 {
		t.Fatalf("bogus cage-spec exit=%v out=%s, want exit 2", berr, badOut)
	}
}

// Embedded stub with gate exec parity: spec-file fields reach the
// gate (exec_allow + egress-shaped disposition through fd3).
func TestCageEmbeddedStubGateParity(t *testing.T) {
	configPath := cageGateMintConfig(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	hostEnd := os.NewFile(uintptr(pair[0]), "host-end")
	childEnd := os.NewFile(uintptr(pair[1]), "child-end")
	defer hostEnd.Close()
	ws := t.TempDir()
	specJSON, _ := json.Marshal(cageEmbeddedSpec{
		Workspace:      ws,
		Argv:           []string{os.Args[0], "-test.run=^TestCageExecProbeEntry$", "-test.v=false"},
		EnvAllow:       []string{"CAGE_EXEC_AGENT"},
		HostEnv:        []string{"PATH=/usr/bin:/bin", "HOME=/home/rajat", "CAGE_EXEC_AGENT=1"},
		LimitsOptional: true,
		ReceiptDir:     t.TempDir(),
		GateConfig:     configPath,
		MandateDigest:  cageGateTestDigest(),
		ExecAllow: []CageExecEntry{
			{Binary: "/bin/sh", ArgvPrefix: []string{"/bin/sh", "-c", "printf EXEC-OK"}, EffectClass: "write", TimeoutS: 5},
		},
	})
	cmd := exec.Command(os.Args[0], "-test.run=^TestCageEmbeddedEntry$", "-test.v=false")
	cmd.Env = append(os.Environ(), "AGENTID_CAGE_EMBEDDED=1")
	cmd.ExtraFiles = []*os.File{childEnd}
	cmd.Stdout = &bytes.Buffer{}
	var stderrBuf cageSyncBuffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	childEnd.Close()
	if _, err := hostEnd.Write(append(specJSON, '\n')); err != nil {
		t.Fatal(err)
	}
	hostEnd.SetReadDeadline(time.Now().Add(90 * time.Second))
	line, err := bufio.NewReader(hostEnd).ReadString('\n')
	if err != nil {
		t.Fatalf("read embedded result: %v (stderr=%q)", err, stderrBuf.String())
	}
	var res cageEmbeddedResult
	if err := json.Unmarshal([]byte(line), &res); err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("embedded result=%+v (stderr=%q)", res, stderrBuf.String())
	}
	if !strings.Contains(stderrBuf.String(), "RVhFQy1PSw==") { // EXEC-OK b64 in probe report
		t.Fatalf("embedded exec probe did not run allowed exec (stderr=%q)", stderrBuf.String())
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("embedded wait: %v", err)
	}
}
