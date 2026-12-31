//go:build cageprobefail && linux

package agentid

// §20.8 probe-fail seam falsifiers. This file only compiles under
// the cageprobefail tag (release builds ignore the seam env).

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cageLadderRun(t *testing.T, spec CageSpec) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	spec.Stdout = &stdout
	spec.Stderr = &stderr
	_, err := RunCage(context.Background(), spec)
	return stderr.String(), err
}

// Required limits + forced P4: refuse CG-E104 with the synthetic
// seam marker present (specificity control: the refusal came from
// the seam, not a genuine host delegation state).
func TestCageLimitsLadderRefusesWhenRequiredUnavailable(t *testing.T) {
	t.Setenv("AGENTID_CAGE_FORCE_PROBE_FAIL", "P4")
	ws := t.TempDir()
	stderr, err := cageLadderRun(t, CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > SHOULD_NOT_EXIST"},
		LimitsOptional: false,
	})
	var ce *CageError
	if !errors.As(err, &ce) || ce.Code != "CG-E104" {
		t.Fatalf("err=%v, want CG-E104 (stderr=%q)", err, stderr)
	}
	if !strings.Contains(stderr, "CAGE_PROBE_FORCED P4") {
		t.Fatalf("stderr missing synthetic seam marker:\n%s", stderr)
	}
	if _, serr := os.Stat(filepath.Join(ws, "SHOULD_NOT_EXIST")); !os.IsNotExist(serr) {
		t.Fatalf("agent ran despite refusal (marker stat err=%v)", serr)
	}
}

// Optional limits + forced P4: degrade to rung r3 (labelled) and run.
func TestCageLimitsLadderOptionalDegradesToR3(t *testing.T) {
	t.Setenv("AGENTID_CAGE_FORCE_PROBE_FAIL", "P4")
	ws := t.TempDir()
	stderr, err := cageLadderRun(t, CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > RAN_OK"},
		LimitsOptional: true,
	})
	if err != nil {
		t.Fatalf("err=%v, want nil (r3 degrade runs)", err)
	}
	if !strings.Contains(stderr, "CAGE_RUN rung=r3") {
		t.Fatalf("stderr missing rung=r3 label:\n%s", stderr)
	}
	if _, serr := os.Stat(filepath.Join(ws, "RAN_OK")); serr != nil {
		t.Fatalf("agent did not run under r3 degrade: %v", serr)
	}
}

// Other seam values are ignored (no synthetic marker).
func TestCageLimitsLadderSeamIgnoresOtherValues(t *testing.T) {
	t.Setenv("AGENTID_CAGE_FORCE_PROBE_FAIL", "P9")
	stderr, _ := cageLadderRun(t, CageSpec{
		Workspace:      t.TempDir(),
		AgentArgv:      []string{"/bin/true"},
		LimitsOptional: true,
	})
	if strings.Contains(stderr, "CAGE_PROBE_FORCED") {
		t.Fatalf("non-P4 seam value must be ignored:\n%s", stderr)
	}
}

// Explicit r3 backend + required limits: receipt must label the
// weaker rung honestly (required-explicit-r3), agent still runs.
func TestCageLimitsLadderExplicitR3Label(t *testing.T) {
	ws := t.TempDir()
	stderr, err := cageLadderRun(t, CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > RAN_OK"},
		LimitsOptional: false,
		LimitsBackend:  "r3",
	})
	if err != nil {
		t.Fatalf("err=%v, want nil (explicit r3 acceptance runs)", err)
	}
	if !strings.Contains(stderr, "limits=required-explicit-r3") {
		t.Fatalf("stderr missing required-explicit-r3 label:\n%s", stderr)
	}
	if _, serr := os.Stat(filepath.Join(ws, "RAN_OK")); serr != nil {
		t.Fatalf("agent did not run under explicit r3: %v", serr)
	}
}

// R2 attribution: agent nonzero exit under the r2 wrapper must
// propagate as the agent code (started marker survived
// systemd-run), NOT be misread as a wrapper failure.
func TestCageLimitsLadderR2NonzeroAttribution(t *testing.T) {
	if !cageSystemdRunAvailable() {
		t.Skip("systemd-run unavailable on this host")
	}
	var stdout, stderr bytes.Buffer
	code, err := RunCage(context.Background(), CageSpec{
		Workspace:      t.TempDir(),
		AgentArgv:      []string{"/bin/sh", "-c", "exit 7"},
		LimitsOptional: true,
		LimitsBackend:  "r2",
		Stdout:         &stdout,
		Stderr:         &stderr,
	})
	if err != nil {
		t.Fatalf("err=%v, want nil with agent code 7 propagated (stderr=%q)", err, stderr.String())
	}
	if code != 7 {
		t.Fatalf("code=%d, want 7 (agent exit propagated through r2 wrapper)", code)
	}
}

// Forced r2 backend: labelled rung=r2 and the agent runs confined
// (skips where systemd user session unavailable).
func TestCageLimitsLadderR2Backend(t *testing.T) {
	if !cageSystemdRunAvailable() {
		t.Skip("systemd-run user session unavailable on this host")
	}
	ws := t.TempDir()
	stderr, err := cageLadderRun(t, CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > RAN_OK"},
		LimitsOptional: true,
		LimitsBackend:  "r2",
	})
	if err != nil {
		t.Fatalf("r2 run err=%v (stderr=%q)", err, stderr)
	}
	if !strings.Contains(stderr, "CAGE_RUN rung=r2") {
		t.Fatalf("stderr missing rung=r2 label:\n%s", stderr)
	}
	if _, serr := os.Stat(filepath.Join(ws, "RAN_OK")); serr != nil {
		t.Fatalf("agent did not run under r2: %v", serr)
	}
}

func TestCageCPURungWaiver(t *testing.T) {
	t.Setenv("AGENTID_CAGE_FORCE_PROBE_FAIL", "P4")
	ws := t.TempDir()
	_, err := RunCage(context.Background(), CageSpec{
		Workspace:      ws,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > SHOULD_NOT_EXIST"},
		LimitsOptional: true,
		RequireCPU:     true,
	})
	var ce *CageError
	if !errors.As(err, &ce) || ce.Code != "CG-E107" {
		t.Fatalf("err=%v want CG-E107 (CPU rung unavailable, no waiver)", err)
	}
	if _, serr := os.Stat(filepath.Join(ws, "SHOULD_NOT_EXIST")); !os.IsNotExist(serr) {
		t.Fatalf("agent ran despite CG-E107 refusal")
	}
	// Waiver recorded + r3 rung proceeds.
	ws2 := t.TempDir()
	code, err := RunCage(context.Background(), CageSpec{
		Workspace:      ws2,
		AgentArgv:      []string{"/bin/sh", "-c", "printf x > RAN_OK"},
		LimitsOptional: true,
		RequireCPU:     true,
		LimitsWaiver:   "test-waived-cpu",
		ReceiptDir:     t.TempDir(),
	})
	if err != nil || code != 0 {
		t.Fatalf("waived run code=%d err=%v", code, err)
	}
	if _, serr := os.Stat(filepath.Join(ws2, "RAN_OK")); serr != nil {
		t.Fatalf("waived agent did not run: %v", serr)
	}
}
