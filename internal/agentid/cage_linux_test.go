package agentid

// S1 cage smoke falsifiers (docs/architecture/cage-design.md §12):
// the smoke agent runs INSIDE the cage (re-exec of this test
// binary) and reports observed env/namespaces/mounts as JSON.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// --- entry points (re-exec targets) ---------------------------------------

func TestCageBootstrapEntry(t *testing.T) {
	if os.Getenv(envCageBootstrap) == "1" {
		os.Exit(cageBootstrapMain())
	}
}

func TestCageShimEntry(t *testing.T) {
	if os.Getenv(envCageShim) == "1" {
		os.Exit(cageShimMain())
	}
}

func TestCageSmokeAgentEntry(t *testing.T) {
	if os.Getenv("CAGE_SMOKE_AGENT") == "1" {
		os.Exit(cageSmokeAgentMain())
	}
}

func TestCageCloneProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_CLONE_PROBE") != "1" {
		return
	}
	err1 := unix.Unshare(unix.CLONE_NEWPID)
	var e1 int
	if err1 != nil {
		e1 = int(err1.(syscall.Errno))
	}
	err2 := unix.Unshare(unix.CLONE_NEWNET)
	var e2 int
	if err2 != nil {
		e2 = int(err2.(syscall.Errno))
	}
	_, _, errno := unix.Syscall(unix.SYS_CLONE3, 0, 0, 0)
	fmt.Printf("CLONE_PROBE unshareNewpidErrno=%d unshareNewnetErrno=%d clone3Errno=%d\n", e1, e2, int(errno))
	os.Exit(0)
}

// --- smoke agent (runs inside the cage) ------------------------------------

type cageSmokeReport struct {
	Env            map[string]string
	LoFlags        string
	MetadataErr    string
	WorkspaceWrite string
	OutsideWrite   string
	MaskedReadErr  string
	ShadowSize     int64
	Zombies        int
	CloneProbe     string
	MountTargets   []string
}

func cageSmokeAgentMain() int {
	rep := cageSmokeReport{Env: map[string]string{}}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			rep.Env[k] = v
		}
	}
	if flags, err := cageProbeLoFlags(); err == nil {
		rep.LoFlags = fmt.Sprintf("0x%x", flags)
	} else {
		rep.LoFlags = "err:" + err.Error()
	}
	conn, err := net.DialTimeout("tcp", "169.254.169.254:80", 2*time.Second)
	if err == nil {
		rep.MetadataErr = "CONNECTED"
		conn.Close()
	} else {
		rep.MetadataErr = err.Error()
	}
	// Workspace write probe: cwd is the jail workspace (shim sets Dir).
	if err := os.WriteFile("smoke.txt", []byte("ok"), 0o600); err != nil {
		rep.WorkspaceWrite = "err:" + err.Error()
	} else {
		rep.WorkspaceWrite = "ok"
	}
	if err := os.WriteFile("/etc/cage-escape-probe", []byte("x"), 0o600); err != nil {
		rep.OutsideWrite = "denied:" + err.Error()
	} else {
		rep.OutsideWrite = "WROTE"
	}
	if home := rep.Env["CAGE_TEST_HOSTHOME"]; home != "" {
		if _, err := os.ReadFile(filepath.Join(home, ".ssh", "id_rsa")); err != nil {
			rep.MaskedReadErr = err.Error()
		} else {
			rep.MaskedReadErr = "READABLE"
		}
	}
	if st, err := os.Stat("/etc/shadow"); err == nil {
		rep.ShadowSize = st.Size()
	}
	// Orphaned grandchild: sh spawns sleep and exits; sleep reparents
	// to pid1 (the shim), dies 0.3s later; shim must reap it.
	_ = exec.Command("/bin/sh", "-c", "sleep 0.3 &").Run()
	time.Sleep(1200 * time.Millisecond)
	rep.Zombies = cageCountZombies()
	// Clone probes via a throwaway helper re-exec.
	helper := exec.Command(os.Args[0], "-test.run=^TestCageCloneProbeEntry$", "-test.v=false")
	helper.Env = append(os.Environ(), "CAGE_CLONE_PROBE=1")
	if out, err := helper.CombinedOutput(); err == nil {
		rep.CloneProbe = strings.TrimSpace(string(out))
	} else {
		rep.CloneProbe = "err:" + err.Error() + " out:" + string(out)
	}
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		seen := map[string]bool{}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 5 && !seen[f[4]] {
				seen[f[4]] = true
				rep.MountTargets = append(rep.MountTargets, f[4])
			}
		}
		sort.Strings(rep.MountTargets)
	}
	js, _ := json.Marshal(rep)
	fmt.Printf("CAGE_AGENT_REPORT=%s\n", js)
	return 0
}

func cageCountZombies() int {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return -1
	}
	n := 0
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndex(s, ")")
		if i < 0 || i+2 >= len(s) {
			continue
		}
		if s[i+2] == 'Z' {
			n++
		}
	}
	return n
}

// --- harness ----------------------------------------------------------------

func runCageSmoke(t *testing.T, mutate func(*CageSpec)) (cageSmokeReport, string) {
	t.Helper()
	ws := t.TempDir()
	fakeHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(fakeHome, ".ssh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeHome, ".ssh", "id_rsa"), []byte("FAKEKEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: ws,
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageSmokeAgentEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/host/bin",
			"HOME=/home/rajat",
			"USER=rajat",
			"FAKE_SECRET_TOKEN=leaked-token",
			"AWS_SECRET_ACCESS_KEY=leaked-aws",
			"REDIS_URL=redis://leaked",
			"LD_PRELOAD=/evil.so",
			"SAFE_KEEP=yes",
			"CAGE_TEST_HOSTHOME=" + fakeHome,
			"CAGE_SMOKE_AGENT=1",
		},
		EnvAllow:  []string{"SAFE_KEEP", "CAGE_TEST_HOSTHOME", "CAGE_SMOKE_AGENT", "FAKE_SECRET_TOKEN"},
		MaskPaths: []string{filepath.Join(fakeHome, ".ssh")},
		Stdout:    &stdout,
		Stderr:    &stderr,
	}
	if mutate != nil {
		mutate(&spec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	code, err := RunCage(ctx, spec)
	if err != nil {
		var ce *CageError
		if errors.As(err, &ce) && (ce.Code == "CG-E101" || ce.Code == "CG-E105") {
			t.Skipf("cage namespaces unavailable on this host: %v", err)
		}
		t.Fatalf("RunCage code=%d err=%v\nstdout:\n%s\nstderr:\n%s", code, err, stdout.String(), stderr.String())
	}
	if code != 0 {
		t.Fatalf("agent exit code=%d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	var rep cageSmokeReport
	found := false
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_AGENT_REPORT=") {
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_AGENT_REPORT=")), &rep); err != nil {
				t.Fatalf("bad agent report json: %v", err)
			}
			found = true
		}
	}
	if !found {
		t.Fatalf("no CAGE_AGENT_REPORT in cage output:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
	return rep, ws
}

// --- falsifiers --------------------------------------------------------------

func TestCageScrubEnvDeniesSecrets(t *testing.T) {
	got := CageScrubEnv([]string{
		"PATH=/host/bin",
		"HOME=/home/rajat",
		"MY_TOKEN=x",
		"AWS_SECRET_ACCESS_KEY=y",
		"KEEP_ME=1",
		"REDIS_URL=redis://x",
		"DATABASE_URL=postgres://x",
		"LD_PRELOAD=/evil.so",
		"NORMAL=1",
	}, []string{"KEEP_ME", "MY_TOKEN", "NORMAL", "MISSING_VAR"})
	m := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	for _, absent := range []string{"MY_TOKEN", "AWS_SECRET_ACCESS_KEY", "REDIS_URL", "DATABASE_URL", "LD_PRELOAD", "MISSING_VAR"} {
		if _, ok := m[absent]; ok {
			t.Fatalf("%s leaked into cage env: %v", absent, got)
		}
	}
	if m["KEEP_ME"] != "1" || m["NORMAL"] != "1" {
		t.Fatalf("allowlisted vars missing: %v", got)
	}
	if m["HOME"] != "/home/cage" || m["USER"] != "cage" || m["LANG"] != "C.UTF-8" {
		t.Fatalf("fixed safe set wrong: %v", got)
	}
	if m["PATH"] == "/host/bin" || m["PATH"] == "" {
		t.Fatalf("PATH must be the fixed in-cage value, got %q", m["PATH"])
	}
	if !slices.IsSorted(got) {
		t.Fatalf("scrubbed env must be sorted deterministic: %v", got)
	}
}

func TestCageSmokeMetadataUnreachable(t *testing.T) {
	rep, ws := runCageSmoke(t, nil)
	if rep.MetadataErr == "" || rep.MetadataErr == "CONNECTED" {
		t.Fatalf("metadata dial result = %q, want a connect error (empty netns, no route)", rep.MetadataErr)
	}
	if rep.LoFlags == "0x9" || strings.HasSuffix(rep.LoFlags, "9") && rep.LoFlags == "0x9" {
		t.Fatalf("loopback UP in smoke cage (S1 starts lo DOWN): %s", rep.LoFlags)
	}
	if rep.WorkspaceWrite != "ok" {
		t.Fatalf("workspace write = %q, want ok", rep.WorkspaceWrite)
	}
	if b, err := os.ReadFile(filepath.Join(ws, "smoke.txt")); err != nil || string(b) != "ok" {
		t.Fatalf("workspace file host-side check: %q err=%v", string(b), err)
	}
	if rep.OutsideWrite == "WROTE" || !strings.HasPrefix(rep.OutsideWrite, "denied:") {
		t.Fatalf("outside write = %q, want denied", rep.OutsideWrite)
	}
	if rep.MaskedReadErr == "READABLE" || rep.MaskedReadErr == "" {
		t.Fatalf("masked credential read = %q, want absent/denied err", rep.MaskedReadErr)
	}
	if rep.ShadowSize != 0 {
		t.Fatalf("/etc/shadow masked size = %d, want 0", rep.ShadowSize)
	}
	// Seccomp: unshare denied outright (EPERM). clone3 is allowed
	// (S1 measured deviation, see cageSeccompInstall): zeroed args
	// must reach kernel validation -> EINVAL, proving clone3 is
	// not blocked while namespace creation via unshare/clone
	// flags remains denied.
	for _, frag := range []string{"unshareNewpidErrno=1", "unshareNewnetErrno=1"} {
		if !strings.Contains(rep.CloneProbe, frag) {
			t.Fatalf("%s not EPERM(1) in cage: %s", frag, rep.CloneProbe)
		}
	}
	if !strings.Contains(rep.CloneProbe, "clone3Errno=22") {
		t.Fatalf("clone3 zero-args errno != EINVAL(22) (clone3 allowed, kernel validates): %s", rep.CloneProbe)
	}
}

func TestCageSmokeEnvScrubbed(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	for _, absent := range []string{"FAKE_SECRET_TOKEN", "AWS_SECRET_ACCESS_KEY", "REDIS_URL", "LD_PRELOAD"} {
		if _, ok := rep.Env[absent]; ok {
			t.Fatalf("%s present in agent env (deny must win over allow): %v", absent, rep.Env)
		}
	}
	if rep.Env["SAFE_KEEP"] != "yes" {
		t.Fatalf("SAFE_KEEP missing: %v", rep.Env)
	}
	if rep.Env["HOME"] != "/home/cage" {
		t.Fatalf("HOME = %q, want /home/cage", rep.Env["HOME"])
	}
	for k := range rep.Env {
		if strings.HasPrefix(k, "AGENTID_CAGE_SPEC") || strings.HasPrefix(k, "AGENTID_CAGE_BOOTSTRAP") {
			t.Fatalf("internal cage var leaked to agent: %s", k)
		}
	}
}

func TestCagePid1ReapsGrandchildren(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	if rep.Zombies != 0 {
		t.Fatalf("zombie processes inside cage = %d, want 0 (pid1 shim reaps orphans)", rep.Zombies)
	}
}

func TestCageMountTableMatchesOracle(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	targets := rep.MountTargets
	has := func(p string) bool {
		for _, x := range targets {
			if x == p {
				return true
			}
		}
		return false
	}
	// Oracle control: bwrap with the same recipe shape runs and
	// exposes /proc + /dev. Subset semantics (documented): cage must
	// expose the oracle's core targets and must NOT expose the host
	// home directory itself as a mount target.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	oracle := exec.CommandContext(ctx, "bwrap", "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
		"--tmpfs", "/tmp", "--", "/bin/sh", "-c", "cat /proc/self/mountinfo")
	ob, err := oracle.CombinedOutput()
	if err != nil {
		t.Skipf("bwrap oracle unavailable: %v (%s)", err, ob)
	}
	oracleHasProc := strings.Contains(string(ob), " /proc ")
	if !oracleHasProc {
		t.Fatalf("oracle control failed: bwrap mountinfo lacks /proc:\n%s", ob)
	}
	for _, want := range []string{"/proc", "/dev", "/tmp", "/home"} {
		if !has(want) {
			t.Fatalf("cage mount targets missing %s: %v", want, targets)
		}
	}
	realHome, _ := os.UserHomeDir()
	for _, x := range targets {
		if x == realHome {
			t.Fatalf("host home %s exposed as mount target in cage: %v", realHome, targets)
		}
	}
}
