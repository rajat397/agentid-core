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
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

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
	Env              map[string]string
	LoFlags          string
	Uid              int
	MetadataErr      string
	WorkspaceWrite   string
	OutsideWrite     string
	MaskedReadErr    string
	MaskFileSize     int64
	ShadowSize       int64
	Zombies          int
	OrphanPid        int
	OrphanPresent    bool
	DevNullWrite     string
	FailFdWriteErrno int
	ExecHome         string
	MemfdExec        string
	ExecViaLoader    string
	VarRunEntries    []string
	ExecSh           string
	ExecEnv          string
	FdList           []string
	RunEntries       []string
	SharedMounts     bool
	SymlinkShadow    int64
	SymlinkWrite     string
	MaskPathSizes    map[string]int64
	CloneProbe       string
	MountTargets     []string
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
	rep.Uid = os.Getuid()
	if f, err := os.OpenFile("/dev/null", os.O_WRONLY, 0); err == nil {
		if _, werr := f.Write([]byte("x")); werr == nil {
			rep.DevNullWrite = "ok"
		} else {
			rep.DevNullWrite = "err:write:" + werr.Error()
		}
		f.Close()
	} else {
		rep.DevNullWrite = "err:open:" + err.Error()
	}
	if p := rep.Env["CAGE_TEST_MASKFILE"]; p != "" {
		if st, err := os.Stat(p); err == nil {
			rep.MaskFileSize = st.Size()
		} else {
			rep.MaskFileSize = -1
		}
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
	// Orphaned grandchild: sh spawns sleep, prints its pid, exits;
	// sleep reparents to pid1 (the shim), dies 0.3s later; shim must
	// reap it. Positive control: pid captured, spawn error fatal.
	if out, err := exec.Command("/bin/sh", "-c", "sleep 0.3 & echo $!").Output(); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil {
			rep.OrphanPid = pid
		}
	}
	time.Sleep(1200 * time.Millisecond)
	rep.Zombies = cageCountZombies()
	if rep.OrphanPid > 0 {
		_, err := os.Stat(filepath.Join("/proc", strconv.Itoa(rep.OrphanPid)))
		rep.OrphanPresent = err == nil
	}
	// fd exactness snapshot at agent start (inherited set).
	if dir, err := os.Open("/proc/self/fd"); err == nil {
		names, _ := dir.Readdirnames(-1)
		for _, name := range names {
			tgt, _ := os.Readlink(filepath.Join("/proc/self/fd", name))
			rep.FdList = append(rep.FdList, name+"="+tgt)
		}
		dir.Close()
		sort.Strings(rep.FdList)
	}
	if ents, err := os.ReadDir("/run"); err == nil {
		for _, e := range ents {
			rep.RunEntries = append(rep.RunEntries, e.Name())
		}
		sort.Strings(rep.RunEntries)
	}
	// EXECUTE allowlist probes (S2): allowlisted /bin/sh runs;
	// non-allowlisted /usr/bin/env must fail EACCES.
	if out, err := exec.Command("/bin/sh", "-c", "echo EXECSH-OK").Output(); err == nil {
		rep.ExecSh = strings.TrimSpace(string(out))
	} else {
		rep.ExecSh = "err:" + err.Error()
	}
	if out, err := exec.Command("/usr/bin/env").Output(); err == nil {
		rep.ExecEnv = "EXECUTED:" + strings.TrimSpace(string(out))
	} else {
		rep.ExecEnv = "err:" + err.Error()
	}
	// Loader-as-executor probe (labelled equivalence, S2 review
	// P1): invoking ld.so directly on a non-allowlisted binary.
	loaderPath := "/lib64/ld-linux-x86-64.so.2"
	if runtime.GOARCH == "arm64" {
		loaderPath = "/lib64/ld-linux-aarch64.so.1"
	}
	if _, err := os.Stat(loaderPath); err != nil {
		rep.ExecViaLoader = "absent"
	} else if out, err := exec.Command(loaderPath, "/usr/bin/env").Output(); err == nil && strings.Contains(string(out), "PATH=") {
		rep.ExecViaLoader = "EXECUTED"
	} else if err != nil {
		rep.ExecViaLoader = "err:" + err.Error()
	}
	if ents, err := os.ReadDir("/var/run"); err == nil {
		for _, e := range ents {
			rep.VarRunEntries = append(rep.VarRunEntries, e.Name())
		}
		sort.Strings(rep.VarRunEntries)
	} else {
		rep.VarRunEntries = []string{"ERR:" + err.Error()}
	}
	// Symlink escape probes: workspace symlink -> /etc/shadow
	// reads masked content; symlink -> /etc write denied.
	_ = os.Symlink("/etc/shadow", "esc-shadow")
	if st, err := os.Stat("esc-shadow"); err == nil {
		rep.SymlinkShadow = st.Size()
	} else {
		rep.SymlinkShadow = -1
	}
	_ = os.Symlink("/etc", "esc-dir")
	if err := os.WriteFile("esc-dir/cage-escape-probe", []byte("x"), 0o600); err != nil {
		rep.SymlinkWrite = "denied:" + err.Error()
	} else {
		rep.SymlinkWrite = "WROTE"
	}
	// Masked-paths probe (colon list via env): dirs report entry
	// counts, files report sizes, absent reports -1.
	if list := rep.Env["CAGE_TEST_MASKPATHS"]; list != "" {
		rep.MaskPathSizes = map[string]int64{}
		for _, p := range strings.Split(list, ":") {
			st, err := os.Stat(p)
			if err != nil {
				rep.MaskPathSizes[p] = -1
				continue
			}
			if st.IsDir() {
				ents, _ := os.ReadDir(p)
				rep.MaskPathSizes[p] = int64(len(ents))
			} else {
				rep.MaskPathSizes[p] = st.Size()
			}
		}
	}
	// Forge probe: fd 3 must NOT be open in the agent (fail-fd
	// CLOEXEC sweep in the shim). A successful write here would
	// also forge a supervisor CageError and fail the harness run.
	forgeMsg := []byte("CAGE_FAIL code=CG-E104 forged-by-agent\n")
	_, _, werrno := unix.Syscall(unix.SYS_WRITE, 3, uintptr(unsafe.Pointer(&forgeMsg[0])), uintptr(len(forgeMsg)))
	rep.FailFdWriteErrno = int(werrno)
	// Exec-from-home probe: generated binary in /home/cage must
	// not execute (noexec mount is the barrier; Landlock / rule
	// grants EXECUTE layer-wide by union).
	if err := os.WriteFile("/home/cage/probe-exec.sh", []byte("#!/bin/sh\necho hi\n"), 0o755); err == nil {
		if _, err := exec.Command("/home/cage/probe-exec.sh").Output(); err != nil {
			rep.ExecHome = "err:" + err.Error()
		} else {
			rep.ExecHome = "EXECUTED"
		}
	} else {
		rep.ExecHome = "err:write:" + err.Error()
	}
	// Memfd exec probe: memfd_create is seccomp-denied (measured
	// bypass of noexec mounts via fexecve on this kernel).
	if fd, err := unix.MemfdCreate("cageprobe", 0); err == nil {
		_, _ = unix.Write(fd, []byte("#!/bin/sh\necho MEMFD-EXECUTED\n"))
		_ = unix.Fchmod(fd, 0o755)
		out, err := exec.Command(fmt.Sprintf("/proc/self/fd/%d", fd)).Output()
		if err == nil && strings.Contains(string(out), "MEMFD-EXECUTED") {
			rep.MemfdExec = "EXECUTED"
		} else {
			rep.MemfdExec = "err:" + fmt.Sprint(err)
		}
		unix.Close(fd)
	} else {
		rep.MemfdExec = "err:create:" + err.Error()
	}
	// Clone probes via a throwaway helper re-exec.
	helper := exec.Command(os.Args[0], "-test.run=^TestCageCloneProbeEntry$", "-test.v=false")
	helper.Env = append(os.Environ(), "CAGE_CLONE_PROBE=1")
	if out, err := helper.CombinedOutput(); err == nil {
		rep.CloneProbe = strings.TrimSpace(string(out))
	} else {
		rep.CloneProbe = "err:" + err.Error() + " out:" + string(out)
	}
	if b, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		rep.SharedMounts = strings.Contains(string(b), " shared:") || strings.Contains(string(b), " master:")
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
		EnvAllow:       []string{"SAFE_KEEP", "CAGE_TEST_HOSTHOME", "CAGE_SMOKE_AGENT", "FAKE_SECRET_TOKEN"},
		ExecAllow:      []string{"/bin/sh"},
		MaskPaths:      []string{filepath.Join(fakeHome, ".ssh")},
		LimitsOptional: true,
		Stdout:         &stdout,
		Stderr:         &stderr,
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
		"GIT_CONFIG=/tmp/evilconfig",
		"GIT_CONFIG_GLOBAL=/x", "APP_TOKEN=x", "MY_SECRET=x", "APP_APIKEY=x",
		"APP_PASSWD=x", "AWS_FOO=x", "GOOGLE_FOO=x", "AZURE_FOO=x",
		"KUBERNETES_SERVICE=x", "DYLD_FALLBACK=x", "X_DATABASE_URL_Y=x",
		"SID_TOKEN_REQUEST_URL=x", "REDIS_USER_BOB=x", "SOME_API_KEY=x",
		"NORMAL=1",
	}, []string{"KEEP_ME", "MY_TOKEN", "NORMAL", "MISSING_VAR", "GIT_CONFIG",
		"GIT_CONFIG_GLOBAL", "APP_TOKEN", "MY_SECRET", "APP_APIKEY", "APP_PASSWD",
		"AWS_FOO", "GOOGLE_FOO", "AZURE_FOO", "KUBERNETES_SERVICE", "DYLD_FALLBACK",
		"X_DATABASE_URL_Y", "SID_TOKEN_REQUEST_URL", "REDIS_USER_BOB", "SOME_API_KEY"})
	m := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	for _, absent := range []string{"MY_TOKEN", "AWS_SECRET_ACCESS_KEY", "REDIS_URL", "DATABASE_URL", "LD_PRELOAD", "MISSING_VAR", "GIT_CONFIG",
		"GIT_CONFIG_GLOBAL", "APP_TOKEN", "MY_SECRET", "APP_APIKEY", "APP_PASSWD",
		"AWS_FOO", "GOOGLE_FOO", "AZURE_FOO", "KUBERNETES_SERVICE", "DYLD_FALLBACK",
		"X_DATABASE_URL_Y", "SID_TOKEN_REQUEST_URL", "REDIS_USER_BOB", "SOME_API_KEY"} {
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
	loFlags, perr := strconv.ParseUint(strings.TrimPrefix(rep.LoFlags, "0x"), 16, 16)
	if perr != nil || loFlags&0x1 != 0 {
		t.Fatalf("loopback flags %q (parse err=%v): IFF_UP must be clear in smoke cage (S1 lo DOWN)", rep.LoFlags, perr)
	}
	if rep.Uid != 0 {
		t.Fatalf("agent uid=%d, want 0 (inside-root mapped to host operator uid; execve cap rule measured S1, subuid drop is S2 hardening)", rep.Uid)
	}
	if rep.DevNullWrite != "ok" {
		t.Fatalf("/dev/null write = %q, want ok (Landlock /dev rule)", rep.DevNullWrite)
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
	if rep.FailFdWriteErrno != 9 {
		t.Fatalf("agent write to fd3 errno=%d, want EBADF(9) — authenticated fail fd leaked into agent", rep.FailFdWriteErrno)
	}
	if rep.ExecHome == "EXECUTED" || !strings.Contains(rep.ExecHome, "permission denied") {
		t.Fatalf("exec from /home/cage = %q, want permission denied (noexec mount barrier in S1)", rep.ExecHome)
	}
	if rep.MemfdExec == "EXECUTED" || !strings.Contains(rep.MemfdExec, "err:create:") {
		t.Fatalf("memfd probe = %q, want create denied EPERM (seccomp SYS_MEMFD_CREATE deny)", rep.MemfdExec)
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
	if rep.OrphanPid <= 0 {
		t.Fatalf("orphan pid not captured (%d): positive control missing, reaping claim would be vacuous", rep.OrphanPid)
	}
	if rep.OrphanPresent {
		t.Fatalf("orphan %d still present after sleep+exit: pid1 shim did not reap it", rep.OrphanPid)
	}
	if rep.Zombies != 0 {
		t.Fatalf("zombie processes inside cage = %d, want 0 (pid1 shim reaps orphans)", rep.Zombies)
	}
}

// TestCageSmokeFileMask distinguishes a REAL file mask from
// absence: the secret file lives inside the workspace (visible
// via the rw bind), so only the bind-empty mask applied after
// the workspace bind yields size 0 (unmasked would read the real
// 10-byte content; skipped mask would too).
func TestCageSmokeFileMask(t *testing.T) {
	rep, _ := runCageSmoke(t, func(spec *CageSpec) {
		secret := filepath.Join(spec.Workspace, "masked-secret.txt")
		if err := os.WriteFile(secret, []byte("REALSECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		spec.MaskPaths = append(spec.MaskPaths, secret)
		spec.HostEnv = append(spec.HostEnv, "CAGE_TEST_MASKFILE="+secret)
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_TEST_MASKFILE")
	})
	if rep.MaskFileSize != 0 {
		t.Fatalf("masked file size=%d, want 0 (bind-empty mask over workspace file; 10 would mean unmasked, -1 absent)", rep.MaskFileSize)
	}
}

// TestCageSeccompFilterLayout re-derives every jump target of the
// production filter (S1 review P2: one was off by one, benign only
// by syscall-number coincidence).
func TestCageSeccompFilterLayout(t *testing.T) {
	f := cageSeccompFilter(0xC000003E)
	if len(f) < 10 {
		t.Fatalf("filter suspiciously short: %d insns", len(f))
	}
	if f[0].Code != 0x20 || f[0].K != 4 {
		t.Fatalf("insn0 = %+v, want LD arch (abs 4)", f[0])
	}
	dst := func(i int, off uint8) int { return i + 1 + int(off) }
	if dst(1, f[1].Jt) != 3 || dst(1, f[1].Jf) != 2 {
		t.Fatalf("arch JEQ targets jt=%d jf=%d, want 3/2", dst(1, f[1].Jt), dst(1, f[1].Jf))
	}
	lastErrno, lastAllow := len(f)-1, len(f)-2
	if f[lastAllow].Code != 0x06 || f[lastAllow].K != unix.SECCOMP_RET_ALLOW {
		t.Fatalf("second-last insn = %+v, want RET ALLOW", f[lastAllow])
	}
	if f[lastErrno].Code != 0x06 || f[lastErrno].K != uint32(unix.SECCOMP_RET_ERRNO|unix.EPERM) {
		t.Fatalf("last insn = %+v, want RET ERRNO|EPERM", f[lastErrno])
	}
	denied := map[uint32]bool{}
	cloneIdx := -1
	for i, in := range f {
		if in.Jt > 0 && dst(i, in.Jt) >= len(f) {
			t.Fatalf("insn %d jt target %d out of range", i, dst(i, in.Jt))
		}
		if in.Jf > 0 && dst(i, in.Jf) >= len(f) {
			t.Fatalf("insn %d jf target %d out of range", i, dst(i, in.Jf))
		}
		if in.Code == 0x15 && i >= 4 {
			if in.K == unix.SYS_CLONE {
				cloneIdx = i
			} else if in.Jt > 0 {
				if dst(i, in.Jt) != lastErrno {
					t.Fatalf("deny JEQ insn %d (nr=%d) jt->%d, want ERRNO at %d", i, in.K, dst(i, in.Jt), lastErrno)
				}
				denied[in.K] = true
			}
		}
		if in.Code == 0x45 { // JSET clone-flag mask
			if dst(i, in.Jt) != lastErrno {
				t.Fatalf("JSET insn %d jt->%d, want ERRNO at %d", i, dst(i, in.Jt), lastErrno)
			}
		}
	}
	if cloneIdx < 0 {
		t.Fatal("clone JEQ not found in filter")
	}
	if dst(cloneIdx, f[cloneIdx].Jf) != lastAllow {
		t.Fatalf("clone JEQ jf->%d, want RET ALLOW at %d (off-by-one regression)", dst(cloneIdx, f[cloneIdx].Jf), lastAllow)
	}
	want := map[uint32]bool{}
	for _, nr := range cageSeccompDenyList() {
		want[uint32(nr)] = true
	}
	if len(denied) != len(want) {
		t.Fatalf("deny-set size = %d, want %d (full equality with cageSeccompDenyList)", len(denied), len(want))
	}
	for nr := range want {
		if !denied[nr] {
			t.Fatalf("syscall %d missing from filter deny set", nr)
		}
	}
	if denied[unix.SYS_CLONE3] {
		t.Fatal("clone3 must NOT be in deny set (S1 measured deviation: glibc pthread_create)")
	}
}

// TestCageWorkspaceGuard: /, $HOME, and SYMLINKS to them must
// refuse CG-E108 preflight (resolved-path compare, specs carry
// the resolved path). No cage is spawned for refusals.
func TestCageWorkspaceGuard(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skipf("no home dir: %v", err)
	}
	rootLink := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink("/", rootLink); err != nil {
		t.Fatal(err)
	}
	homeLink := filepath.Join(t.TempDir(), "homelink")
	if err := os.Symlink(home, homeLink); err != nil {
		t.Fatal(err)
	}
	for _, ws := range []string{"/", rootLink, home, homeLink} {
		_, err := RunCage(context.Background(), CageSpec{Workspace: ws, AgentArgv: []string{"/bin/true"}})
		var ce *CageError
		if !errors.As(err, &ce) || ce.Code != "CG-E108" {
			t.Fatalf("workspace %q: err=%v, want CG-E108 refusal", ws, err)
		}
	}
}

func TestCageCLIBadLimits(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := CageCLI([]string{"run", "--limits", "bogus", "--", "/bin/true"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("bad --limits code=%d, want 2 (stderr=%q)", code, errBuf.String())
	}
}

// TestCageSmokeMaskAliasWorkspace: workspace given as a SYMLINK
// to a directory containing a masked secret file. Supervisor
// resolves before marshaling, so bootstrap binds the RESOLVED
// path and the after-bind file mask covers it (pre-fix the
// alias bind evaded the mask and the agent read real content).
func TestCageSmokeMaskAliasWorkspace(t *testing.T) {
	rep, _ := runCageSmoke(t, func(spec *CageSpec) {
		dir := t.TempDir()
		secret := filepath.Join(dir, "id_rsa")
		if err := os.WriteFile(secret, []byte("ALIASSECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "wslink")
		if err := os.Symlink(dir, link); err != nil {
			t.Fatal(err)
		}
		spec.Workspace = link
		spec.MaskPaths = append(spec.MaskPaths, secret)
		spec.HostEnv = append(spec.HostEnv, "CAGE_TEST_MASKFILE="+secret)
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_TEST_MASKFILE")
	})
	if rep.MaskFileSize != 0 {
		t.Fatalf("alias-workspace masked file size=%d, want 0 (resolved bind + mask; nonzero = alias evasion or absence)", rep.MaskFileSize)
	}
}

type cageBlockingWriter struct{ release chan struct{} }

func (w *cageBlockingWriter) Write(p []byte) (int, error) {
	<-w.release
	return len(p), nil
}

// TestCageDrainBounded: a stderr consumer blocked forever must
// not hang the supervisor after the agent exits (bounded drain
// grace + abandon on both normal and cancel paths).
func TestCageDrainBounded(t *testing.T) {
	w := &cageBlockingWriter{release: make(chan struct{})}
	defer close(w.release)
	var stdout bytes.Buffer
	spec := CageSpec{
		Workspace:      t.TempDir(),
		AgentArgv:      []string{"/bin/sh", "-c", "echo boom >&2"},
		LimitsOptional: true,
		Stdout:         &stdout,
		Stderr:         w,
	}
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := RunCage(context.Background(), spec)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunCage err=%v, want nil (agent exit 0, drain abandon)", err)
		}
		if el := time.Since(start); el > 20*time.Second {
			t.Fatalf("RunCage took %v with blocked stderr writer, want bounded (<20s)", el)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("RunCage hung >30s with blocked stderr writer (drain unbounded)")
	}
}

func TestCageSelfCheckEntry(t *testing.T) {
	if os.Getenv("CAGE_SELFCHECK") != "1" {
		return
	}
	runtime.LockOSThread()
	if os.Getenv("CAGE_SELFCHECK_MODE") == "installed" {
		if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
			fmt.Println("SC_ERR=prctl")
			os.Exit(2)
		}
		if err := cageSeccompInstall(); err != nil {
			fmt.Println("SC_ERR=install")
			os.Exit(2)
		}
	}
	fmt.Printf("SC_CONF=%v\n", cageSelfCheckConfined())
	os.Exit(0)
}

// TestCageSelfCheckConfined: child-process falsifier — pinned
// thread WITH filter installed reports confined; without install
// it must report false (negative control).
func TestCageSelfCheckConfined(t *testing.T) {
	run := func(mode string) string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCageSelfCheckEntry$", "-test.v=false")
		cmd.Env = append(os.Environ(), "CAGE_SELFCHECK=1", "CAGE_SELFCHECK_MODE="+mode)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("selfcheck child mode=%s: %v\n%s", mode, err, out)
		}
		return string(out)
	}
	if out := run("none"); !strings.Contains(out, "SC_CONF=false") {
		t.Fatalf("uninstalled child: got %q, want SC_CONF=false", out)
	}
	if out := run("installed"); !strings.Contains(out, "SC_CONF=true") {
		t.Fatalf("installed+pinned child: got %q, want SC_CONF=true", out)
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

// --- S2 falsifiers -----------------------------------------------------------

func TestCageExecAllowlistBounded(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	if rep.ExecSh != "EXECSH-OK" {
		t.Fatalf("allowlisted /bin/sh exec = %q, want EXECSH-OK", rep.ExecSh)
	}
	if rep.ExecViaLoader != "absent" && rep.ExecViaLoader != "EXECUTED" {
		t.Fatalf("loader-as-executor probe = %q, want EXECUTED (documented equivalence: loader is an allowlisted interpreter class)", rep.ExecViaLoader)
	}
	if rep.ExecEnv == "" || strings.HasPrefix(rep.ExecEnv, "EXECUTED") || !strings.Contains(rep.ExecEnv, "permission denied") {
		t.Fatalf("non-allowlisted /usr/bin/env exec = %q, want permission denied (EXECUTE allowlist)", rep.ExecEnv)
	}
}

func TestCageMaskedCredentialPathsAbsent(t *testing.T) {
	fakeHome, err := os.MkdirTemp("/var/tmp", "cagefakehome")
	if err != nil {
		t.Skipf("/var/tmp not writable for distinguishing mask tree: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(fakeHome) })
	dirs := []string{".ssh", ".aws", ".gnupg", ".kube", ".config/gh"}
	files := []string{".docker/config.json", ".netrc", ".git-credentials"}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(fakeHome, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeHome, d, "secret"), []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		p := filepath.Join(fakeHome, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("SECRET"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{"/etc/shadow", "/etc/gshadow"}
	for _, d := range dirs {
		paths = append(paths, filepath.Join(fakeHome, d))
	}
	for _, f := range files {
		paths = append(paths, filepath.Join(fakeHome, f))
	}
	rep, _ := runCageSmoke(t, func(spec *CageSpec) {
		spec.MaskHome = fakeHome
		spec.HostEnv = append(spec.HostEnv, "CAGE_TEST_MASKPATHS="+strings.Join(paths, ":"))
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_TEST_MASKPATHS")
	})
	if rep.MaskPathSizes == nil {
		t.Fatal("agent mask probe missing (CAGE_TEST_MASKPATHS env not passed?)")
	}
	for _, p := range paths {
		if got := rep.MaskPathSizes[p]; got != 0 {
			t.Fatalf("mask path %s = %d, want 0 (masked empty; 6=secret visible, -1=absent would mean mask skipped)", p, got)
		}
	}
}

func TestCageWriteOutsideWorkspaceDenied(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	if rep.OutsideWrite == "WROTE" || !strings.HasPrefix(rep.OutsideWrite, "denied:") {
		t.Fatalf("outside write = %q, want denied (ro root)", rep.OutsideWrite)
	}
	if _, err := os.Stat("/etc/cage-escape-probe"); !os.IsNotExist(err) {
		t.Fatalf("host-side escape file exists (stat err=%v) — cage write leaked", err)
	}
}

func TestCageWorkspaceSymlinkEscapeDenied(t *testing.T) {
	// Positive control: host shadow is non-empty here, so size 0
	// in-cage can only be the mask (assert-or-skip).
	hostShadow := int64(-1)
	if st, err := os.Stat("/etc/shadow"); err == nil {
		hostShadow = st.Size()
	}
	rep, _ := runCageSmoke(t, nil)
	if hostShadow <= 0 {
		t.Skip("host /etc/shadow empty: symlink-shadow assert vacuous")
	}
	if rep.SymlinkShadow != 0 {
		t.Fatalf("symlink->/etc/shadow size=%d, want 0 (mask over resolved path)", rep.SymlinkShadow)
	}
	if rep.SymlinkWrite == "WROTE" || !strings.HasPrefix(rep.SymlinkWrite, "denied:") {
		t.Fatalf("symlink->/etc write = %q, want denied", rep.SymlinkWrite)
	}
}

func TestCageFdExactnessAndRunMask(t *testing.T) {
	rep, _ := runCageSmoke(t, nil)
	for _, ent := range rep.FdList {
		nStr, tgt, _ := strings.Cut(ent, "=")
		n, err := strconv.Atoi(nStr)
		if err != nil {
			t.Fatalf("bad fd entry %q", ent)
		}
		if n <= 2 {
			continue
		}
		// Only Go-runtime-internal anon fds may exist post-exec;
		// the transient ReadDir fd (target /proc/self/fd) is the
		// agent's own listing artifact.
		if strings.HasPrefix(tgt, "/proc/") && strings.HasSuffix(tgt, "/fd") {
			continue // agent's own listing dir fd
		}
		if !strings.Contains(tgt, "anon_inode") {
			t.Fatalf("agent inherited fd %s -> %s (exact-set violation; only stdio + runtime anon fds allowed)", nStr, tgt)
		}
	}
	if len(rep.RunEntries) != 1 || rep.RunEntries[0] != "agentid" {
		t.Fatalf("/run entries = %v, want exactly [agentid] (host sockets masked)", rep.RunEntries)
	}
	for _, e := range rep.VarRunEntries {
		if e != "agentid" {
			t.Fatalf("/var/run entry %q present (want only agentid; subset = host sockets masked)", e)
		}
	}
	if rep.SharedMounts {
		t.Fatal("shared mounts present inside cage (propagation must be private)")
	}
}

// TestCageExecAllowlistValidation: operator entries must be
// absolute regular files outside cover mounts (fail-closed).
func TestCageExecAllowlistValidation(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "fakebin")
	if err := os.WriteFile(bin, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	argv := []string{"/bin/true"}
	// Non-covered tree under /var/tmp isolates the regular-file
	// branch from the cover check (TempDir is /tmp = covered).
	vdir, verr := os.MkdirTemp("/var/tmp", "cagevalid")
	if verr != nil {
		t.Skipf("/var/tmp not writable: %v", verr)
	}
	t.Cleanup(func() { os.RemoveAll(vdir) })
	subdir := filepath.Join(vdir, "subdir")
	if err := os.MkdirAll(subdir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/tmp/cage-covered-target", []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove("/tmp/cage-covered-target") })
	coverLink := filepath.Join(vdir, "coverlink")
	if err := os.Symlink("/tmp/cage-covered-target", coverLink); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		spec CageSpec
	}{
		{"directory entry", CageSpec{AgentArgv: argv, ExecAllow: []string{subdir}}},
		{"relative entry", CageSpec{AgentArgv: argv, ExecAllow: []string{"bin/sh"}}},
		{"covered entry", CageSpec{AgentArgv: argv, ExecAllow: []string{"/tmp/somebin"}}},
		{"symlink-to-covered entry", CageSpec{AgentArgv: argv, ExecAllow: []string{coverLink}}},
		{"missing entry", CageSpec{AgentArgv: argv, ExecAllow: []string{"/usr/bin/definitely-missing-xyz"}}},
		{"argv0 is dir", CageSpec{AgentArgv: []string{subdir}}},
	}
	for _, tc := range cases {
		if _, _, err := cageExecAllowlist(tc.spec, ""); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}
	// FIFO entry is not a regular file (non-covered location).
	fifo := filepath.Join(vdir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err == nil {
		if _, _, err := cageExecAllowlist(CageSpec{AgentArgv: argv, ExecAllow: []string{fifo}}, ""); err == nil {
			t.Fatal("fifo entry: expected error, got nil")
		}
	}
	// Covered target file itself must never appear in skip set for
	// operator entries: covered operator entries refuse outright
	// (asserted above); skip-scoping: with no ExecAllow, loader
	// paths are skip-tolerant and operator-style paths are not.
	if _, skip, err := cageExecAllowlist(CageSpec{AgentArgv: argv}, ""); err != nil {
		t.Fatal(err)
	} else {
		loaderSkipped := false
		for _, p := range skip {
			if strings.Contains(p, "ld-linux") {
				loaderSkipped = true
			}
		}
		if !loaderSkipped {
			t.Fatalf("loader paths must be in skip-missing set: %v", skip)
		}
		// Operator entries are never skip-tolerant.
		if _, skip2, err := cageExecAllowlist(CageSpec{AgentArgv: argv, ExecAllow: []string{"/bin/sh"}}, ""); err != nil {
			t.Fatal(err)
		} else {
			for _, p := range skip2 {
				if p == "/usr/bin/dash" || p == "/bin/sh" {
					t.Fatalf("operator entry %s must not be skip-tolerant: %v", p, skip2)
				}
			}
		}
	}
	// Valid: agent + loader candidates resolved, no error.
	paths, _, err := cageExecAllowlist(CageSpec{AgentArgv: argv, ExecAllow: []string{"/bin/sh"}}, "")
	if err != nil {
		t.Fatalf("valid allowlist: %v", err)
	}
	found := map[string]bool{}
	for _, p := range paths {
		found[p] = true
	}
	if !found["/usr/bin/true"] && !found["/bin/true"] {
		t.Fatalf("agent path missing from allowlist: %v", paths)
	}
}

func TestCageMaskHomeUnresolvableRefuses(t *testing.T) {
	t.Setenv("HOME", "")
	_, err := RunCage(context.Background(), CageSpec{Workspace: t.TempDir(), AgentArgv: []string{"/bin/true"}, LimitsOptional: true})
	var ce *CageError
	if !errors.As(err, &ce) || ce.Code != "CG-E108" {
		t.Fatalf("err=%v, want CG-E108 (fail-closed masks)", err)
	}
	if strings.Contains(err.Error(), "CG-E108: CG-E108") {
		t.Fatalf("double code prefix in error: %v", err)
	}
}

func TestCageCLIAllowExec(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := CageCLI([]string{"run", "--workspace", t.TempDir(), "--limits", "optional", "--allow-exec", "/bin/sh", "--", "/bin/true"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("CLI allow-exec run code=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
}

func TestCageSystemdProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_SYSDBL") != "1" {
		return
	}
	fmt.Printf("P1=%v P2=%v\n", cageSystemdRunAvailable(), cageSystemdRunAvailable())
	os.Exit(0)
}

// Fresh-subprocess falsifier: the Once cache bug (call-local ok)
// made the SECOND call return false; in-process the Once is
// already consumed by earlier tests so equality alone is vacuous.
func TestCageSystemdProbeCached(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestCageSystemdProbeEntry$", "-test.v=false")
	cmd.Env = append(os.Environ(), "CAGE_SYSDBL=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("probe child: %v\n%s", err, out)
	}
	s := string(out)
	if strings.Contains(s, "P1=true") && !strings.Contains(s, "P2=true") {
		t.Fatalf("probe cache bug: first=true second=false in %q", s)
	}
	if strings.Contains(s, "P1=false") && strings.Contains(s, "P2=true") {
		t.Fatalf("probe cache inconsistent: %q", s)
	}
	if strings.Contains(s, "P1=false") {
		t.Skip("systemd-run unavailable on this host")
	}
}

func TestCageCLILimitsBackend(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := CageCLI([]string{"run", "--limits-backend", "bogus", "--", "/bin/true"}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("bogus --limits-backend code=%d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	code = CageCLI([]string{"run", "--workspace", t.TempDir(), "--limits", "optional", "--limits-backend", "auto", "--", "/bin/true"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("--limits-backend auto code=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
}
