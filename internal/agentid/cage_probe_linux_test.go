package agentid

// S0 host-probe spike (docs/architecture/cage-design.md §12):
// probes P1–P5 + P7 executed against the real host primitives.
// Each test re-execs the test binary as a throwaway child so
// irreversibility (Landlock restrict) and namespace creation never
// pollute the test process itself. Skips are loud and specific:
// ENOSYS-class absence (kernel without the feature) skips; a
// present-but-wrong primitive fails the test.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const cageProbeChildEnv = "AGENTID_CAGE_PROBE_CHILD"

// runCageProbeChild re-execs this test binary running only testName
// with the child marker env set, and returns its combined output.
func runCageProbeChild(t *testing.T, testName string, extraEnv ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+testName+"$", "-test.v=false")
	cmd.Env = append(os.Environ(), cageProbeChildEnv+"=1")
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	if err != nil && !strings.Contains(string(out), "PROBE_ABI_ERROR=") {
		t.Fatalf("probe child %s failed: %v\noutput:\n%s", testName, err, out)
	}
	return string(out)
}

func probeMarker(out, key string) (string, bool) {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, key+"=") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+"=")), true
		}
	}
	return "", false
}

// --- P2: Landlock ABI + enforcement -------------------------------------

func cageProbeLandlockChild() int {
	r1, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		fmt.Printf("PROBE_ABI_ERROR=%v\n", errno)
		return 3
	}
	fmt.Printf("PROBE_ABI=%d\n", int(r1))

	allowedDir := os.Getenv("AGENTID_CAGE_PROBE_ALLOWED_DIR")
	handled := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE)
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	fdU, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		fmt.Printf("PROBE_CREATE_RULESET_ERROR=%v\n", errno)
		return 2
	}
	fd := int(fdU)
	defer unix.Close(fd)

	dirFd, err := unix.Open(allowedDir, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Printf("PROBE_OPEN_DIR_ERROR=%v\n", err)
		return 2
	}
	defer unix.Close(dirFd)
	beneath := unix.LandlockPathBeneathAttr{
		Allowed_access: unix.LANDLOCK_ACCESS_FS_READ_FILE,
		Parent_fd:      int32(dirFd),
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd),
		unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&beneath))); errno != 0 {
		fmt.Printf("PROBE_ADD_RULE_ERROR=%v\n", errno)
		return 2
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Printf("PROBE_NNP_ERROR=%v\n", err)
		return 2
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0); errno != 0 {
		fmt.Printf("PROBE_RESTRICT_ERROR=%v\n", errno)
		return 2
	}
	// Allowed path must still read.
	if _, err := os.ReadFile(filepath.Join(allowedDir, "allowed.txt")); err != nil {
		fmt.Printf("PROBE_ALLOWED=err:%v\n", err)
		return 2
	}
	fmt.Println("PROBE_ALLOWED=ok")
	// Outside path must be denied.
	if _, err := os.ReadFile("/etc/hostname"); err == nil {
		fmt.Println("PROBE_OUTSIDE=READABLE")
		return 2
	}
	fmt.Println("PROBE_OUTSIDE=denied")
	// Irreversibility: a second, wider ruleset stacked on top can
	// only narrow; the outside read must stay denied.
	etcFd, err := unix.Open("/etc", unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		fmt.Printf("PROBE_OPEN_ETC_ERROR=%v\n", err)
		return 2
	}
	defer unix.Close(etcFd)
	attr2 := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	fd2U, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr2)), unsafe.Sizeof(attr2), 0)
	if errno != 0 {
		fmt.Printf("PROBE_CREATE_RULESET2_ERROR=%v\n", errno)
		return 2
	}
	fd2 := int(fd2U)
	defer unix.Close(fd2)
	beneath2 := unix.LandlockPathBeneathAttr{
		Allowed_access: unix.LANDLOCK_ACCESS_FS_READ_FILE,
		Parent_fd:      int32(etcFd),
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd2),
		unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&beneath2))); errno != 0 {
		fmt.Printf("PROBE_ADD_RULE2_ERROR=%v\n", errno)
		return 2
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd2), 0, 0); errno != 0 {
		fmt.Printf("PROBE_RESTRICT2_ERROR=%v\n", errno)
		return 2
	}
	if _, err := os.ReadFile("/etc/hostname"); err == nil {
		fmt.Println("PROBE_RESTACK=READABLE")
		return 2
	}
	fmt.Println("PROBE_RESTACK=denied")
	return 0
}

func TestCageProbeLandlockEnforcesOnThisHost(t *testing.T) {
	if os.Getenv(cageProbeChildEnv) == "1" {
		os.Exit(cageProbeLandlockChild())
	}
	allowedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(allowedDir, "allowed.txt"), []byte("probe-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runCageProbeChild(t, "TestCageProbeLandlockEnforcesOnThisHost",
		"AGENTID_CAGE_PROBE_ALLOWED_DIR="+allowedDir)
	t.Logf("landlock probe output:\n%s", out)
	if v, ok := probeMarker(out, "PROBE_ABI_ERROR"); ok {
		if strings.Contains(v, "ENOSYS") || strings.Contains(v, "EOPNOTSUPP") || strings.Contains(v, "EPERM") {
			t.Skipf("landlock unavailable on this host: %s", v)
		}
		t.Fatalf("ABI query failed: %s", v)
	}
	abiStr, ok := probeMarker(out, "PROBE_ABI")
	if !ok {
		t.Fatalf("no PROBE_ABI marker in child output:\n%s", out)
	}
	abi, err := strconv.Atoi(abiStr)
	if err != nil || abi < 1 {
		t.Fatalf("implausible landlock ABI %q (err=%v)", abiStr, err)
	}
	t.Logf("PROBE_P2 landlock_abi=%d (kernel %s)", abi, kernelRelease(t))
	for key, want := range map[string]string{
		"PROBE_ALLOWED": "ok",
		"PROBE_OUTSIDE": "denied",
		"PROBE_RESTACK": "denied",
	} {
		got, ok := probeMarker(out, key)
		if !ok || got != want {
			t.Fatalf("%s = %q (present=%v), want %q\noutput:\n%s", key, got, ok, want, out)
		}
	}
}

// --- P1+P5: userns creation + netns with loopback DOWN -------------------

func cageProbeLoFlags() (uint16, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	var req [40]byte
	copy(req[:], "lo")
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCGIFFLAGS),
		uintptr(unsafe.Pointer(&req[0])))
	if errno != 0 {
		return 0, errno
	}
	// struct ifreq: name[16], then flags (short) at offset 16.
	return uint16(req[16]) | uint16(req[17])<<8, nil
}

func cageProbeNetnsIno() (uint64, error) {
	st, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return 0, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Ino, nil
	}
	return 0, fmt.Errorf("no Stat_t for netns")
}

// The child runs already inside fresh userns+netns (created by the
// parent via Cloneflags — the supervisor-realistic path, §20.15
// actor order step 1). Direct unix.Unshare(CLONE_NEWUSER) from the
// multithreaded Go test runtime returns EINVAL on this host
// (measured in the S0 spike); the design's pre-exec single-threaded
// bootstrap child is where unshare belongs, which is exactly the
// fork+cloneflags shape used here.
func cageProbeUsernsChild() int {
	ino, err := cageProbeNetnsIno()
	if err != nil {
		fmt.Printf("PROBE_NETNS_ERROR=%v\n", err)
		return 2
	}
	fmt.Printf("PROBE_NETNS_INO=%d\n", ino)
	fmt.Printf("PROBE_UID=%d\n", os.Getuid())
	flags, err := cageProbeLoFlags()
	if err != nil {
		fmt.Printf("PROBE_LO_ERROR=%v\n", err)
		return 2
	}
	fmt.Printf("PROBE_LO_FLAGS=0x%x\n", flags)
	return 0
}

func TestCageProbeUsernsCreatesNetns(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_PROBE_NS") == "1" {
		os.Exit(cageProbeUsernsChild())
	}
	parentIno, err := cageProbeNetnsIno()
	if err != nil {
		t.Fatalf("parent netns stat: %v", err)
	}
	parentFlags, err := cageProbeLoFlags()
	if err != nil {
		t.Fatalf("parent lo flags: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCageProbeUsernsCreatesNetns$", "-test.v=false")
	cmd.Env = append(os.Environ(), "AGENTID_CAGE_PROBE_NS=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
	}
	outB, err := cmd.CombinedOutput()
	out := string(outB)
	if err != nil {
		if strings.Contains(out, "operation not permitted") || strings.Contains(out, "invalid argument") {
			t.Skipf("userns/netns unavailable on this host: %v\n%s", err, out)
		}
		t.Fatalf("userns/netns probe child failed: %v\noutput:\n%s", err, out)
	}
	t.Logf("userns/netns probe output:\n%s", out)
	inoStr, ok := probeMarker(out, "PROBE_NETNS_INO")
	if !ok {
		t.Fatalf("no PROBE_NETNS_INO marker:\n%s", out)
	}
	childIno, err := strconv.ParseUint(inoStr, 10, 64)
	if err != nil {
		t.Fatalf("bad netns inode %q: %v", inoStr, err)
	}
	if childIno == parentIno {
		t.Fatalf("child netns inode %d equals parent %d — no new netns created", childIno, parentIno)
	}
	flagsStr, _ := probeMarker(out, "PROBE_LO_FLAGS")
	flags, err := strconv.ParseUint(strings.TrimPrefix(flagsStr, "0x"), 16, 16)
	if err != nil {
		t.Fatalf("bad lo flags %q: %v\n%s", flagsStr, err, out)
	}
	const iffUp = 0x1
	if parentFlags&iffUp == 0 {
		t.Fatalf("control failure: parent lo flags 0x%x lack IFF_UP", parentFlags)
	}
	if flags&iffUp != 0 {
		t.Fatalf("child lo flags 0x%x have IFF_UP set — loopback must start DOWN in fresh netns", flags)
	}
	t.Logf("PROBE_P1/P5 userns+netns ok; child lo flags=0x%x (DOWN), parent inode=%d child inode=%d", flags, parentIno, childIno)
}

// --- P3: seccomp filter load ---------------------------------------------

func cageProbeSeccompChild() int {
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Printf("PROBE_NNP_ERROR=%v\n", err)
		return 2
	}
	const (
		bpfJumpJeq     = 0x15
		bpfLdAbs       = 0x20
		bpfRet         = 0x06
		auditArchX8664 = 0xC000003E
	)
	eprem := uint32(unix.SECCOMP_RET_ERRNO | unix.EPERM)
	// seccomp_data: nr@0, arch@4. A starts zeroed — arch must be
	// loaded before the comparison (missing LD here EPERMs every
	// syscall after install; found empirically in the S0 spike).
	insns := []unix.SockFilter{
		{Code: bpfLdAbs, K: 4},                              // arch
		{Code: bpfJumpJeq, Jt: 1, Jf: 0, K: auditArchX8664}, // ok -> 3, else -> 2 (ERRNO)
		{Code: bpfRet, K: eprem},
		{Code: bpfLdAbs, K: 0},                               // nr
		{Code: bpfJumpJeq, Jt: 0, Jf: 1, K: unix.SYS_GETUID}, // getuid -> 5 (ERRNO), else -> 6 (ALLOW)
		{Code: bpfRet, K: eprem},
		{Code: bpfRet, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0,
		uintptr(unsafe.Pointer(&prog))); errno != 0 {
		fmt.Printf("PROBE_SECCOMP_ERROR=%v\n", errno)
		return 2
	}
	fmt.Println("PROBE_SECCOMP=installed")
	_, _, errno := unix.Syscall(unix.SYS_GETUID, 0, 0, 0)
	fmt.Printf("PROBE_GETUID_ERRNO=%d\n", int(errno))
	if errno == 0 {
		return 2
	}
	return 0
}

func TestCageProbeSeccompFilterLoads(t *testing.T) {
	if os.Getenv(cageProbeChildEnv) == "1" {
		os.Exit(cageProbeSeccompChild())
	}
	out := runCageProbeChild(t, "TestCageProbeSeccompFilterLoads")
	t.Logf("seccomp probe output:\n%s", out)
	if v, ok := probeMarker(out, "PROBE_SECCOMP_ERROR"); ok {
		if strings.Contains(v, "ENOSYS") || strings.Contains(v, "EINVAL") {
			t.Skipf("seccomp unavailable on this host: %s", v)
		}
		t.Fatalf("seccomp install failed: %s", v)
	}
	got, ok := probeMarker(out, "PROBE_GETUID_ERRNO")
	if !ok || got != strconv.Itoa(int(unix.EPERM)) {
		t.Fatalf("PROBE_GETUID_ERRNO=%q (present=%v), want EPERM=%d — filter did not deny getuid\n%s",
			got, ok, int(unix.EPERM), out)
	}
	t.Logf("PROBE_P3 seccomp filter installs and denies getuid with EPERM")
}

// --- P4: cgroup v2 delegation writability --------------------------------

func TestCageProbeCgroupDelegation(t *testing.T) {
	uid := os.Getuid()
	base := filepath.Join("/sys/fs/cgroup", fmt.Sprintf("user.slice/user-%d.slice", uid))
	dir := filepath.Join(base, fmt.Sprintf("agentid-probe-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		// Definite host fact: subtree not writable rootless here.
		// §8 ladder degrades loudly; the report records the fact.
		t.Logf("PROBE_P4 cgroup_delegation=refused mkdir_err=%v (base=%s)", err, base)
		return
	}
	defer os.Remove(dir)
	if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte("16"), 0o600); err != nil {
		t.Fatalf("PROBE_P4 mkdir ok but pids.max write failed (delegation half-broken): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pids.max"))
	if err != nil || strings.TrimSpace(string(got)) != "16" {
		t.Fatalf("PROBE_P4 pids.max readback = %q err=%v, want 16", string(got), err)
	}
	memErr := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("16777216"), 0o600)
	ctrls, _ := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	t.Logf("PROBE_P4 cgroup_delegation=writable pids.max=ok memory.max_err=%v controllers=%q",
		memErr, strings.TrimSpace(string(ctrls)))
}

// --- P7: systemd-run scope backend ----------------------------------------

func TestCageProbeSystemdRunScope(t *testing.T) {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		t.Skipf("systemd-run not installed: %v", err)
	}
	bus := fmt.Sprintf("/run/user/%d/bus", os.Getuid())
	if _, err := os.Stat(bus); err != nil {
		t.Skipf("no user session bus (%s): %v", bus, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "systemd-run", "--user", "--scope", "--", "/bin/true")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("PROBE_P7 systemd-run --user --scope -- /bin/true failed: %v\n%s", err, out)
	}
	t.Logf("PROBE_P7 systemd-run scope backend ok")
}

func kernelRelease(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}
