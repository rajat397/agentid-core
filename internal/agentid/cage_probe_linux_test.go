package agentid

// S0 host-probe spike (docs/architecture/cage-design.md §12):
// probes P1–P7 executed against the real host primitives.
// Each primitive test re-execs the test binary as a throwaway
// child so irreversibility (Landlock restrict) and namespace
// creation never pollute the test process itself. Kernel-feature
// absence is signalled by children with a dedicated
// *_UNAVAILABLE=<numeric errno> marker, which the parent turns
// into a loud Skip BEFORE any fatal; a present-but-wrong
// primitive fails the test. P6 is a test-only digest-pair
// comparator (production pairing is S1 packaging).

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	// Children signal kernel-feature absence with a dedicated
	// *_UNAVAILABLE=<errno> marker (numeric) and exit nonzero;
	// the parent turns it into a loud Skip. *_ERROR= markers are
	// likewise passed through so the parent's specific branches
	// (e.g. PROBE_ABI_ERROR) classify them — the helper fatals
	// only on UNMARKED nonzero exits (a real probe failure).
	if err != nil && !strings.Contains(string(out), "_UNAVAILABLE=") && !strings.Contains(string(out), "_ERROR=") {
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

// errnoOf extracts the numeric errno from an error chain (-1 none).
func errnoOf(err error) int {
	var en syscall.Errno
	if errors.As(err, &en) {
		return int(en)
	}
	return -1
}

// --- P2: Landlock ABI + enforcement -------------------------------------

func cageProbeLandlockChild() int {
	runtime.LockOSThread() // Landlock is per-thread; pin before restrict.
	r1, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EINVAL || errno == unix.EPERM {
			fmt.Printf("PROBE_ABI_UNAVAILABLE=%d\n", int(errno))
			return 3
		}
		fmt.Printf("PROBE_ABI_ERROR=%d\n", int(errno))
		return 2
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
	// Positive control: the outside file must be readable BEFORE
	// restrict (the denial asserted below is vacuous without this).
	if _, err := os.ReadFile("/etc/hostname"); err != nil {
		fmt.Printf("PROBE_PRE=err:%d\n", errnoOf(err))
		return 2
	}
	fmt.Println("PROBE_PRE=ok")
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
	} else if errnoOf(err) != int(unix.EACCES) {
		fmt.Printf("PROBE_OUTSIDE=err:%d\n", errnoOf(err))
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
	} else if errnoOf(err) != int(unix.EACCES) {
		fmt.Printf("PROBE_RESTACK=err:%d\n", errnoOf(err))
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
	if v, ok := probeMarker(out, "PROBE_ABI_UNAVAILABLE"); ok {
		t.Skipf("landlock unavailable on this host (errno %s)", v)
	}
	if v, ok := probeMarker(out, "PROBE_ABI_ERROR"); ok {
		t.Fatalf("landlock ABI query failed with unexpected errno %s", v)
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
		"PROBE_PRE":     "ok",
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

func cageProbeNsIno(path string) (uint64, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return sys.Ino, nil
	}
	return 0, fmt.Errorf("no Stat_t for %s", path)
}

// The child runs already inside fresh userns+netns (created by the
// parent via Cloneflags — the supervisor-realistic path, §20.15
// actor order step 1). Direct unix.Unshare(CLONE_NEWUSER) from the
// multithreaded Go test runtime returns EINVAL on this host
// (measured in the S0 spike); the design's pre-exec single-threaded
// bootstrap child is where unshare belongs, which is exactly the
// fork+cloneflags shape used here.
func cageProbeUsernsChild() int {
	ino, err := cageProbeNsIno("/proc/self/ns/net")
	if err != nil {
		fmt.Printf("PROBE_NETNS_ERROR=%v\n", err)
		return 2
	}
	fmt.Printf("PROBE_NETNS_INO=%d\n", ino)
	fmt.Printf("PROBE_UID=%d\n", os.Getuid())
	mntIno, err := cageProbeNsIno("/proc/self/ns/mnt")
	if err != nil {
		fmt.Printf("PROBE_MNTNS_ERROR=%v\n", err)
		return 2
	}
	fmt.Printf("PROBE_MNTNS_INO=%d\n", mntIno)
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
	parentIno, err := cageProbeNsIno("/proc/self/ns/net")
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
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNET | unix.CLONE_NEWNS,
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
		// Cloneflags rejection happens at Start (no child ran):
		// classify by NUMERIC errno only. Output-substring
		// matching is banned here — it masks real child
		// failures that print PROBE_*_ERROR markers.
		eno := errnoOf(err)
		if !strings.Contains(out, "PROBE_") && (eno == int(unix.EPERM) || eno == int(unix.EINVAL)) {
			t.Skipf("userns/netns unavailable on this host (errno %d): %v", eno, err)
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
	if uidStr, _ := probeMarker(out, "PROBE_UID"); uidStr != "0" {
		t.Fatalf("child uid = %q, want 0 inside mapped userns\n%s", uidStr, out)
	}
	parentMntIno, err := cageProbeNsIno("/proc/self/ns/mnt")
	if err != nil {
		t.Fatalf("parent mntns stat: %v", err)
	}
	mntStr, ok := probeMarker(out, "PROBE_MNTNS_INO")
	if !ok {
		t.Fatalf("no PROBE_MNTNS_INO marker:\n%s", out)
	}
	childMntIno, err := strconv.ParseUint(mntStr, 10, 64)
	if err != nil {
		t.Fatalf("bad mntns inode %q: %v", mntStr, err)
	}
	if childMntIno == parentMntIno {
		t.Fatalf("child mntns inode %d equals parent %d — CLONE_NEWNS not applied", childMntIno, parentMntIno)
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
	runtime.LockOSThread() // seccomp filters are per-thread; pin.
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		fmt.Printf("PROBE_NNP_ERROR=%v\n", err)
		return 2
	}
	const (
		bpfJumpJeq = 0x15
		bpfLdAbs   = 0x20
		bpfRet     = 0x06
	)
	var archConst uint32
	switch runtime.GOARCH {
	case "amd64":
		archConst = 0xC000003E // AUDIT_ARCH_X86_64
	case "arm64":
		archConst = 0xC00000B7 // AUDIT_ARCH_AARCH64
	default:
		fmt.Printf("PROBE_SECCOMP_UNAVAILABLE=%d\n", int(unix.ENOTSUP))
		return 3
	}
	eprem := uint32(unix.SECCOMP_RET_ERRNO | unix.EPERM)
	// seccomp_data: nr@0, arch@4. A starts zeroed — arch must be
	// loaded before the comparison (missing LD here EPERMs every
	// syscall after install; found empirically in the S0 spike).
	insns := []unix.SockFilter{
		{Code: bpfLdAbs, K: 4},                         // arch
		{Code: bpfJumpJeq, Jt: 1, Jf: 0, K: archConst}, // ok -> 3, else -> 2 (ERRNO)
		{Code: bpfRet, K: eprem},
		{Code: bpfLdAbs, K: 0},                               // nr
		{Code: bpfJumpJeq, Jt: 0, Jf: 1, K: unix.SYS_GETUID}, // getuid -> 5 (ERRNO), else -> 6 (ALLOW)
		{Code: bpfRet, K: eprem},
		{Code: bpfRet, K: unix.SECCOMP_RET_ALLOW},
	}
	prog := unix.SockFprog{Len: uint16(len(insns)), Filter: &insns[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0,
		uintptr(unsafe.Pointer(&prog))); errno != 0 {
		if errno == unix.ENOSYS || errno == unix.EINVAL || errno == unix.EPERM {
			fmt.Printf("PROBE_SECCOMP_UNAVAILABLE=%d\n", int(errno))
			return 3
		}
		fmt.Printf("PROBE_SECCOMP_ERROR=%d\n", int(errno))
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
	if v, ok := probeMarker(out, "PROBE_SECCOMP_UNAVAILABLE"); ok {
		t.Skipf("seccomp unavailable on this host (%s)", v)
	}
	if v, ok := probeMarker(out, "PROBE_SECCOMP_ERROR"); ok {
		t.Fatalf("seccomp install failed (errno %s)", v)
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
		if errors.Is(err, syscall.EACCES) {
			// Specific measured refusal (not delegated rootless):
			// §8 ladder degrades loudly (CG-E104); report records.
			t.Logf("PROBE_P4 cgroup_delegation=refused EACCES (base=%s)", base)
			return
		}
		t.Skipf("PROBE_P4 delegation base shape on this host: mkdir %s: %v", base, err)
	}
	defer os.Remove(dir)
	if err := os.WriteFile(filepath.Join(dir, "pids.max"), []byte("16"), 0o600); err != nil {
		t.Fatalf("PROBE_P4 mkdir ok but pids.max write failed (delegation half-broken): %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "pids.max"))
	if err != nil || strings.TrimSpace(string(got)) != "16" {
		t.Fatalf("PROBE_P4 pids.max readback = %q err=%v, want 16", string(got), err)
	}
	ctrlsB, err := os.ReadFile(filepath.Join(dir, "cgroup.controllers"))
	if err != nil {
		t.Fatalf("PROBE_P4 controllers read failed (half-broken delegation): %v", err)
	}
	ctrls := strings.TrimSpace(string(ctrlsB))
	memoryListed := false
	for _, tok := range strings.Fields(ctrls) {
		if tok == "memory" {
			memoryListed = true
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.max"), []byte("16777216"), 0o600); err != nil {
		if memoryListed {
			t.Fatalf("PROBE_P4 memory controller listed (%q) but memory.max write failed (delegation half-broken): %v", ctrls, err)
		}
		t.Logf("PROBE_P4 cgroup_delegation=partial pids.max=ok memory=not-enabled controllers=%q", ctrls)
		return
	}
	gotMem, err := os.ReadFile(filepath.Join(dir, "memory.max"))
	if err != nil || strings.TrimSpace(string(gotMem)) != "16777216" {
		t.Fatalf("PROBE_P4 memory.max readback = %q err=%v, want 16777216", string(gotMem), err)
	}
	t.Logf("PROBE_P4 cgroup_delegation=writable pids.max=ok memory.max=ok controllers=%q", ctrls)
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

// --- P6: companion/gate version pair (spike comparator) -----------------

// cageProbePairVerdict is the S0 spike comparator for design P6:
// production digest-pair wiring is S1 packaging work; this proves
// the comparison refuses loudly (CG-E106) on mismatch and on
// absent binaries — never silently ok.
func cageProbePairVerdict(supervisorPath, gatePath string) string {
	digest := func(p string) (string, bool) {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", false
		}
		return fmt.Sprintf("%x", sha256.Sum256(b)), true
	}
	sd, sok := digest(supervisorPath)
	gd, gok := digest(gatePath)
	if !sok || !gok {
		return "absent"
	}
	if sd != gd {
		return "mismatch"
	}
	return "match"
}

func TestCageProbeVersionPair(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "supervisor")
	b := filepath.Join(dir, "gate")
	if err := os.WriteFile(a, []byte("same-release-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("same-release-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := cageProbePairVerdict(a, a); v != "match" {
		t.Fatalf("identical pair verdict=%q, want match", v)
	}
	if v := cageProbePairVerdict(a, b); v != "match" {
		t.Fatalf("equal-content pair verdict=%q, want match", v)
	}
	if err := os.WriteFile(b, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := cageProbePairVerdict(a, b); v != "mismatch" {
		t.Fatalf("differing pair verdict=%q, want mismatch (CG-E106)", v)
	}
	if v := cageProbePairVerdict(a, filepath.Join(dir, "nope")); v != "absent" {
		t.Fatalf("absent gate verdict=%q, want absent (loud CG-E106, never silent ok)", v)
	}
	// Dev-host truth: no production pair exists yet (S1 builds it).
	// The probe must report absent loudly, not match.
	gateEnv := os.Getenv("AGENTID_CAGE_GATE_BIN")
	if gateEnv == "" {
		if v := cageProbePairVerdict(os.Args[0], gateEnv); v != "absent" {
			t.Fatalf("unconfigured pair verdict=%q, want absent", v)
		}
		t.Logf("PROBE_P6 version_pair=absent (unconfigured on dev host; production pairing is S1) refuse=CG-E106")
		return
	}
	v := cageProbePairVerdict(os.Args[0], gateEnv)
	t.Logf("PROBE_P6 version_pair=%s (supervisor=%s gate=%s)", v, os.Args[0], gateEnv)
}

func kernelRelease(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}
