//go:build linux

package agentid

// Cage supervisor mechanism (Linux): supervisor spawns a bootstrap
// child (user+mount+net+ipc+uts+cgroup namespaces via cloneflags),
// which joins the cgroup (step 2), sets up mounts (§4), then
// fork-execs the pid1 shim into a fresh pid namespace. The shim
// remounts /proc, applies Landlock + seccomp, and forks the agent.
// See cage-design.md §2.2/§20.15 actor order.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func cageBinPath(spec CageSpec) string {
	if spec.BinPath != "" {
		return spec.BinPath
	}
	p, err := os.Executable()
	if err != nil {
		return ""
	}
	return p
}

func cageIsTestBinary(binPath string) bool {
	return strings.HasSuffix(binPath, ".test")
}

func cageEntryArgs(kind, testName string, testMode bool) []string {
	if testMode {
		return []string{"-test.run=^" + testName + "$", "-test.v=false"}
	}
	return []string{kind}
}

// cageReadBoundedLine reads one line, discarding beyond max bytes
// (fail markers are short; an unbounded line must not OOM the
// supervisor — chunk forwarding handles stderr separately).
func cageReadBoundedLine(r *bufio.Reader, max int) (string, error) {
	var sb strings.Builder
	for {
		b, err := r.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		if b == '\n' {
			return sb.String(), nil
		}
		if sb.Len() < max {
			sb.WriteByte(b)
		}
	}
}

// cageExecAllowlist computes the §20.1 EXECUTE allowlist and the
// subset whose absence in-cage is tolerable (ExecSkipMissing):
// agent binary (resolved; host path may be cover-mounted, staged
// variant covers), dynamic-loader paths enumerated concretely
// (existing candidates only, symlink-resolved), operator
// ExecAllow entries (must be absolute regular files, exist
// host-side, and NOT be cover-mounted — refuse loudly instead of
// staging silently or granting a directory subtree).
func cageExecAllowlist(spec CageSpec, binPath string) (paths, skipMissing []string, err error) {
	seen := map[string]bool{}
	out := []string{}
	skip := map[string]bool{}
	add := func(p string, tolerant bool) error {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("exec allowlist path %q must be absolute", p)
		}
		st, serr := os.Stat(p)
		if serr != nil {
			return fmt.Errorf("exec allowlist path %s: %w", p, serr)
		}
		if st.IsDir() || !st.Mode().IsRegular() {
			return fmt.Errorf("exec allowlist path %s is not a regular file; list binary files", p)
		}
		rp, rerr := filepath.EvalSymlinks(p)
		if rerr != nil {
			return fmt.Errorf("exec allowlist path %s: %w", p, rerr)
		}
		if !seen[rp] {
			seen[rp] = true
			out = append(out, rp)
			if tolerant {
				skip[rp] = true
			}
		}
		return nil
	}
	// Shim binary itself (for mcp-shim fork post-restriction):
	// host path + staged variant when cover-mounted.
	if binPath != "" {
		_ = add(binPath, true)
		if cagePathCovered(binPath) && !seen["/run/agentid/.cage-bin"] {
			seen["/run/agentid/.cage-bin"] = true
			out = append(out, "/run/agentid/.cage-bin")
			skip["/run/agentid/.cage-bin"] = true
		}
	}
	argv0 := spec.AgentArgv[0]
	if !filepath.IsAbs(argv0) {
		if lp, lerr := exec.LookPath(argv0); lerr == nil {
			argv0 = lp
		}
	}
	if abs, aerr := filepath.Abs(argv0); aerr == nil {
		argv0 = abs
	}
	if err := add(argv0, true); err != nil {
		return nil, nil, err
	}
	if cagePathCovered(argv0) {
		// Bootstrap stages the agent binary here (fd bind).
		if !seen["/run/agentid/.cage-agent"] {
			seen["/run/agentid/.cage-agent"] = true
			out = append(out, "/run/agentid/.cage-agent")
		}
	}
	for _, c := range []string{
		"/lib64/ld-linux-x86-64.so.2", "/lib/ld-linux.so.2",
		"/lib64/ld-linux-aarch64.so.1", "/lib/ld-linux-aarch64.so.1",
	} {
		if _, serr := os.Stat(c); serr == nil {
			_ = add(c, true)
		}
	}
	for _, p := range spec.ExecAllow {
		checkPath := p
		if rp, rerr := filepath.EvalSymlinks(p); rerr == nil {
			checkPath = rp
		}
		if cagePathCovered(checkPath) {
			return nil, nil, fmt.Errorf("exec allowlist path %s (resolved %s) is under a cover mount (/tmp, /home, /run); move the binary to a visible path", p, checkPath)
		}
		if err := add(p, false); err != nil {
			return nil, nil, err
		}
	}
	skipList := make([]string, 0, len(skip))
	for p := range skip {
		skipList = append(skipList, p)
	}
	return out, skipList, nil
}

// cageCloseInheritedFds closes INHERITED fds >2 except keep (the
// shim fail fd): those without FD_CLOEXEC other than keep.
// Go-runtime-created fds (epoll/eventfd) carry CLOEXEC and are
// left alone — closing them crashes the runtime netpoll (measured
// S2: epollwait EBADF). Best-effort: EBADF races ignored.
func cageCloseInheritedFds(keep int, keep2 ...int) {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return
	}
	for _, e := range ents {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n <= 2 || n == keep {
			continue
		}
		skip := false
		for _, k := range keep2 {
			if n == k {
				skip = true
			}
		}
		if skip {
			continue
		}
		flags, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(n), unix.F_GETFD, 0)
		if errno != 0 {
			continue
		}
		if flags&unix.FD_CLOEXEC == 0 {
			_ = unix.Close(n)
		}
	}
}

// cageDelegatedCgroupWritable probes R1 faithfully: same
// memory.max+pids.max writes the bootstrap join performs
// (probe weaker than join caused false-r1 -> hard CG-E104
// instead of falling through to r2, S2 review). Residual:
// the cgroup.procs self-move the join also performs is NOT
// probed (moving the supervisor process is not free); a
// procs-only failure still hard-refuses CG-E104 at join —
// fail-closed, accepted residual.
func cageDelegatedCgroupWritable() bool {
	base := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice", os.Getuid())
	dir := filepath.Join(base, fmt.Sprintf("agentid-probe-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return false
	}
	defer os.Remove(dir)
	for name, val := range map[string]string{"memory.max": "536870912", "pids.max": "1024"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(val), 0o600); err != nil {
			return false
		}
	}
	return true
}

var (
	cageSystemdProbeOnce sync.Once
	cageSystemdProbeOK   bool
)

// cageSystemdRunAvailable actually RUNS the P7 probe once per
// process (bus-file existence alone proved insufficient: spawn
// failure was later misattributed as agent exit code). Result is
// cached at package level — a call-local bool inside Once.Do is
// lost on every later call (measured S2 review P1).
func cageSystemdRunAvailable() bool {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		return false
	}
	if _, err := os.Stat(fmt.Sprintf("/run/user/%d/bus", os.Getuid())); err != nil {
		return false
	}
	cageSystemdProbeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "systemd-run", "--user", "--scope", "--", "/bin/true")
		cmd.Env = append(os.Environ(), fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
		cageSystemdProbeOK = cmd.Run() == nil
	})
	return cageSystemdProbeOK
}

// cageSelectRung picks the §8 limits rung (auto: r1 -> r2 -> r3 ->
// refuse). forced (probe-fail seam) makes the delegation probe
// report false deterministically.
// gateCAPathFor returns the cage CA path only when some entry
// needs MITM (InjectHost); otherwise empty (no CA surface).
func gateCAPathFor(entries []CageEgressEntry, runtimeDir string) string {
	for _, e := range entries {
		if e.InjectHost {
			return filepath.Join(runtimeDir, "cage-ca.pem")
		}
	}
	return ""
}

func cageSelectRung(spec CageSpec, forced bool) (string, error) {
	switch spec.LimitsBackend {
	case "", "auto", "r2", "r3":
	default:
		return "", &CageError{"CG-E108", fmt.Sprintf("unknown limits backend %q", spec.LimitsBackend)}
	}
	if spec.LimitsBackend == "r3" {
		return "r3", nil
	}
	// forced seam (P4): ALL probes report unavailable, so the
	// ladder deterministically reaches r3 (optional) or refuses
	// CG-E104 (required) on any host.
	sysdOK := !forced && cageSystemdRunAvailable()
	if spec.LimitsBackend == "r2" {
		if sysdOK {
			return "r2", nil
		}
		if !spec.LimitsOptional {
			return "", &CageError{"CG-E104", "limits backend r2 requested but systemd-run/user bus unavailable"}
		}
		return "r3", nil
	}
	if !forced && cageDelegatedCgroupWritable() {
		return "r1", nil
	}
	if sysdOK {
		return "r2", nil
	}
	if !spec.LimitsOptional {
		return "", &CageError{"CG-E104", "no resource-limits rung available (cgroup undelegated, no systemd-run scope)"}
	}
	return "r3", nil
}

// cageSupLog is the supervisor-attested append-only log (§20.11-N5
// receipt rule): HMAC-chained entries, fsync per entry. The gate
// anchors cage.start by referencing the entry MAC in its signed
// receipt chain; without gate contact entries stay
// supervisor_attested forever (labelled, never upgraded).
type cageSupLog struct {
	f    *os.File
	path string
	key  []byte
	mu   sync.Mutex
	prev string
	seq  int
}

func (l *cageSupLog) append(kind string, fields map[string]any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	entry := map[string]any{"seq": l.seq, "ts": time.Now().Unix(), "kind": kind, "fields": fields, "prev": l.prev}
	canon, _ := json.Marshal(entry)
	mac := hmac.New(sha256.New, l.key)
	mac.Write(canon)
	entry["mac"] = hex.EncodeToString(mac.Sum(nil))
	line, _ := json.Marshal(entry)
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.prev = entry["mac"].(string)
	l.seq++
	return nil
}

type cageRunEnv struct {
	runDir string
	cageID string
	master []byte
	supLog *cageSupLog
}

func runCageImpl(ctx context.Context, spec CageSpec) (int, error) {
	// Per-run directory: persisted under ReceiptDir when set,
	// otherwise a temp dir removed at return.
	runDir := ""
	removeRunDir := false
	if spec.ReceiptDir != "" {
		if err := os.MkdirAll(spec.ReceiptDir, 0o700); err != nil {
			return 0, &CageError{"CG-E108", fmt.Sprintf("receipt dir: %v", err)}
		}
		d, err := os.MkdirTemp(spec.ReceiptDir, "cage-*")
		if err != nil {
			return 0, &CageError{"CG-E108", fmt.Sprintf("run dir: %v", err)}
		}
		runDir = d
	} else {
		d, err := os.MkdirTemp("", "agentid-cage-*")
		if err != nil {
			return 0, &CageError{"CG-E108", fmt.Sprintf("run dir: %v", err)}
		}
		runDir = d
		removeRunDir = true
	}
	if removeRunDir {
		defer os.RemoveAll(runDir)
	}
	cageID := ""
	if spec.Gate != nil && spec.Gate.CageID != "" {
		cageID = spec.Gate.CageID
	} else {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		cageID = hex.EncodeToString(b)
	}
	if spec.Gate != nil {
		spec.Gate.CageID = cageID
	}
	master := make([]byte, 32)
	_, _ = rand.Read(master)
	defer clear(master)
	logKey, err := hkdf.Key(sha256.New, master, []byte(cageID), "cage-log", 32)
	if err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("log key derive: %v", err)}
	}
	logPath := filepath.Join(runDir, "supervisor.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("supervisor log: %v", err)}
	}
	supLog := &cageSupLog{f: lf, path: logPath, key: logKey}
	defer lf.Close()
	env := &cageRunEnv{runDir: runDir, cageID: cageID, master: master, supLog: supLog}
	code, err := runCageInner(ctx, spec, env)
	outcome := "agent_exit"
	if err != nil {
		var ce *CageError
		if errors.As(err, &ce) && ce.Code == "CG-E110" {
			outcome = "gate_death"
		} else if errors.As(err, &ce) {
			outcome = "refused"
			_ = supLog.append("probe_fail", map[string]any{"code": ce.Code, "msg": ce.Msg})
		} else if ctx.Err() != nil {
			outcome = "cancelled"
		} else {
			outcome = "error"
		}
	}
	_ = supLog.append("cage.session_end", map[string]any{"outcome": outcome, "exit_code": code})
	return code, err
}

// cageProbeNamespaces runs the probe entry under the full
// cloneflags word; any spawn failure classifies CG-E105
// (namespace creation unavailable on this host).
func cageProbeNamespaces(binPath string, testMode bool) string {
	cmd := exec.Command(binPath, cageEntryArgs("__cage-probe", "TestCageProbeEntry", testMode)...)
	cmd.Env = append(os.Environ(), "AGENTID_CAGE_PROBE=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWNET |
			unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
	}
	if err := cmd.Run(); err != nil {
		return "CG-E105"
	}
	return ""
}

func runCageInner(ctx context.Context, spec CageSpec, runEnv *cageRunEnv) (int, error) {
	if len(spec.AgentArgv) == 0 {
		return 0, &CageError{"CG-E108", "agent argv empty"}
	}
	wsAbs, err := filepath.Abs(spec.Workspace)
	if err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("workspace: %v", err)}
	}
	if st, err := os.Stat(wsAbs); err != nil || !st.IsDir() {
		return 0, &CageError{"CG-E108", fmt.Sprintf("workspace %s not a directory", wsAbs)}
	}
	// Resolve symlinks BEFORE guards and BEFORE spec marshaling:
	// bootstrap must bind the resolved path or an alias spelling
	// evades masks keyed to resolved host paths (S1 review P2).
	resolved, err := filepath.EvalSymlinks(wsAbs)
	if err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("workspace resolve: %v", err)}
	}
	wsAbs = resolved
	spec.Workspace = wsAbs
	if wsAbs == string(filepath.Separator) {
		return 0, &CageError{"CG-E108", "workspace must not be /"}
	}
	if home, herr := os.UserHomeDir(); herr == nil && home != "" {
		homeCmp := home
		if r, err := filepath.EvalSymlinks(home); err == nil {
			homeCmp = r
		}
		if wsAbs == homeCmp {
			return 0, &CageError{"CG-E108", "workspace must not be the home directory (credential masks); choose a subdirectory"}
		}
	}

	binPath := cageBinPath(spec)
	if binPath == "" {
		return 0, &CageError{"CG-E101", "cannot locate own executable for bootstrap re-exec"}
	}
	testMode := cageIsTestBinary(binPath)

	if code := cageProbeNamespaces(binPath, testMode); code != "" {
		return 0, &CageError{code, "namespace preflight probe failed (CG-E105 netns/userns unavailable)"}
	}
	execPaths, execSkip, err := cageExecAllowlist(spec, binPath)
	if err != nil {
		return 0, &CageError{"CG-E108", err.Error()}
	}
	forced := cageProbeFailSeamEnabled && os.Getenv("AGENTID_CAGE_FORCE_PROBE_FAIL") == "P4"
	stderrW := spec.Stderr
	if stderrW == nil {
		stderrW = os.Stderr
	}
	rung, rerr := cageSelectRung(spec, forced)
	if rerr == nil && spec.RequireCPU && rung != "r1" && spec.LimitsWaiver == "" {
		return 0, &CageError{"CG-E107", "CPU rung unavailable (r1 cgroup required) and no limits waiver"}
	}
	if rerr != nil {
		if forced && !spec.suppressRunLine {
			fmt.Fprintf(stderrW, "CAGE_PROBE_FORCED P4\n")
		}
		return 0, rerr
	}
	limLabel := "required"
	if spec.LimitsOptional {
		limLabel = "optional"
	} else if rung == "r3" {
		limLabel = "required-explicit-r3"
	}
	rungLine := fmt.Sprintf("CAGE_RUN rung=%s limits=%s\n", rung, limLabel)
	if forced {
		rungLine = "CAGE_PROBE_FORCED P4\n" + rungLine
	}
	startFields := map[string]any{"rung": rung, "workspace": wsAbs, "cage_id": runEnv.cageID}
	if spec.LimitsWaiver != "" {
		startFields["limits_waiver"] = spec.LimitsWaiver
	}
	if err := runEnv.supLog.append("cage.start", startFields); err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("supervisor log cage.start: %v", err)}
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		return 0, &CageError{"CG-E108", fmt.Sprintf("pipe: %v", err)}
	}
	failR, failW, err := os.Pipe()
	if err != nil {
		pr.Close()
		pw.Close()
		return 0, &CageError{"CG-E108", fmt.Sprintf("pipe: %v", err)}
	}
	spawned := false
	defer func() {
		if !spawned {
			pr.Close()
			pw.Close()
			failR.Close()
			failW.Close()
		}
	}()
	// Gate companion (S3): spawn BEFORE bootstrap so the socket
	// exists when bootstrap bind-mounts it; READY-gated.
	var gateCtl *os.File
	var gateCmd *exec.Cmd
	var gateShutdown func()
	var gateShutdownOnce sync.Once
	var gateDone chan struct{}
	var keyMemfd *os.File
	var gateEnvExtra []string
	if spec.Gate != nil {
		if !filepath.IsAbs(spec.Gate.ConfigPath) {
			return 0, &CageError{"CG-E108", "gate config path must be absolute"}
		}
		if _, err := os.Stat(spec.Gate.ConfigPath); err != nil {
			return 0, &CageError{"CG-E108", fmt.Sprintf("gate config: %v", err)}
		}
		mdBytes, derr := hex.DecodeString(spec.Gate.MandateDigest)
		if derr != nil || len(mdBytes) != 32 {
			return 0, &CageError{"CG-E108", "gate mandate digest must be 64 hex chars"}
		}
		cageID := runEnv.cageID
		gateRuntimeDir, err := os.MkdirTemp("", "agentid-cage-gate-*")
		if err != nil {
			return 0, &CageError{"CG-E109", fmt.Sprintf("gate runtime dir: %v", err)}
		}
		defer os.RemoveAll(gateRuntimeDir)
		kClient, err := hkdf.Key(sha256.New, runEnv.master, []byte(cageID), "cage-client", 32)
		if err != nil {
			return 0, &CageError{"CG-E109", fmt.Sprintf("key derivation: %v", err)}
		}
		gatePub, gatePriv, err := ed25519.GenerateKey(rand.Reader)
		if pubDER, perr := x509.MarshalPKIXPublicKey(gatePub); perr == nil {
			_ = os.WriteFile(filepath.Join(runEnv.runDir, "gate.pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644)
		}
		if err != nil {
			return 0, &CageError{"CG-E109", fmt.Sprintf("gate keygen: %v", err)}
		}
		for _, e := range spec.Gate.ExecAllow {
			if e.EffectClass == "" || !validEffectClass(e.EffectClass) {
				return 0, &CageError{"CG-E108", fmt.Sprintf("exec allowlist entry %s has invalid effect_class %q", e.Binary, e.EffectClass)}
			}
		}
		for _, e := range spec.Gate.Egress {
			if e.Host == "" || strings.ContainsAny(e.Host, " /") {
				return 0, &CageError{"CG-E108", fmt.Sprintf("egress entry host %q invalid", e.Host)}
			}
			if e.Scheme != "" && e.Scheme != "http" && e.Scheme != "https" {
				return 0, &CageError{"CG-E108", fmt.Sprintf("egress entry %s scheme %q invalid", e.Host, e.Scheme)}
			}
			if e.Port < 0 || e.Port > 65535 {
				return 0, &CageError{"CG-E108", fmt.Sprintf("egress entry %s port %d invalid", e.Host, e.Port)}
			}
			if e.InjectHeader != "" {
				if e.InjectPlaceholder == "" || (e.InjectSecretEnv == "" && e.InjectLeaseID == "") {
					return 0, &CageError{"CG-E108", fmt.Sprintf("egress entry %s injection requires placeholder + (secret env or broker lease)", e.Host)}
				}
				if e.Scheme != "https" {
					return 0, &CageError{"CG-E108", fmt.Sprintf("egress entry %s injection requires https scheme (plain-http injection forbidden)", e.Host)}
				}
			}
		}
		binBytes, rerr := os.ReadFile(binPath)
		if rerr != nil {
			return 0, &CageError{"CG-E108", fmt.Sprintf("supervisor digest read: %v", rerr)}
		}
		binSum := sha256.Sum256(binBytes)
		binDigest := hex.EncodeToString(binSum[:])
		gateCfg := cageGateConfig{
			SupervisorDigest:  binDigest,
			ReceiptsPath:      filepath.Join(runEnv.runDir, "gate-receipts.jsonl"),
			SupervisorLogPath: runEnv.supLog.path,
			SocketPath:        filepath.Join(gateRuntimeDir, "gate.sock"),
			CAPath:            gateCAPathFor(spec.Gate.Egress, gateRuntimeDir),
			Egress:            spec.Gate.Egress,
			ResolverAddr:      spec.Gate.ResolverAddr,
			CageID:            cageID,
			MandateDigest:     spec.Gate.MandateDigest,
			ProtocolVersion:   cageProtocolVersion,
			KClientHex:        hex.EncodeToString(kClient),
			GateSignKeyHex:    hex.EncodeToString(gatePriv.Seed()),
			WrapperConfigPath: spec.Gate.ConfigPath,
			WorkspacePath:     wsAbs,
			ExecAllow:         spec.Gate.ExecAllow,
		}
		spec.Gate.GateSockPath = gateCfg.SocketPath
		spec.Gate.GateCAPath = gateCfg.CAPath
		// Gate stderr joins the SAME pump pipe as bootstrap/shim
		// stderr: single-writer serialization (concurrent direct
		// writes to spec.Stderr raced and lost lines — measured).
		ctl, _, gcmd, err := cageStartGate(binPath, testMode, gateCfg, pw)
		if err != nil {
			if strings.Contains(err.Error(), "CG-E106") {
				return 0, &CageError{"CG-E106", fmt.Sprintf("gate start: %v", err)}
			}
			return 0, &CageError{"CG-E109", fmt.Sprintf("gate start: %v", err)}
		}
		gateCtl, gateCmd = ctl, gcmd
		gateDone = make(chan struct{})
		go func() {
			_ = gateCmd.Wait()
			close(gateDone)
		}()
		gateShutdown = func() {
			gateShutdownOnce.Do(func() {
				shutdownFrame, _ := json.Marshal(map[string]any{"channel": "control.shutdown"})
				_ = cageControlWriteFrame(gateCtl, 0x01, shutdownFrame, nil)
				select {
				case <-gateDone:
				case <-time.After(5 * time.Second):
					_ = gateCmd.Process.Kill()
					<-gateDone
				}
				_ = gateCtl.Close()
			})
		}
		defer gateShutdown()
		// Supervisor control loop: exec.spawn dispatch (S4).
		deps := &cageExecDeps{
			ctl: gateCtl, pub: gatePub, workspace: wsAbs, cageID: cageID,
			limitsOptional: spec.LimitsOptional, limitsBackend: spec.LimitsBackend,
			hostEnv: cageHostEnv(spec), envAllow: spec.EnvAllow, receiptDir: spec.ReceiptDir,
			seen: map[string]bool{}, ackWaiters: map[uint64]chan struct{}{},
		}
		deps.supLog = runEnv.supLog
		go func() {
			for {
				pkt, _, err := cageControlReadPacket(gateCtl)
				if err != nil {
					return
				}
				typ, payload, ferr := cageReadFrame(bytes.NewReader(pkt))
				if ferr != nil || typ != 0x01 {
					continue
				}
				var frame map[string]any
				if err := json.Unmarshal(payload, &frame); err != nil {
					continue
				}
				switch frame["channel"] {
				case "exec.spawn":
					go deps.handleSpawn(frame)
				case "exec.fd_registered":
					if idF, ok := frame["req_id"].(float64); ok {
						deps.ackMu.Lock()
						ch := deps.ackWaiters[uint64(idF)]
						delete(deps.ackWaiters, uint64(idF))
						deps.ackMu.Unlock()
						if ch != nil {
							close(ch)
						}
					}
				}
			}
		}()
		km, err := cageSealedKeyMemfd(kClient)
		if err != nil {
			return 0, &CageError{"CG-E109", fmt.Sprintf("key memfd: %v", err)}
		}
		keyMemfd = km
		clear(kClient) // supervisor copy; gate/shim hold their own
		defer keyMemfd.Close()
		gateEnvExtra = []string{
			envCageGatePub + "=" + hex.EncodeToString(gatePub),
			envCageKeyFD + "=4",
		}
		// MITM trust anchors for agent runtimes (§20.14): appended
		// post-scrub by the supervisor env builder when any
		// injectHosts entry exists.
		for _, e := range spec.Gate.Egress {
			if e.InjectHost {
				gateEnvExtra = append(gateEnvExtra,
					"SSL_CERT_FILE=/run/agentid/cage-ca.pem",
					"REQUESTS_CA_BUNDLE=/run/agentid/cage-ca.pem",
					"NODE_EXTRA_CA_CERTS=/run/agentid/cage-ca.pem")
				break
			}
		}
	}
	specJSON, err := cageSpecJSON(spec, execPaths, execSkip, rung)
	if err != nil {
		var ce *CageError
		if errors.As(err, &ce) {
			return 0, ce
		}
		return 0, &CageError{"CG-E108", err.Error()}
	}
	env := append(CageScrubEnv(cageHostEnv(spec), spec.EnvAllow),
		envCageSpec+"="+specJSON,
		envCageBootstrap+"=1",
		envCageFailFD+"=3")
	env = append(env, gateEnvExtra...)
	if testMode {
		env = append(env, envCageTestMode+"=1")
	}

	stdout := spec.Stdout
	if stdout == nil {
		stdout = os.Stdout
	}
	stderr := spec.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	stdin := spec.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}

	// Bootstrap stderr is forwarded chunk-wise. Failure markers
	// travel ONLY on the authenticated fail fd (ExtraFiles[0] ->
	// fd 3 in bootstrap and shim; the agent never inherits it),
	// so marker-shaped agent output cannot forge attribution.
	failCh := make(chan *CageError, 1)
	startedCh := make(chan struct{})
	var startedOnce sync.Once
	doneCh := make(chan struct{})
	failDoneCh := make(chan struct{})
	// Decoupled stderr pump: reader goroutine never blocks on the
	// consumer (bounded queue, drops counted); writer goroutine
	// may lag/block freely without stalling cmd.Wait via pipe
	// backpressure (measured S2: blocked consumer + r2 scope hung
	// supervisor when forwarding was synchronous).
	stderrQ := make(chan []byte, 32)
	var dropped atomic.Int64
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for chunk := range stderrQ {
			if _, err := stderr.Write(chunk); err != nil {
				// Consumer broken: count stranded queue bytes as
				// dropped, then exit fast (marker may be lost;
				// best-effort, labelled in tables).
				for rest := range stderrQ {
					dropped.Add(int64(len(rest)))
				}
				return
			}
		}
	}()
	go func() {
		defer close(doneCh)
		defer close(stderrQ)
		buf := make([]byte, 8192)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				select {
				case stderrQ <- cp:
				default:
					dropped.Add(int64(n))
				}
			}
			if err != nil {
				if d := dropped.Load(); d > 0 {
					marker := []byte(fmt.Sprintf("CAGE_STDERR_DROPPED bytes=%d (best-effort)\n", d))
					select {
					case stderrQ <- marker:
					case <-time.After(2 * time.Second):
					}
				}
				return
			}
		}
	}()
	// Rung line goes through the pump queue (never a synchronous
	// write to a potentially blocked consumer).
	if !spec.suppressRunLine {
		select {
		case stderrQ <- []byte(rungLine):
		default:
		}
	}
	go func() {
		defer close(failDoneCh)
		r := bufio.NewReader(failR)
		for {
			line, err := cageReadBoundedLine(r, 4096)
			if line == "CAGE_STARTED" {
				startedOnce.Do(func() { close(startedCh) })
			}
			if strings.HasPrefix(line, "CAGE_FAIL code=") {
				rest := strings.TrimPrefix(line, "CAGE_FAIL code=")
				code, msg, _ := strings.Cut(rest, " ")
				select {
				case failCh <- &CageError{strings.TrimSpace(code), strings.TrimSpace(msg)}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// Bounded drain shared by all exits: natural EOF first, then
	// close, then abandon (daemon descendants / blocked writers
	// must not hang the supervisor).
	drain := func(done chan struct{}, closeFn func() error) {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = closeFn()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	}

	entryArgs := cageEntryArgs("__cage-bootstrap", "TestCageBootstrapEntry", testMode)
	var cmd *exec.Cmd
	if rung == "r2" {
		sdArgs := append([]string{"--user", "--scope", "-p", "MemoryMax=512M", "-p", "TasksMax=1024", "--", binPath}, entryArgs...)
		cmd = exec.Command("systemd-run", sdArgs...)
	} else {
		cmd = exec.Command(binPath, entryArgs...)
	}
	cmd.Env = env
	if rung == "r2" {
		// systemd-run --user needs the session runtime dir; the
		// scrubbed agent env deliberately lacks it.
		hasXDG := false
		for _, kv := range cmd.Env {
			if strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") {
				hasXDG = true
			}
		}
		if !hasXDG {
			cmd.Env = append(cmd.Env, fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", os.Getuid()))
		}
	}
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = pw
	if spec.Gate != nil {
		cmd.ExtraFiles = []*os.File{failW, keyMemfd}
	} else if spec.execFdFile != nil {
		cmd.ExtraFiles = []*os.File{failW, spec.execFdFile}
		cmd.Env = append(cmd.Env, envCageExecFD+"=4")
	} else {
		cmd.ExtraFiles = []*os.File{failW}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWNS | unix.CLONE_NEWNET |
			unix.CLONE_NEWIPC | unix.CLONE_NEWUTS | unix.CLONE_NEWCGROUP,
		// Single mapping host-uid -> inside-root (0). Measured S1:
		// execve clears permitted caps for non-root euid, so a
		// bootstrap at inside-uid 1000 loses CAP_SYS_ADMIN before
		// mounts (design §2.2's uid-1000 line is superseded by
		// errata; subuid two-mapping drop is S2 hardening). Inside
		// root here maps to the OPERATOR's host uid — no host
		// privilege gain; caps govern only the cage namespaces.
		UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
		Setpgid:     true,
		Pdeathsig:   syscall.SIGKILL,
	}
	if err := cmd.Start(); err != nil {
		pw.Close()
		failW.Close()
		drain(doneCh, pr.Close)
		drain(writerDone, func() error { return nil })
		drain(failDoneCh, failR.Close)
		eno := errnoOf(err)
		if eno == int(unix.EPERM) || eno == int(unix.EINVAL) {
			return 0, &CageError{"CG-E101", fmt.Sprintf("userns spawn refused (errno %d): %v", eno, err)}
		}
		return 0, &CageError{"CG-E101", fmt.Sprintf("bootstrap spawn failed: %v", err)}
	}
	spawned = true
	pw.Close()
	failW.Close()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var waitErr error
	cancelled := false
	gateDied := false
	// TERM -> grace -> KILL ladder (§3.3 rule 8 / §9): direct
	// SIGKILL denied well-behaved children their cleanup window.
	termGroup := func() {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case waitErr = <-waitCh:
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			waitErr = <-waitCh
		}
	}
	select {
	case <-ctx.Done():
		cancelled = true
		termGroup()
	case <-gateDone:
		// Simultaneous-exit race: if bootstrap already exited,
		// prefer its result (started-marker mapping decides).
		// Bounded grace re-peek: Wait goroutine may lag the
		// zombie becoming waitable by microseconds.
		select {
		case waitErr = <-waitCh:
		case <-time.After(200 * time.Millisecond):
			select {
			case waitErr = <-waitCh:
			default:
				gateDied = true
				termGroup()
			}
		}
	case waitErr = <-waitCh:
	}
	// Shut the gate down BEFORE draining so its inherited stderr
	// pipe copy closes and the pump sees natural EOF (else every
	// gated run pays the full drain grace).
	if gateCmd != nil {
		gateShutdown()
	}
	// Drain to natural EOF first (write ends close at child exit);
	// closing read ends early can discard a buffered fail marker.
	// Bounded grace (then close, then bounded abandon) covers a
	// daemon descendant holding the pipes or a reader blocked in
	// Write — identical on cancel and normal paths.
	drain(doneCh, pr.Close)
	drain(writerDone, func() error { return nil })
	drain(failDoneCh, failR.Close)

	select {
	case ce := <-failCh:
		return cageInfraExit, ce
	default:
	}
	if gateDied {
		return cageInfraExit, &CageError{"CG-E110", "gate died mid-run (control eof, S3.5)"}
	}
	if cancelled {
		return cageInfraExit, fmt.Errorf("cage cancelled: %w", ctx.Err())
	}
	started := false
	select {
	case <-startedCh:
		started = true
	default:
	}
	if !started && waitErr != nil {
		// Bootstrap never attested start: wrapper/spawn failure
		// (e.g. systemd-run scope failure), NOT an agent exit.
		return cageInfraExit, &CageError{"CG-E101", fmt.Sprintf("bootstrap never started (spawn/wrapper failure): %v", waitErr)}
	}
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			if ws, ok := ee.ProcessState.Sys().(syscall.WaitStatus); ok {
				if ws.Signaled() {
					return 128 + int(ws.Signal()), nil
				}
				return ws.ExitStatus(), nil
			}
		}
		return cageInfraExit, &CageError{"CG-E108", fmt.Sprintf("bootstrap wait: %v", waitErr)}
	}
	if cmd.ProcessState != nil {
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
			return ws.ExitStatus(), nil
		}
	}
	return 0, nil
}

// --- bootstrap --------------------------------------------------------------

// cageStartedMarker attests on the authenticated fail fd that
// the bootstrap process actually started (distinguishes wrapper/
// spawn failure from agent exit codes on the supervisor side).
func cageStartedMarker() {
	if v := os.Getenv(envCageFailFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			_, _ = os.NewFile(uintptr(n), "cage-fail").WriteString("CAGE_STARTED\n")
		}
	}
}

// cageBringLoUp sets IFF_UP|IFF_RUNNING on lo inside the cage netns.
func cageBringLoUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var req [40]byte
	copy(req[:], "lo")
	req[16] = 0x41 // IFF_UP (0x1) | IFF_RUNNING (0x40), little-endian short
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCSIFFLAGS), uintptr(unsafe.Pointer(&req[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

func cageBootstrapMain() int {
	spec, err := cageParseSpec()
	if err != nil {
		cageFail("CG-E108", "%s", err)
		return cageInfraExit
	}
	cageStartedMarker()
	// Actor step 2: cgroup join BEFORE any mount work (§20.15),
	// only on the r1 rung (supervisor preflight already probed
	// writability; failure here is a hard CG-E104, not degrade).
	if spec.Rung == "r1" {
		cleanup, cgErr := cageJoinCgroup(spec)
		if cgErr != nil {
			cageFail("CG-E104", "cgroup delegation refused: %v", cgErr)
			return cageInfraExit
		}
		defer cleanup()
	}
	// Open binary fds BEFORE cover mounts (/tmp, /home, /run tmpfs
	// hides e.g. go-build test binaries): staged binds source from
	// /proc/self/fd, unaffected by overmounts.
	selfPath, _ := os.Executable()
	var selfFd, agentFd *os.File
	if selfPath != "" && cagePathCovered(selfPath) {
		if f, err := os.Open(selfPath); err == nil {
			selfFd = f
			defer f.Close()
		}
	}
	if len(spec.AgentArgv) > 0 && cagePathCovered(spec.AgentArgv[0]) {
		if f, err := os.Open(spec.AgentArgv[0]); err == nil {
			agentFd = f
			defer f.Close()
		}
	}
	// Workspace dir fd pre-mounts: the bind source must survive
	// tmpfs overmounts of its own path (workspaces under /tmp).
	var wsFd *os.File
	if f, err := os.Open(spec.Workspace); err == nil {
		wsFd = f
		defer f.Close()
	}
	// Actor step 3: binds + tmpfs masks (§4).
	stageBin, stageAgent, err := cageSetupMounts(spec, selfFd, agentFd, wsFd)
	if err != nil {
		cageFail("CG-E108", "%v", err)
		return cageInfraExit
	}
	// Actor step 5: fork into pidns; the shim (still our binary)
	// becomes pid1 and remounts /proc in its own entry path.
	testMode := os.Getenv(envCageTestMode) == "1"
	binPath, err := os.Executable()
	if err != nil {
		cageFail("CG-E108", "executable: %v", err)
		return cageInfraExit
	}
	shimPath := binPath
	if stageBin != "" {
		shimPath = stageBin
	}
	if spec.GateSockPath != "" {
		// Loopback up for the egress-shim listener (§20.15 step 4;
		// no other addresses exist — netns still has no route out).
		if err := cageBringLoUp(); err != nil {
			cageFail("CG-E108", "lo up: %v", err)
			return cageInfraExit
		}
	}
	cmd := exec.Command(shimPath, cageEntryArgs("__cage-shim", "TestCageShimEntry", testMode)...)
	cmd.Env = append(os.Environ(), envCageShim+"=1")
	if v := os.Getenv(envCageFailFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			cmd.ExtraFiles = []*os.File{os.NewFile(uintptr(n), "cage-fail")}
		}
	}
	if spec.GateSockPath != "" {
		keyFdNum := 4
		if v := os.Getenv(envCageKeyFD); v != "" {
			if n, err := strconv.Atoi(v); err == nil && n >= 3 {
				keyFdNum = n
			}
		}
		cmd.ExtraFiles = append(cmd.ExtraFiles, os.NewFile(uintptr(keyFdNum), "cage-key"))
	}
	if v := os.Getenv(envCageExecFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			cmd.ExtraFiles = append(cmd.ExtraFiles, os.NewFile(uintptr(n), "cage-exec-fd"))
		}
	}
	if stageAgent != "" {
		cmd.Env = append(cmd.Env, envCageAgentBin+"="+stageAgent)
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: unix.CLONE_NEWPID}
	if err := cmd.Start(); err != nil {
		cageFail("CG-E108", "pidns fork (shim spawn): %v", err)
		return cageInfraExit
	}
	err = cmd.Wait()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if ws, ok := ee.ProcessState.Sys().(syscall.WaitStatus); ok {
				if ws.Signaled() {
					return 128 + int(ws.Signal())
				}
				return ws.ExitStatus()
			}
		}
		cageFail("CG-E108", "shim wait: %v", err)
		return cageInfraExit
	}
	return 0
}

func cageJoinCgroup(spec cageBootstrapSpec) (func(), error) {
	base := fmt.Sprintf("/sys/fs/cgroup/user.slice/user-%d.slice", spec.HostUID)
	dir := filepath.Join(base, fmt.Sprintf("agentid-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, err
	}
	cleanup := func() {
		// Move self back to the parent cgroup, then rmdir best-effort.
		_ = os.WriteFile(filepath.Join(base, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o600)
		_ = os.Remove(dir)
	}
	for name, val := range map[string]string{"memory.max": "536870912", "pids.max": "1024"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(val), 0o600); err != nil {
			_ = os.Remove(dir)
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		_ = os.Remove(dir)
		return nil, fmt.Errorf("cgroup.procs: %w", err)
	}
	return cleanup, nil
}

func cageMount(src, tgt, fstype string, flags uintptr, data string) error {
	if err := unix.Mount(src, tgt, fstype, flags, data); err != nil {
		return fmt.Errorf("mount %s on %s: %w", src, tgt, err)
	}
	return nil
}

func cageBindEmptyFile(tgt string) error {
	return cageMount("/dev/null", tgt, "", unix.MS_BIND|unix.MS_PRIVATE, "")
}

func cagePathCovered(p string) bool {
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/home/") || strings.HasPrefix(p, "/run/")
}

func cageSetupMounts(spec cageBootstrapSpec, selfFd, agentFd, wsFd *os.File) (string, string, error) {
	if spec.Workspace == "/" || spec.Workspace == "" {
		return "", "", fmt.Errorf("refusing workspace %q", spec.Workspace)
	}
	const (
		priv    = unix.MS_REC | unix.MS_PRIVATE
		bindRec = unix.MS_BIND | unix.MS_REC | unix.MS_PRIVATE
		roRec   = unix.MS_REMOUNT | unix.MS_BIND | unix.MS_REC | unix.MS_RDONLY
	)
	if err := cageMount("", "/", "", priv, ""); err != nil {
		return "", "", err
	}
	if err := cageMount("/", "/", "", bindRec, ""); err != nil {
		return "", "", err
	}
	if err := cageMount("/", "/", "", roRec, ""); err != nil {
		return "", "", err
	}
	// /run tmpfs → /run/agentid (only gate.sock will live here, S3).
	if err := cageMount("tmpfs", "/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755"); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll("/run/agentid", 0o755); err != nil {
		return "", "", fmt.Errorf("mkdir /run/agentid: %w", err)
	}
	// /var/run: symlink to /run on most hosts (covered); real dir
	// gets its own empty tmpfs + agentid symlink (§20.9).
	if st, err := os.Lstat("/var/run"); err == nil && st.IsDir() && st.Mode()&os.ModeSymlink == 0 {
		if err := cageMount("tmpfs", "/var/run", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=755"); err != nil {
			return "", "", err
		}
		if err := os.Symlink("/run/agentid", "/var/run/agentid"); err != nil {
			return "", "", fmt.Errorf("symlink /var/run/agentid: %w", err)
		}
	}
	// Gate socket: stage-bind by PATH before cover tmpfs mounts
	// hide the host runtime dir, then bind staging -> in-cage path.
	// (fd-magic-link bind of a socket inode fails EINVAL — measured.)
	if spec.GateSockPath != "" {
		stageSock := "/run/agentid/.gate-stage"
		f, err := os.OpenFile(stageSock, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return "", "", fmt.Errorf("gate stage mountpoint: %w", err)
		}
		f.Close()
		if err := cageMount(spec.GateSockPath, stageSock, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
			return "", "", err
		}
		tgt := "/run/agentid/gate.sock"
		f2, err := os.OpenFile(tgt, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return "", "", fmt.Errorf("gate.sock mountpoint: %w", err)
		}
		f2.Close()
		if err := cageMount(stageSock, tgt, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
			return "", "", err
		}
		if spec.GateCAPath != "" {
			stageCA := "/run/agentid/.ca-stage"
			f3, err := os.OpenFile(stageCA, os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return "", "", fmt.Errorf("ca stage mountpoint: %w", err)
			}
			f3.Close()
			if err := cageMount(spec.GateCAPath, stageCA, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
				return "", "", err
			}
			tgtCA := "/run/agentid/cage-ca.pem"
			f4, err := os.OpenFile(tgtCA, os.O_CREATE|os.O_WRONLY, 0o600)
			if err != nil {
				return "", "", fmt.Errorf("cage-ca.pem mountpoint: %w", err)
			}
			f4.Close()
			if err := cageMount(stageCA, tgtCA, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
				return "", "", err
			}
		}
		// Stage binds are ours (not locked): drop them so
		// /run/agentid exposes only gate.sock + cage-ca.pem.
		_ = unix.Unmount(stageSock, 0)
		_ = os.Remove(stageSock)
		if spec.GateCAPath != "" {
			_ = unix.Unmount("/run/agentid/.ca-stage", 0)
			_ = os.Remove("/run/agentid/.ca-stage")
		}
	}
	// /dev tmpfs with minimal nodes. mknod of device nodes is
	// refused in userns on this host (measured S1; AppArmor/kernel
	// policy), so host nodes are bind-mounted via a staging mount
	// (the bubblewrap approach) captured before the tmpfs overmount.
	// /tmp tmpfs (scratch dies with cage).
	if err := cageMount("tmpfs", "/tmp", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "size=256m"); err != nil {
		return "", "", err
	}
	// /home tmpfs → cage home at /home/cage (host home invisible).
	if err := cageMount("tmpfs", "/home", "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=755"); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll("/home/cage", 0o700); err != nil {
		return "", "", fmt.Errorf("mkdir /home/cage: %w", err)
	}
	// Stage binaries whose host paths the cover tmpfs mounts hide
	// (e.g. go-build test binaries under /tmp): bind from the
	// pre-opened fds via /proc/self/fd.
	stageBin, stageAgent := "", ""
	stageOne := func(fd *os.File, dst string) (string, error) {
		if fd == nil {
			return "", nil
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o755)
		if err != nil {
			return "", fmt.Errorf("stage create %s: %w", dst, err)
		}
		f.Close()
		if err := cageMount(fmt.Sprintf("/proc/self/fd/%d", fd.Fd()), dst, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
			return "", err
		}
		return dst, nil
	}
	var stageErr error
	if stageBin, stageErr = stageOne(selfFd, "/run/agentid/.cage-bin"); stageErr != nil {
		return "", "", stageErr
	}
	if stageAgent, stageErr = stageOne(agentFd, "/run/agentid/.cage-agent"); stageErr != nil {
		return "", "", stageErr
	}
	// Stage each host node file (binding the whole /dev mount is
	// refused on locked mounts; per-node binds work — measured).
	// Stage binds stay mounted under /run tmpfs (locked mounts
	// cannot be unmounted in userns); they expose only the same
	// device nodes the cage /dev already carries.
	stage := "/run/agentid/.devstage"
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return "", "", fmt.Errorf("mkdir staging dev: %w", err)
	}
	devNodes := []string{"null", "zero", "full", "random", "urandom", "tty"}
	for _, name := range devNodes {
		src := "/dev/" + name
		dst := filepath.Join(stage, name)
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return "", "", fmt.Errorf("create stage %s: %w", dst, err)
		}
		f.Close()
		if err := cageMount(src, dst, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
			return "", "", err
		}
	}
	if err := cageMount("tmpfs", "/dev", "tmpfs", unix.MS_NOSUID|unix.MS_STRICTATIME, "mode=755"); err != nil {
		return "", "", err
	}
	if err := os.MkdirAll("/dev/pts", 0o755); err != nil {
		return "", "", fmt.Errorf("mkdir /dev/pts: %w", err)
	}
	if err := cageMount("devpts", "/dev/pts", "devpts", 0, "gid=0,ptmxmode=0666"); err != nil {
		return "", "", err
	}
	for _, name := range devNodes {
		tgt := "/dev/" + name
		f, err := os.OpenFile(tgt, os.O_CREATE|os.O_WRONLY, 0o666)
		if err != nil {
			return "", "", fmt.Errorf("create mountpoint %s: %w", tgt, err)
		}
		f.Close()
		if err := cageMount(filepath.Join(stage, name), tgt, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
			return "", "", err
		}
	}
	if err := os.Symlink("pts/ptmx", "/dev/ptmx"); err != nil {
		return "", "", fmt.Errorf("symlink /dev/ptmx: %w", err)
	}
	// Drop dev staging binds (ours, unmountable): /run/agentid
	// must not accumulate stage leftovers.
	for i := len(devNodes) - 1; i >= 0; i-- {
		_ = unix.Unmount(filepath.Join(stage, devNodes[i]), 0)
		_ = os.Remove(filepath.Join(stage, devNodes[i]))
	}
	_ = os.Remove(stage)
	// Workspace rw bind at its host path (recreate parents inside
	// tmpfs mounts where needed, e.g. workspaces under /tmp or /home).
	if err := os.MkdirAll(spec.Workspace, 0o755); err != nil {
		return "", "", fmt.Errorf("workspace target %s: %w", spec.Workspace, err)
	}
	wsSource := spec.Workspace
	if wsFd != nil {
		wsSource = fmt.Sprintf("/proc/self/fd/%d", wsFd.Fd())
	}
	if err := cageMount(wsSource, spec.Workspace, "", unix.MS_BIND|unix.MS_PRIVATE, ""); err != nil {
		return "", "", err
	}
	remount := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_NOSUID | unix.MS_NODEV)
	if !spec.WorkspaceExec {
		remount |= unix.MS_NOEXEC
	}
	if err := cageMount(spec.Workspace, spec.Workspace, "", remount, ""); err != nil {
		return "", "", err
	}
	// Masks AFTER the workspace bind, so masks inside the
	// workspace tree still land on top of the rw bind.
	// Default file masks + empty resolv.conf (absent paths skipped).
	for _, f := range append([]string{"/etc/resolv.conf"}, spec.MaskFiles...) {
		if st, err := os.Stat(f); err == nil && !st.IsDir() {
			if err := cageBindEmptyFile(f); err != nil {
				return "", "", err
			}
		}
	}
	// Spec mask dirs: tmpfs empty overmount where the dir exists.
	for _, d := range spec.MaskDirs {
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			if err := cageMount("tmpfs", d, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode=700"); err != nil {
				return "", "", err
			}
		}
	}
	return stageBin, stageAgent, nil
}

// --- shim (pid1) --------------------------------------------------------------

// cageCloexecInheritedFds sets FD_CLOEXEC on every inherited fd
// >2 (including the fail fd) so nothing leaks into the agent exec.
// FAIL-CLOSED: any sweep failure refuses (a silent pass would
// reopen the fail-fd leak on kernels where /proc/self/fd is
// unreadable pre-remount).
func cageCloexecInheritedFds() error {
	ents, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return fmt.Errorf("read /proc/self/fd: %w", err)
	}
	for _, e := range ents {
		n, err := strconv.Atoi(e.Name())
		if err != nil || n <= 2 {
			continue
		}
		if _, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(n), unix.F_SETFD, unix.FD_CLOEXEC); errno != 0 {
			if errno == unix.EBADF {
				continue // transient runtime fd vanished — nothing to leak
			}
			return fmt.Errorf("fcntl CLOEXEC fd %d errno=%d", n, int(errno))
		}
	}
	if v := os.Getenv(envCageFailFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			flags, _, errno := unix.Syscall(unix.SYS_FCNTL, uintptr(n), unix.F_GETFD, 0)
			if errno != 0 {
				return fmt.Errorf("verify fail fd %d errno=%d", n, int(errno))
			}
			if flags&unix.FD_CLOEXEC == 0 {
				return fmt.Errorf("fail fd %d missing FD_CLOEXEC after sweep", n)
			}
		}
	}
	return nil
}

func cageShimMain() int {
	// Landlock/seccomp/no_new_privs are PER-THREAD: pin to this OS
	// thread for the whole shim lifetime so the agent fork below
	// cannot inherit an unrestrained thread (S1 review P1).
	runtime.LockOSThread()
	// Inherited-fd hygiene: Go's ExtraFiles dup is NOT
	// close-on-exec, so the authenticated fail fd (and any other
	// inherited fd >2) would otherwise leak into the agent across
	// exec — the agent could forge CAGE_FAIL markers (S1 review
	// P1). Mark every inherited fd >2 close-on-exec pre-fork.
	if err := cageCloexecInheritedFds(); err != nil {
		cageFail("CG-E103", "inherited-fd sweep failed: %v", err)
		return cageInfraExit
	}
	// Death backstop (§2.4): if the bootstrap/supervisor chain dies,
	// SIGKILL pid1 → kernel collapses the pid namespace.
	_ = unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(syscall.SIGKILL), 0, 0, 0)
	spec, err := cageParseSpec()
	if err != nil {
		cageFail("CG-E108", "%s", err)
		return cageInfraExit
	}
	if len(spec.AgentArgv) == 0 || spec.Workspace == "" {
		cageFail("CG-E108", "shim spec invalid: empty agent argv or workspace")
		return cageInfraExit
	}
	// Actor step 5 (pidns already entered via cloneflags at fork):
	// fresh procfs for THIS pidns before seccomp denies mount.
	if err := unix.Mount("proc", "/proc", "proc", 0, "hidepid=2"); err != nil {
		cageFail("CG-E108", "proc remount: %v", err)
		return cageInfraExit
	}
	// Actor step 6: Landlock (irreversible; inherited across exec).
	if err := cageLandlockRestrict(spec); err != nil {
		cageFail("CG-E102", "%v", err)
		return cageInfraExit
	}
	// Actor step 7: seccomp (nr/args only, never path policy).
	if err := cageSeccompInstall(); err != nil {
		cageFail("CG-E103", "%v", err)
		return cageInfraExit
	}
	// Actor step 8: dumpable=0.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		cageFail("CG-E103", "set dumpable=0: %v", err)
		return cageInfraExit
	}
	// Self-check: this thread must actually carry filter+NNP
	// before any agent fork (structural, not remembered).
	if !cageSelfCheckConfined() {
		cageFail("CG-E103", "post-install self-check failed: seccomp filter or no_new_privs not active on shim thread")
		return cageInfraExit
	}
	// Rung r3 (§8): RLIMIT_NPROC in-shim (per-process, labelled
	// weaker at the supervisor CAGE_RUN line). RLIMIT_AS only
	// when explicitly requested (Go agents reserve huge VA).
	if spec.Rung == "r3" {
		if err := unix.Setrlimit(unix.RLIMIT_NPROC, &unix.Rlimit{Cur: 1024, Max: 1024}); err != nil {
			cageFail("CG-E104", "RLIMIT_NPROC: %v", err)
			return cageInfraExit
		}
		if spec.RlimitASMB > 0 {
			lim := uint64(spec.RlimitASMB) << 20
			if err := unix.Setrlimit(unix.RLIMIT_AS, &unix.Rlimit{Cur: lim, Max: lim}); err != nil {
				cageFail("CG-E104", "RLIMIT_AS: %v", err)
				return cageInfraExit
			}
		}
	}
	// Fork the agent with the scrubbed env (internals stripped).
	// fd exactness (§20.8): close every inherited fd >2 except the
	// fail fd (kept in shim, CLOEXEC so the agent never inherits).
	keepFd := -1
	if v := os.Getenv(envCageFailFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			keepFd = n
		}
	}
	execFdNum := -1
	if v := os.Getenv(envCageExecFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			execFdNum = n
		}
	}
	cageCloseInheritedFds(keepFd, execFdNum)
	if execFdNum >= 3 {
		// Agent must inherit the exec fd across exec: clear CLOEXEC
		// (the sweep set it on every inherited fd).
		_, _, _ = unix.Syscall(unix.SYS_FCNTL, uintptr(execFdNum), unix.F_SETFD, 0)
	}
	agentEnv := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, cageInternalPfx) {
			agentEnv = append(agentEnv, kv)
		}
	}
	agentPath := spec.AgentArgv[0]
	if staged := os.Getenv(envCageAgentBin); staged != "" {
		agentPath = staged
	}
	cmd := exec.Command(agentPath, spec.AgentArgv[1:]...)
	cmd.Dir = spec.Workspace
	if spec.Cwd != "" {
		cmd.Dir = spec.Cwd
	}
	cmd.Env = agentEnv
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	var shimCleanup func()
	mcpPid := -1
	egressPid := -1
	if spec.GateSockPath != "" {
		cleanup, pid, epid, proxyURL, err := cageShimForkMCPShim(spec, cmd)
		if err != nil {
			cageFail("CG-E109", "%v", err)
			return cageInfraExit
		}
		shimCleanup = cleanup
		mcpPid = pid
		egressPid = epid
		if proxyURL != "" {
			agentEnv = append(agentEnv,
				"HTTP_PROXY="+proxyURL,
				"HTTPS_PROXY="+proxyURL,
				"NO_PROXY=",
			)
			cmd.Env = agentEnv
		}
	}
	if err := cmd.Start(); err != nil {
		cageFail("CG-E108", "agent exec: %v", err)
		return cageInfraExit
	}
	if shimCleanup != nil {
		shimCleanup()
	}
	agentPid := cmd.Process.Pid
	// Reap everything: the agent plus all adopted orphans. Exit with
	// the agent's status once the agent is reaped (kernel SIGKILLs
	// remaining pidns members when pid1 exits, §2.4 primary).
	for {
		var ws syscall.WaitStatus
		var ru syscall.Rusage
		pid, err := syscall.Wait4(-1, &ws, 0, &ru)
		if err == syscall.ECHILD {
			return cageInfraExit
		}
		if err != nil {
			continue
		}
		if (mcpPid > 0 && pid == mcpPid) || (egressPid > 0 && pid == egressPid) {
			// Clean-exit race: agent may have exited first (its
			// stdout EOF ends the shim cleanly). Peek before
			// declaring shim death.
			var aws syscall.WaitStatus
			var aru syscall.Rusage
			if apid, err := syscall.Wait4(agentPid, &aws, syscall.WNOHANG, &aru); err == nil && apid == agentPid {
				if aws.Signaled() {
					return 128 + int(aws.Signal())
				}
				return aws.ExitStatus()
			}
			// mcp-shim died while the agent still runs: gate road
			// is gone — kill the agent and surface CG-E110 (§9).
			cageFail("CG-E110", "mcp-shim died mid-run")
			_ = syscall.Kill(agentPid, syscall.SIGKILL)
			return cageInfraExit
		}
		if pid == agentPid {
			if ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			return ws.ExitStatus()
		}
	}
}

func cageLandlockRestrict(spec cageBootstrapSpec) error {
	// Landlock ABI4 has no WRITE_DIR bit: directory creation rights
	// are the MAKE_* bits on the parent (measured against x/sys
	// constants + kernel ABI4 at S0/S1).
	const (
		exec_  = unix.LANDLOCK_ACCESS_FS_EXECUTE
		wrFile = unix.LANDLOCK_ACCESS_FS_WRITE_FILE
		rdFile = unix.LANDLOCK_ACCESS_FS_READ_FILE
		rdDir  = unix.LANDLOCK_ACCESS_FS_READ_DIR
		rmDir  = unix.LANDLOCK_ACCESS_FS_REMOVE_DIR
		rmFile = unix.LANDLOCK_ACCESS_FS_REMOVE_FILE
		mkReg  = unix.LANDLOCK_ACCESS_FS_MAKE_REG
		mkDir  = unix.LANDLOCK_ACCESS_FS_MAKE_DIR
		mkSym  = unix.LANDLOCK_ACCESS_FS_MAKE_SYM
		mkFifo = unix.LANDLOCK_ACCESS_FS_MAKE_FIFO
		mkSock = unix.LANDLOCK_ACCESS_FS_MAKE_SOCK
		trunc  = unix.LANDLOCK_ACCESS_FS_TRUNCATE
	)
	handled := uint64(exec_ | wrFile | rdFile | rdDir | rmDir | rmFile | mkReg | mkDir | mkSym | mkFifo | mkSock | trunc)
	attr := unix.LandlockRulesetAttr{Handled_access_fs: handled}
	fdU, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset errno=%d", int(errno))
	}
	fd := int(fdU)
	defer unix.Close(fd)
	addRule := func(mask uint64, path string) error {
		dirFd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer unix.Close(dirFd)
		beneath := unix.LandlockPathBeneathAttr{Allowed_access: mask, Parent_fd: int32(dirFd)}
		if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_ADD_RULE, uintptr(fd),
			unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&beneath))); errno != 0 {
			return fmt.Errorf("landlock_add_rule %s errno=%d", path, int(errno))
		}
		return nil
	}
	wsMask := uint64(rdFile | rdDir | wrFile | rmDir | rmFile | mkReg | mkDir | mkSym | mkFifo | mkSock | trunc)
	if spec.WorkspaceExec {
		wsMask |= exec_
	}
	rules := []struct {
		mask uint64
		path string
	}{
		{rdFile | rdDir, "/"},
		{wsMask, spec.Workspace},
		{wsMask &^ exec_, "/tmp"},
		{wsMask &^ exec_, "/home/cage"},
		{rdFile | wrFile, "/dev"},
		{rdFile | wrFile | rdDir, "/dev/pts"},
	}
	// §20.1 EXECUTE allowlist: only enumerated paths may execute
	// (agent binary, loader paths, operator allowlist). Missing
	// paths are skipped (host path covered by staging variant).
	for _, p := range spec.ExecPaths {
		mask := uint64(exec_ | rdFile)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			mask |= rdDir // READ_DIR on a regular file is EINVAL
		}
		rules = append(rules, struct {
			mask uint64
			path string
		}{mask, p})
	}
	skipMissing := map[string]bool{}
	for _, p := range spec.ExecSkipMissing {
		skipMissing[p] = true
	}
	for _, r := range rules {
		if err := addRule(r.mask, r.path); err != nil {
			if errors.Is(err, unix.ENOENT) && skipMissing[r.path] {
				continue
			}
			return err
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(fd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self errno=%d", int(errno))
	}
	return nil
}

// cageSeccompDenyList is the S1 deny set (design §10/§20.3):
// mount family, namespace creation via unshare/setns, ptrace
// family, io_uring/bpf/perf, handle-based opens, keys, kexec,
// modules, swap, reboot.
// NOTE: clone3 is deliberately NOT denied (glibc pthread_create
// uses it; classic BPF cannot dereference clone_args — see
// cageSeccompFilter comment).
func cageSeccompDenyList() []uintptr {
	return []uintptr{
		unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT,
		unix.SYS_MOVE_MOUNT, unix.SYS_OPEN_TREE, unix.SYS_FSOPEN, unix.SYS_FSMOUNT,
		unix.SYS_MOUNT_SETATTR,
		unix.SYS_UNSHARE, unix.SYS_SETNS,
		unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		unix.SYS_BPF, unix.SYS_IO_URING_SETUP, unix.SYS_PERF_EVENT_OPEN,
		unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_ADD_KEY, unix.SYS_KEYCTL, unix.SYS_REQUEST_KEY,
		unix.SYS_KEXEC_LOAD, unix.SYS_KEXEC_FILE_LOAD,
		unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE, unix.SYS_DELETE_MODULE,
		unix.SYS_SWAPON, unix.SYS_SWAPOFF, unix.SYS_REBOOT,
		unix.SYS_USERFAULTFD, unix.SYS_PERSONALITY, unix.SYS_PIDFD_GETFD,
		// memfd_create denied: measured S1 that fexecve of a memfd
		// bypasses noexec mounts on this kernel (generated-code
		// barrier). Agents needing memfd IPC lose it in Phase 1.
		unix.SYS_MEMFD_CREATE,
	}
}

// cageSeccompFilter builds the classic-BPF program. Layout:
//
//	0 LD arch; 1 JEQ arch (jt->3, jf->2); 2 RET ERRNO;
//	3 LD nr; 4.. JEQ deny (jt->final RET ERRNO);
//	JEQ clone (jt->LD arg0, jf->RET ALLOW);
//	LD args[0]lo; JSET nsMask (jt->RET ERRNO);
//	RET ALLOW; RET ERRNO(EPERM).
//
// The arch field MUST be loaded before comparison (A starts
// zeroed — S0 spike lesson). Jump offsets are computed from the
// layout indices, never hand-counted (S1 review P2 off-by-one).
func cageSeccompFilter(archConst uint32) []unix.SockFilter {
	const (
		bpfJumpJeq  = 0x15
		bpfJumpJset = 0x45
		bpfLdAbs    = 0x20
		bpfRet      = 0x06
	)
	eprem := uint32(unix.SECCOMP_RET_ERRNO | unix.EPERM)
	allow := uint32(unix.SECCOMP_RET_ALLOW)
	deny := cageSeccompDenyList()
	nDeny := len(deny)
	iJEQClone := 4 + nDeny
	iLDArg := iJEQClone + 1
	iJSET := iLDArg + 1
	iAllow := iJSET + 1
	iErrno := iAllow + 1
	ins := make([]unix.SockFilter, 0, iErrno+1)
	add := func(sf unix.SockFilter) { ins = append(ins, sf) }
	add(unix.SockFilter{Code: bpfLdAbs, K: 4})
	add(unix.SockFilter{Code: bpfJumpJeq, Jt: 1, Jf: 0, K: archConst})
	add(unix.SockFilter{Code: bpfRet, K: eprem})
	add(unix.SockFilter{Code: bpfLdAbs, K: 0})
	for range deny {
		idx := len(ins)
		add(unix.SockFilter{Code: bpfJumpJeq, Jt: uint8(iErrno - idx - 1), Jf: 0, K: 0}) // K patched below
	}
	// Patch deny syscall numbers (loop above reserved slots).
	for i, nr := range deny {
		ins[4+i].K = uint32(nr)
	}
	add(unix.SockFilter{Code: bpfJumpJeq, Jt: 0, Jf: uint8(iAllow - iJEQClone - 1), K: unix.SYS_CLONE})
	add(unix.SockFilter{Code: bpfLdAbs, K: 16}) // args[0] low32
	nsMask := uint32(unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC |
		unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP)
	add(unix.SockFilter{Code: bpfJumpJset, Jt: uint8(iErrno - iJSET - 1), Jf: 0, K: nsMask})
	add(unix.SockFilter{Code: bpfRet, K: allow})
	add(unix.SockFilter{Code: bpfRet, K: eprem})
	return ins
}

// cageSeccompInstall installs cageSeccompFilter for this arch.
// clone3 is ALLOWED (measured S1 deviation from §20.15's
// deny-outright: glibc pthread_create uses clone3 — observed
// `runtime/cgo: pthread_create failed` under deny — and classic
// BPF cannot dereference clone_args to filter its flags; nested
// namespaces inherit this filter + Landlock + mounts, so clone3
// cannot escape the cage — errata recorded in design §20.15).
func cageSeccompInstall() error {
	var archConst uint32
	switch runtime.GOARCH {
	case "amd64":
		archConst = 0xC000003E // AUDIT_ARCH_X86_64
	case "arm64":
		archConst = 0xC00000B7 // AUDIT_ARCH_AARCH64
	default:
		return fmt.Errorf("unsupported arch %s", runtime.GOARCH)
	}
	ins := cageSeccompFilter(archConst)
	prog := unix.SockFprog{Len: uint16(len(ins)), Filter: &ins[0]}
	if _, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, 0,
		uintptr(unsafe.Pointer(&prog))); errno != 0 {
		return fmt.Errorf("seccomp install errno=%d", int(errno))
	}
	return nil
}

// cageSelfCheckConfined verifies THIS thread carries the seccomp
// filter and no_new_privs (structural check before agent fork).
func cageSelfCheckConfined() bool {
	b, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		b, err = os.ReadFile("/proc/self/status")
	}
	if err != nil {
		return false
	}
	seccomp, nnp := false, false
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Seccomp:\t2") {
			seccomp = true
		}
		if strings.HasPrefix(line, "NoNewPrivs:\t1") {
			nnp = true
		}
	}
	return seccomp && nnp
}
