package agentid

// Cage (v2 north star, docs/architecture/cage-design.md): confinement
// by construction for a single agent run — namespaces, Landlock,
// seccomp, scrubbed env, jailed filesystem. This file is the
// platform-neutral surface (spec, env scrub §5.1, CLI); the
// supervisor/bootstrap/shim mechanisms live in cage_linux.go
// (stub in cage_other.go).

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Internal env keys used supervisor→bootstrap→shim. The shim strips
// the whole AGENTID_CAGE_ prefix before exec'ing the agent, so no
// internal state ever reaches the agent environment.
const (
	envCageSpec       = "AGENTID_CAGE_SPEC"
	envCageBootstrap  = "AGENTID_CAGE_BOOTSTRAP"
	envCageShim       = "AGENTID_CAGE_SHIM"
	envCageTestMode   = "AGENTID_CAGE_TESTMODE"
	envCageAgentBin   = "AGENTID_CAGE_AGENT_BIN"
	envCageFailFD     = "AGENTID_CAGE_FAIL_FD"
	envCageGatePub    = "AGENTID_CAGE_GATE_PUB"
	envCageKeyFD      = "AGENTID_CAGE_KEY_FD"
	envCageMCPShim    = "AGENTID_CAGE_MCP_SHIM"
	envCageExecFD     = "AGENTID_CAGE_EXEC_FD"
	envCageEgressShim = "AGENTID_CAGE_EGRESS_SHIM"
	cageInternalPfx   = "AGENTID_CAGE_"
)

// cageInfraExit is the supervisor/bootstrap/shim exit code for
// infrastructure refusals (distinct from propagated agent codes).
const cageInfraExit = 125

// cageStringListFlag collects repeatable string flags.
type cageStringListFlag []string

func (f *cageStringListFlag) String() string { return strings.Join(*f, ",") }
func (f *cageStringListFlag) Set(v string) error {
	*f = append(*f, v)
	return nil
}

// CageError is a startup-refusal with a design §9 code (CG-E1xx).
// The agent never execs when a CageError is returned.
type CageError struct {
	Code string
	Msg  string
}

func (e *CageError) Error() string { return e.Code + ": " + e.Msg }

// CageSpec describes one cage run.
type CageSpec struct {
	// Workspace is the operator-chosen host dir bind-mounted rw
	// into the cage at the same absolute path (the only persistent
	// rw surface). Required, must exist.
	Workspace string
	// AgentArgv is exec'd argv-only (never through a shell) by the
	// pid1 shim after confinement setup. Required, non-empty.
	AgentArgv []string
	// EnvAllow lists host env names eligible for the agent env,
	// minus the always-deny set (deny wins, §5.1).
	EnvAllow []string
	// HostEnv is the source environment for scrubbing; nil means
	// os.Environ().
	HostEnv []string
	// MaskPaths are extra host paths overmounted empty in-cage
	// (dirs tmpfs, files bound to /dev/null; absent paths skipped).
	MaskPaths []string
	// LimitsBackend selects the resource-limits rung (§8):
	// "" (auto: R1 delegated cgroup -> R2 systemd-run -> R3
	// RLIMIT_NPROC -> refuse), "r2" (systemd-run scope), "r3"
	// (RLIMIT_NPROC in-shim, labelled weaker). Unknown values
	// refuse CG-E108.
	LimitsBackend string
	// RlimitASMB, when >0, also applies RLIMIT_AS (MiB) on the
	// r3 rung. Default 0 (skip): Go agents reserve huge VA.
	RlimitASMB int
	// ExecAllow lists additional absolute binary paths granted
	// EXECUTE by Landlock (§20.1 allowlist; agent binary, shim
	// loader paths are added automatically). Operator entries
	// must exist host-side (refused CG-E108 otherwise).
	ExecAllow []string
	// MaskHome overrides the home root for default mask expansion
	// (empty = real $HOME). Tests use it to plant a distinguishing
	// fake credential tree outside cover tmpfs mounts.
	MaskHome string
	// LimitsOptional opts OUT of the fail-closed limits default:
	// zero value (false) means limits are REQUIRED and a cage
	// without an available rung refuses CG-E104 (§8 ladder,
	// §20.4). The opt-out inversion avoids the Go zero-value
	// fail-open trap for library callers.
	LimitsOptional bool
	// WorkspaceExec allows EXECUTE on the workspace bind (default
	// noexec, receipted weaker when set — §4).
	WorkspaceExec bool
	// BinPath is the binary re-exec'd for bootstrap/shim entry
	// modes. Empty means os.Executable(). Tests point it at the
	// test binary (auto-detected via the .test suffix).
	BinPath string
	// RequireCPU demands the CPU rung (R1 cpu.max via delegated
	// cgroup); without a LimitsWaiver its absence refuses CG-E107.
	RequireCPU bool
	// LimitsWaiver, when non-empty, explicitly waives a ladder
	// rung (recorded in the cage.start supervisor log entry).
	LimitsWaiver string
	// ReceiptDir, when set, receives per-run supervisor.log +
	// gate-receipts.jsonl under a fresh cage-* subdirectory
	// (persisted). Empty = temp run dir removed at return.
	ReceiptDir string
	// Cwd, when set, is the agent's in-cage working directory
	// (supervisor-validated under Workspace; empty = Workspace).
	Cwd string
	// suppressRunLine skips CAGE_RUN/CAGE_PROBE_FORCED prints
	// (sub-cage exec children: stderr is captured evidence).
	suppressRunLine bool
	// execFd, when set, is passed to the bootstrap as an extra
	// inherited fd (fd 4) and preserved into the agent exec
	// (S4 gate_access channel). Supervisor-internal.
	execFdFile *os.File
	// Gate, when non-nil, enables the gate socket + mcp.forward
	// path (S3): supervisor spawns the gate companion, pid1-shim
	// forks an mcp-shim bridging agent stdio to the gate.
	Gate   *CageGateSpec
	Stdin  io.Reader
	Stdout io.Writer
	// Stderr consumer may block: supervisor forwards through a
	// bounded pump and abandons a blocked writer after bounded
	// grace — after RunCage returns in the abandon case the
	// caller must not reuse Stderr (a goroutine may still write).
	Stderr io.Writer
}

// CageGateSpec configures the gate companion for one cage run.
type CageGateSpec struct {
	// ConfigPath is the absolute path to the gate wrapper config
	// file (LoadMCPWrapper format, same as mcp-serve).
	ConfigPath string
	// CageID binds the handshake; empty means generate random.
	CageID string
	// MandateDigest is the hex SHA-256 mandate digest bound into
	// the handshake transcript (required, 64 hex chars).
	MandateDigest string
	// ExecAllow is the §3.3 exec allowlist evaluated by the gate.
	ExecAllow []CageExecEntry
	// Egress is the §3.4 egress allowlist evaluated by the gate.
	Egress []CageEgressEntry
	// EnvAllow/HostEnv carry CLI cage-spec env passthrough
	// (set only via cageLoadSpecFile; merged by CageCLI).
	EnvAllow []string `json:"env_allow,omitempty"`
	HostEnv  []string `json:"host_env,omitempty"`
	// ResolverAddr, when set, is the gate-side DNS resolver
	// address (udp host:port) for egress resolution (tests pin
	// rebinding scenarios through a fake resolver).
	ResolverAddr string
	// GateSockPath is set by the supervisor at spawn time (host
	// socket path); callers leave it empty.
	GateSockPath string `json:"-"`
	// GateCAPath is set by the supervisor at spawn time (host
	// cage-CA cert path for bind-mount into the cage).
	GateCAPath string `json:"-"`
}

// CageEgressEntry is one §3.4 egress allowlist entry.
type CageEgressEntry struct {
	Scheme            string `json:"scheme,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port,omitempty"`
	AllowPrivate      bool   `json:"allow_private,omitempty"`
	InjectHost        bool   `json:"inject_host,omitempty"`
	InjectHeader      string `json:"inject_header,omitempty"`
	InjectPlaceholder string `json:"inject_placeholder,omitempty"`
	InjectSecretEnv   string `json:"inject_secret_env,omitempty"`
	InjectLeaseID     string `json:"inject_lease_id,omitempty"`
	InjectAction      string `json:"inject_action,omitempty"`
	DPoP              bool   `json:"dpop,omitempty"`
}

// CageExecEntry is one §3.3 exec allowlist entry (gate-evaluated).
type CageExecEntry struct {
	Binary         string     `json:"binary"`
	ArgvPrefix     []string   `json:"argv_prefix,omitempty"`
	DenyArgvPrefix [][]string `json:"deny_argv_prefix,omitempty"`
	TimeoutS       int        `json:"timeout_s,omitempty"`
	MaxOutputBytes int        `json:"max_output_bytes,omitempty"`
	EffectClass    string     `json:"effect_class,omitempty"`
	GateAccess     *bool      `json:"gate_access,omitempty"`
	EnvAllow       []string   `json:"env_allow,omitempty"`
	Interpreter    bool       `json:"interpreter,omitempty"`
}

// --- CLI cage-spec file (§6.1 mandate binding, minimal form) ------------------

type cageSpecFile struct {
	GateConfig    string            `json:"gate_config,omitempty"`
	MandateDigest string            `json:"mandate_digest,omitempty"`
	ExecAllow     []CageExecEntry   `json:"exec_allow,omitempty"`
	Egress        []CageEgressEntry `json:"egress,omitempty"`
	ResolverAddr  string            `json:"resolver_addr,omitempty"`
	EnvAllow      []string          `json:"env_allow,omitempty"`
	HostEnv       []string          `json:"host_env,omitempty"`
}

// cageLoadSpecFile strictly decodes a cage-spec JSON file
// (unknown fields refused). Full signed-mandate binding (§3.6
// cage section via CompileMandate) is pilot-scope; this file
// form is the operator-side equivalent for the CLI.
func cageLoadSpecFile(path string) (*CageGateSpec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var sf cageSpecFile
	if err := dec.Decode(&sf); err != nil {
		return nil, fmt.Errorf("cage-spec decode: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("cage-spec: trailing data")
	}
	if (sf.GateConfig == "") != (sf.MandateDigest == "") {
		return nil, fmt.Errorf("cage-spec: gate_config and mandate_digest must be given together")
	}
	gs := &CageGateSpec{
		ConfigPath: sf.GateConfig, MandateDigest: sf.MandateDigest,
		ExecAllow: sf.ExecAllow, Egress: sf.Egress, ResolverAddr: sf.ResolverAddr,
		EnvAllow: sf.EnvAllow, HostEnv: sf.HostEnv,
	}
	if sf.GateConfig == "" && len(sf.ExecAllow) == 0 && len(sf.Egress) == 0 {
		return nil, fmt.Errorf("cage-spec: empty spec (no gate config, exec, or egress entries)")
	}
	if sf.GateConfig == "" {
		// Exec/egress entries without a gate have no evaluator:
		// refuse rather than silently ignoring them.
		return nil, fmt.Errorf("cage-spec: exec/egress entries require gate_config")
	}
	return gs, nil
}

// cageBootstrapSpec is the supervisor→bootstrap state, passed via
// env (JSON) and stripped by the shim before agent exec.
type cageBootstrapSpec struct {
	Workspace       string          `json:"workspace"`
	AgentArgv       []string        `json:"agent_argv"`
	RequireLimits   bool            `json:"require_limits"`
	WorkspaceExec   bool            `json:"workspace_exec"`
	MaskDirs        []string        `json:"mask_dirs,omitempty"`
	MaskFiles       []string        `json:"mask_files,omitempty"`
	ExecPaths       []string        `json:"exec_paths,omitempty"`
	GateSockPath    string          `json:"gate_sock_path,omitempty"`
	GateCAPath      string          `json:"gate_ca_path,omitempty"`
	CageID          string          `json:"cage_id,omitempty"`
	MandateDigest   string          `json:"mandate_digest,omitempty"`
	ExecSkipMissing []string        `json:"exec_skip_missing,omitempty"`
	Rung            string          `json:"rung"`
	RlimitASMB      int             `json:"rlimit_as_mb,omitempty"`
	HostUID         int             `json:"host_uid"`
	Cwd             string          `json:"cwd,omitempty"`
	ExecAllow       []CageExecEntry `json:"exec_allow,omitempty"`
}

// RunCage runs one confined agent to completion and returns the
// agent's exit code. Startup refusals return a *CageError (§9
// codes) and the agent is never exec'd (§2.5 atomicity).
func RunCage(ctx context.Context, spec CageSpec) (int, error) {
	// §6.3: in-process callers must not label themselves caged —
	// refuse when already inside a cage (nested supervisor would
	// silently mislabel confinement). Detection: explicit env
	// marker (supervisor-internal) OR kernel state triple
	// (seccomp=2 + NoNewPrivs=1 + userns uid_map multi-line).
	if os.Getenv("AGENTID_CAGE_ACTIVE") == "1" || cageLooksCaged() {
		return 0, &CageError{"CG-E108", "already inside a cage (in-process RunCage refused; use the embedded stub supervisor)"}
	}
	return runCageImpl(ctx, spec)
}

// cageLooksCaged reports whether this process already runs under
// cage confinement signals (seccomp filter + no_new_privs +
// user namespace with >1 uid_map entries — plain Docker has the
// first two but a single-line init-userns uid_map).
func cageLooksCaged() bool {
	st, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	seccomp2, nnp1 := false, false
	for _, line := range strings.Split(string(st), "\n") {
		if line == "Seccomp:\t2" {
			seccomp2 = true
		}
		if line == "NoNewPrivs:\t1" {
			nnp1 = true
		}
	}
	if !seccomp2 || !nnp1 {
		return false
	}
	um, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		return false
	}
	// Init-userns has the single full-range line "0 0 4294967295";
	// any created userns (multi-line or single-uid map) differs.
	lines := strings.Split(strings.TrimSpace(string(um)), "\n")
	if len(lines) != 1 {
		return true
	}
	f := strings.Fields(lines[0])
	return !(len(f) == 3 && f[0] == "0" && f[1] == "0" && f[2] == "4294967295")
}

// --- §5.1 env scrub (pure, deterministic) ----------------------------------

var cageFixedEnv = map[string]string{
	"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"HOME": "/home/cage",
	"USER": "cage",
	"LANG": "C.UTF-8",
}

var cageDenyExact = map[string]bool{
	"TOKEN": true, "SECRET": true, "API_KEY": true,
	"LD_PRELOAD": true, "LD_AUDIT": true, "LD_LIBRARY_PATH": true, "LD_DEBUG": true,
	"PYTHONSTARTUP": true, "PYTHONPATH": true, "NODE_OPTIONS": true, "BASH_ENV": true,
	"GIT_SSH_COMMAND": true, "GIT_CONFIG": true, "SSL_CERT_FILE": true, "SSL_CERT_DIR": true,
	"PYTHONHOME": true, "ENV": true, "ZDOTDIR": true, "GIT_SSH": true,
	"GIT_DIR": true, "GIT_WORK_TREE": true,
	"REDIS_URL": true, "REDIS_PASSWORD": true,
	"GH_TOKEN": true, "GITHUB_TOKEN": true, "NODE_AUTH_TOKEN": true,
	"SSH_AUTH_SOCK": true, "KUBECONFIG": true, "DOCKER_CONFIG": true,
	"ACTIONS_ID_TOKEN_REQUEST_URL": true, "ACTIONS_ID_TOKEN_REQUEST_TOKEN": true,
	"GOOGLE_APPLICATION_CREDENTIALS": true,
}

var cageDenyPrefixes = []string{"AWS_", "DYLD_", "GIT_CONFIG_", "GOOGLE_", "KUBERNETES_", "AZURE_"}

var cageDenySuffixes = []string{"_TOKEN", "_SECRET", "_API_KEY", "_PASSWD", "_APIKEY"}

var cageDenyContains = []string{"DATABASE_URL", "SID_TOKEN_REQUEST", "REDIS_PASSWORD", "REDIS_URL", "REDIS_USER"}

// cageEnvDenied reports whether name is in the §5.1 always-deny set.
// Deny wins even when allowlisted.
func cageEnvDenied(name string) bool {
	if cageDenyExact[name] {
		return true
	}
	if strings.HasPrefix(name, cageInternalPfx) {
		return true
	}
	for _, p := range cageDenyPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	for _, s := range cageDenySuffixes {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	for _, c := range cageDenyContains {
		if strings.Contains(name, c) {
			return true
		}
	}
	return false
}

// CageScrubEnv builds the agent environment per §5.1: fixed safe set
// plus allowlisted host vars minus the always-deny set. Output is
// sorted "K=V" strings (deterministic, receiptable by names only).
func CageScrubEnv(hostEnv, allow []string) []string {
	host := make(map[string]string, len(hostEnv))
	for _, kv := range hostEnv {
		if k, v, ok := strings.Cut(kv, "="); ok {
			host[k] = v
		}
	}
	out := make(map[string]string, len(cageFixedEnv)+len(allow))
	for k, v := range cageFixedEnv {
		out[k] = v
	}
	for _, name := range allow {
		if cageEnvDenied(name) {
			continue
		}
		if _, fixed := cageFixedEnv[name]; fixed {
			continue // fixed safe set already applied with cage values
		}
		if v, ok := host[name]; ok {
			out[name] = v
		}
	}
	lines := make([]string, 0, len(out))
	for k, v := range out {
		lines = append(lines, k+"="+v)
	}
	sort.Strings(lines)
	return lines
}

func cageHostEnv(spec CageSpec) []string {
	if spec.HostEnv != nil {
		return spec.HostEnv
	}
	return os.Environ()
}

// cageDefaultMasks expands the §4 credential mask list under the
// operator home (dirs and files separated; existence rechecked
// bootstrap-side, absent paths skipped).
func cageResolveMask(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func cageDefaultMasks(maskHome string) (dirs, files []string, err error) {
	files = []string{"/etc/shadow", "/etc/gshadow"}
	home := maskHome
	if home == "" {
		h, herr := os.UserHomeDir()
		if herr != nil || h == "" {
			// Fail closed: unresolvable home must not silently
			// drop the default credential masks (S2 review P2).
			return nil, files, &CageError{"CG-E108", "cannot resolve operator home for default masks; set CageSpec.MaskHome"}
		}
		home = h
	}
	home = cageResolveMask(home)
	dirs = []string{
		filepath.Join(home, ".ssh"),
		filepath.Join(home, ".aws"),
		filepath.Join(home, ".gnupg"),
		filepath.Join(home, ".kube"),
		filepath.Join(home, ".config", "gh"),
	}
	files = append(files,
		filepath.Join(home, ".docker", "config.json"),
		filepath.Join(home, ".netrc"),
		filepath.Join(home, ".git-credentials"),
	)
	return dirs, files, nil
}

func cageSpecJSON(spec CageSpec, execPaths, execSkip []string, rung string) (string, error) {
	dirs, files, err := cageDefaultMasks(spec.MaskHome)
	if err != nil {
		return "", err
	}
	// Split operator MaskPaths by on-host type: dirs tmpfs-mask,
	// files bind-empty. (All-dir treatment silently no-opped file
	// masks outside cover mounts — S1 review finding.)
	for _, p := range spec.MaskPaths {
		p = cageResolveMask(p)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			files = append(files, p)
		} else {
			dirs = append(dirs, p)
		}
	}
	gateSockPath, gateCageID, gateMD, gateCAPath := "", "", "", ""
	if spec.Gate != nil {
		gateSockPath, gateCageID, gateMD, gateCAPath = spec.Gate.GateSockPath, spec.Gate.CageID, spec.Gate.MandateDigest, spec.Gate.GateCAPath
	}
	cwd := spec.Cwd
	var execAllow []CageExecEntry
	if spec.Gate != nil {
		execAllow = spec.Gate.ExecAllow
	}
	b, err := json.Marshal(cageBootstrapSpec{
		Cwd:             cwd,
		ExecAllow:       execAllow,
		Workspace:       spec.Workspace,
		AgentArgv:       spec.AgentArgv,
		RequireLimits:   !spec.LimitsOptional,
		WorkspaceExec:   spec.WorkspaceExec,
		MaskDirs:        dirs,
		MaskFiles:       files,
		ExecPaths:       execPaths,
		GateSockPath:    gateSockPath,
		GateCAPath:      gateCAPath,
		CageID:          gateCageID,
		MandateDigest:   gateMD,
		ExecSkipMissing: execSkip,
		Rung:            rung,
		RlimitASMB:      spec.RlimitASMB,
		HostUID:         os.Getuid(),
	})
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func cageParseSpec() (cageBootstrapSpec, error) {
	var s cageBootstrapSpec
	raw := os.Getenv(envCageSpec)
	if raw == "" {
		return s, fmt.Errorf("missing %s", envCageSpec)
	}
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return s, fmt.Errorf("parse %s: %w", envCageSpec, err)
	}
	return s, nil
}

// errnoOf extracts the numeric errno from an error chain (-1 none).
func errnoOf(err error) int {
	var en syscall.Errno
	if errors.As(err, &en) {
		return int(en)
	}
	return -1
}

// cageFail emits the bootstrap/shim failure marker on the
// AUTHENTICATED fail fd (inherited fd 3, never the agent's
// stderr), so the agent cannot forge failure attribution by
// printing marker-shaped lines. Falls back to stderr when the fd
// is absent (direct invocation).
func cageFail(code, format string, args ...any) {
	line := fmt.Sprintf("CAGE_FAIL code=%s %s\n", code, fmt.Sprintf(format, args...))
	if v := os.Getenv(envCageFailFD); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 3 {
			_, _ = os.NewFile(uintptr(n), "cage-fail").WriteString(line)
			return
		}
	}
	fmt.Fprint(os.Stderr, line)
}

// --- CLI (`agentid cage`) ---------------------------------------------------

// CageCLI implements `agentid cage run [flags] -- argv...`.
func CageCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "run" {
		fmt.Fprintln(stderr, "usage: agentid cage run [--workspace DIR] [--limits required|optional] [--limits-backend auto|r2|r3] [--workspace-exec] [--allow-exec PATH] [--gate-config FILE --mandate-digest HEX] [--timeout SECONDS] -- argv...")
		return 2
	}
	fs := flag.NewFlagSet("cage run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ws := fs.String("workspace", "", "operator workspace dir bind-mounted rw (default: cwd)")
	limits := fs.String("limits", "required", "resource limits: required (fail-closed CG-E104) | optional (labelled degrade)")
	wsExec := fs.Bool("workspace-exec", false, "allow EXECUTE on workspace bind (weaker, receipted)")
	limitsBackend := fs.String("limits-backend", "", "limits rung: auto|r2 (systemd-run)|r3 (RLIMIT_NPROC)")
	gateConfig := fs.String("gate-config", "", "gate wrapper config file (enables gate socket + mcp.forward)")
	gateDigest := fs.String("mandate-digest", "", "hex SHA-256 mandate digest for gate handshake (required with --gate-config)")
	cageSpecFlag := fs.String("cage-spec", "", "JSON cage-spec file (gate_config, mandate_digest, exec_allow, egress); conflicts with --gate-config/--mandate-digest")
	receiptDirFlag := fs.String("receipt-dir", "", "persist supervisor.log + gate receipts here (default: user cache agentid/cages)")
	var execAllow cageStringListFlag
	fs.Var(&execAllow, "allow-exec", "additional absolute binary path granted EXECUTE (repeatable)")
	timeoutSec := fs.Int("timeout", 1800, "supervisor wall-clock timeout in seconds (default 30m, §20.4)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *limitsBackend != "" && *limitsBackend != "auto" && *limitsBackend != "r2" && *limitsBackend != "r3" {
		fmt.Fprintf(stderr, "cage: --limits-backend must be auto|r2|r3, got %q\n", *limitsBackend)
		fs.Usage()
		return 2
	}
	if *limits != "required" && *limits != "optional" {
		fmt.Fprintf(stderr, "cage: --limits must be required|optional, got %q\n", *limits)
		fs.Usage()
		return 2
	}
	argv := fs.Args()
	if len(argv) == 0 {
		fmt.Fprintln(stderr, "cage: agent argv required after --")
		return 2
	}
	workspace := *ws
	if workspace == "" {
		cwd, err := os.Getwd()
		if err != nil {
			fmt.Fprintln(stderr, "cage:", err)
			return 1
		}
		workspace = cwd
	}
	ctx := context.Background()
	if *timeoutSec > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(*timeoutSec)*time.Second)
		defer cancel()
	}
	if (*gateConfig == "") != (*gateDigest == "") {
		fmt.Fprintln(stderr, "cage: --gate-config and --mandate-digest must be given together")
		return 2
	}
	var gateSpec *CageGateSpec
	if *cageSpecFlag != "" {
		if *gateConfig != "" || *gateDigest != "" {
			fmt.Fprintln(stderr, "cage: --cage-spec conflicts with --gate-config/--mandate-digest")
			return 2
		}
		gs, lerr := cageLoadSpecFile(*cageSpecFlag)
		if lerr != nil {
			fmt.Fprintf(stderr, "cage: %v\n", lerr)
			return 2
		}
		gateSpec = gs
	} else if *gateConfig != "" {
		gateSpec = &CageGateSpec{ConfigPath: *gateConfig, MandateDigest: *gateDigest}
	}
	receiptDir := *receiptDirFlag
	if receiptDir == "" {
		if cache, cerr := os.UserCacheDir(); cerr == nil {
			receiptDir = filepath.Join(cache, "agentid", "cages")
		}
	}
	specEnvAllow := []string{"PATH"}
	specHostEnv := []string{"PATH=/usr/bin:/bin"}
	if gateSpec != nil {
		specEnvAllow = append(specEnvAllow, gateSpec.EnvAllow...)
		if len(gateSpec.HostEnv) > 0 {
			specHostEnv = append(specHostEnv, gateSpec.HostEnv...)
		}
	}
	code, err := RunCage(ctx, CageSpec{
		ReceiptDir:     receiptDir,
		Gate:           gateSpec,
		EnvAllow:       specEnvAllow,
		HostEnv:        specHostEnv,
		Workspace:      workspace,
		AgentArgv:      argv,
		LimitsOptional: *limits == "optional",
		LimitsBackend:  *limitsBackend,
		ExecAllow:      execAllow,
		WorkspaceExec:  *wsExec,
		Stdin:          os.Stdin,
		Stdout:         stdout,
		Stderr:         stderr,
	})
	if err != nil {
		var ce *CageError
		if ok := errorAsCage(err, &ce); ok {
			fmt.Fprintf(stderr, "%s %s\n", ce.Code, ce.Msg)
		} else {
			fmt.Fprintln(stderr, "cage:", err)
		}
		if code == 0 {
			code = 1
		}
		return code
	}
	return code
}

func errorAsCage(err error, target **CageError) bool {
	for err != nil {
		if ce, ok := err.(*CageError); ok {
			*target = ce
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
