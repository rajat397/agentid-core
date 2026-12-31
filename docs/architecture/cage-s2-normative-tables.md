# Cage S2 normative tables (2026-12-31)

Exact Landlock FS rules, seccomp deny set, and mount flags as
implemented (`internal/agentid/cage_linux.go`), per design §20.3.
These tables are the S2-exit deliverable; generated-code EXECUTE
posture is stated precisely (Landlock union vs mount layer).

## Landlock FS ruleset (handled accesses, ABI4)

Handled: EXECUTE, WRITE_FILE, READ_FILE, READ_DIR, REMOVE_DIR,
REMOVE_FILE, MAKE_REG, MAKE_DIR, MAKE_SOCK, MAKE_SYM, MAKE_FIFO,
TRUNCATE. (No WRITE_DIR bit exists at ABI4 — creation rights are
the MAKE_* bits; MAKE_SOCK included. REFER is ABI5+, excluded.)

| Path | Rights | Source |
|---|---|---|
| `/` | READ_FILE, READ_DIR | ro root (no EXECUTE) |
| each ExecPaths entry | EXECUTE, READ_FILE (+READ_DIR if dir) | §20.1 allowlist (below) |
| workspace | READ*, WRITE_FILE, REMOVE_*, MAKE_*, TRUNCATE (+EXECUTE iff WorkspaceExec) | §4 |
| `/tmp` | READ*, WRITE_FILE, REMOVE_*, MAKE_*, TRUNCATE | scratch tmpfs |
| `/home/cage` | READ*, WRITE_FILE, REMOVE_*, MAKE_*, TRUNCATE | scratch home |
| `/dev` | READ_FILE, WRITE_FILE | enumerated nodes |
| `/dev/pts` | READ_FILE, WRITE_FILE, READ_DIR | devpts |

Union semantics (measured, stated plainly): Landlock path rules
union — a path under `/` also matches the `/` rule, so EXECUTE
denial is enforced by (a) absence of EXECUTE in the `/` rule plus
per-path EXECUTE grants only in the table above, and (b) MS_NOEXEC
mount flags on `/tmp`, `/home`, and the workspace bind (default).
A binary copied onto an exec-capable mount outside ExecPaths
(ro root is read-only, so no writable exec-capable surface exists
in S1/S2 except WorkspaceExec-opt-in) cannot be created by the
agent; interpreter-mediated execution of readable scripts remains
possible and is bounded by the S2 allowlist for interpreter
binaries themselves (operators allowlist `sh`/`python3` knowingly).

**Loader-as-interpreter equivalence (measured S2, labelled):**
the dynamic loader is on the allowlist (necessary for every
dynamic binary's PT_INTERP launch — measured: confined `dash`
runs only with the loader rule; host evidence:
`readelf -l /bin/sh` → `[Requesting program interpreter:
/lib64/ld-linux-x86-64.so.2]`, `/bin/sh` → dash symlink). Invoking the loader directly
(`ld.so /usr/bin/env`) therefore executes non-allowlisted
dynamic binaries: the loader is an allowlisted interpreter
class. Direct `execve` of non-allowlisted binaries still fails
EACCES (falsifier `TestCageExecAllowlistBounded` +
`ExecViaLoader` probe measuring this labelled residual).

### EXECUTE allowlist generation (supervisor, host-side)

1. Agent argv[0]: PATH-resolved if relative, then
   symlink-resolved absolute path. Must exist (CG-E108).
2. Staged path `/run/agentid/.cage-agent` when argv0 is under a
   cover mount (`/tmp`, `/home`, `/run`) — bootstrap stage-binds
   the binary there; the rule is added for that path.
3. Dynamic loader candidates, existing only, symlink-resolved:
   `/lib64/ld-linux-x86-64.so.2`, `/lib/ld-linux.so.2`,
   `/lib64/ld-linux-aarch64.so.1`, `/lib/ld-linux-aarch64.so.1`.
   Measured on the S2 dev host (kernel 6.8, Ubuntu):
   `/lib64/ld-linux-x86-64.so.2` → `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`;
   `/lib/ld-linux.so.2` → `/usr/lib/i386-linux-gnu/ld-linux.so.2`
   (i386 loader also enumerated — matching ldconfig -p output).
4. Operator `CageSpec.ExecAllow` entries (must exist host-side,
   symlink-resolved; CLI `--allow-exec` repeatable).

Deliberate deviation from §20.1's list: the supervisor binary
itself is NOT allowlisted (shim exec happens pre-restriction;
granting it would let the agent re-enter supervisor entry modes
unreceipted). Recorded S1 review.

Missing allowlist paths at bootstrap (covered host paths whose
staged variant exists) are skipped ENOENT-only; other errors fail
CG-E102.

## Seccomp deny set (classic BPF, nr/args only)

Arch check first (LD arch; mismatch → ERRNO EPERM). Deny → EPERM:

mount, umount2, pivot_root, move_mount, open_tree, fsopen,
fsmount, mount_setattr, unshare, setns, ptrace,
process_vm_readv, process_vm_writev, bpf, io_uring_setup,
perf_event_open, open_by_handle_at, add_key, keyctl, request_key,
kexec_load, kexec_file_load, init_module, finit_module,
delete_module, swapon, swapoff, reboot, userfaultfd, personality,
pidfd_getfd, memfd_create.

Plus: `clone` with any of NEWNS|NEWUTS|NEWIPC|NEWUSER|NEWPID|
NEWNET|NEWCGROUP in args[0] → EPERM (JSET mask check).

**Shape deviation (labelled):** this is a DENYLIST with
default-ALLOW, interim shape. §20.3 requires allowlist-first
(default ERRNO); re-evaluation is deferred to the S8
seccomp-notify rework (owner: S8). Until then, newly dangerous
syscalls are allowed by default and must be added here when
identified. The deny set above is exact vs code
(`TestCageSeccompFilterLayout` asserts full equality with
`cageSeccompDenyList`).

`clone3` is ALLOWED (S1 measured deviation, design §20.15
errata): glibc pthread_create uses clone3; classic BPF cannot
dereference clone_args. Nested namespaces inherit this filter +
Landlock + mounts.

Layout is locked by `TestCageSeccompFilterLayout` (every jump
target re-derived: arch 3/2, deny→ERRNO last, clonejf→ALLOW).

## Mount flags (normative, §20.9)

- Root: MS_REC|MS_PRIVATE, recursive bind, remount
  MS_REMOUNT|MS_BIND|MS_REC|MS_RDONLY.
- All other binds: MS_BIND|MS_PRIVATE (locked, private).
- tmpfs: /tmp `nosuid,nodev,noexec,size=256m`; /home
  `nosuid,nodev,noexec,mode=755`; /run `nosuid,nodev,mode=755`;
  /dev `nosuid,strictatime,mode=755` (nodev deliberately absent);
  mask dirs `nosuid,nodev,mode=700`.
- Workspace remount: `MS_REMOUNT|MS_BIND|nosuid,nodev` (+noexec
  unless WorkspaceExec).
- /proc: fresh procfs `hidepid=2` mounted by shim in pidns.
- devpts: `gid=0,ptmxmode=0666`.

Propagation falsifier: agent mountinfo contains no `shared:`
or `master:`
(`TestCageFdExactnessAndRunMask`).

## Falsifier map (implemented rows)

| Design row | Slice | Test | Precondition / seam |
|---|---|---|---|
| §20.1 EXECUTE allowlist | S2 | TestCageExecAllowlistBounded (+ExecHome/Memfd probes in smoke) | host loaders present |
| §20.3 seccomp table | S2 | TestCageSeccompFilterLayout, clone probes in smoke | — |
| §20.3 Landlock table | S2 | TestCageExecAllowlistBounded, TestCageWriteOutsideWorkspaceDenied | — |
| §20.8 fd exactness (measured-not-exact: Go-runtime anon fds allowed) | S2 | TestCageFdExactnessAndRunMask | — |
| §20.8 probe-fail seam P4 | S2 | TestCageLimitsLadderRefusesWhenRequiredUnavailable (`AGENTID_CAGE_FORCE_PROBE_FAIL=P4`, test-mode only) | test binary |
| §20.9 /run mask + propagation | S2 | TestCageFdExactnessAndRunMask | — |
| §4 masks absent | S2 | TestCageMaskedCredentialPathsAbsent (`/var/tmp` distinguishing tree) | /var/tmp writable else SKIP |
| §4 symlink escape | S2 | TestCageWorkspaceSymlinkEscapeDenied | — |
| §9 CG-E104 | S2 | TestCageLimitsLadderRefusesWhenRequiredUnavailable | seam |
| §8 ladder R1/R2/R3 + rung receipt | S2 | TestCageLimitsLadder* (tagged cageprobefail suite in commit-check) | seam P4 / systemd availability |
| §3.1 handshake + CG-E201/E202 | S3 | TestCageHandshakeRejectsForeignCage (foreign/version/bad-proof/oversize/tamper) | — |
| Key derivation (recorded) | S3 | K_client = HKDF-SHA256(master, salt=cage_id, info="cage-client", 32); session keys HKDF-SHA256(IKM=K_client‖nonce_c‖nonce_g, salt=cage_id, info="cage-session-c2g"/"cage-session-g2c", 32); master+kClient zeroized supervisor-side after distribution | code cage_linux.go/cage_gate.go |
| Truncate exception | S3 | mcp.forward oversize RESPONSE: gate closes + CG-E201 (no truncate+flag; frozen truncate semantics apply to S5 http buffered channel) | — |
| Gate conn cap | S3 | TestCageGateConnectionCap (8 concurrent, excess closed at accept) | — |
| Stage socket residual | S3 | /run/agentid/.gate-stage bind remains agent-dialable (same trust domain; /run/agentid dir 0755, stage/socket files 0600); stale bind after gate death dials refused (fail-closed) | — |
| §3.2 mcp.forward parity + receipts | S3 | TestCageMCPForwardVerdictParity (deep: id/code/tools/receipt + downstream stub) | mint-dev config |
| §20.14 sealed memfd | S3 | TestCageSealedMemfd | — |
| §3.5/§9 CG-E110 death detection | S3 | TestCageGateDeathDetected, TestCageShimDeathDetected | gate/shim kill seams |
| §11 core cgo-free | S3 | TestCageCoreBinaryCGOFree | go toolchain |
| §9 CG-E101/102/103/108 | S1 | exercised via smoke refusal paths (guard tests for E108) | — |
| §12 S1 smoke suite | S1 | TestCageSmoke*, TestCagePid1ReapsGrandchildren, TestCageMountTableMatchesOracle | userns available else SKIP CG-E101 |

| §3.3 matching (basename/longest/smallest-tie/global gate_access) | S4 | TestCageExecServiceOutcomes req11/12 + fdprobe global-deny | — |
| §3.3 interpreter exemption | S4 | req12 INTERPOK + interpreter:true (incl. truncated flood) | — |
| §3.3 timeout+truncate+combined budget | S4 | TestCageExecTimeoutAndTruncate, TestCageExecCombinedBudgetCap (CG-E305/CG-E306) | — |
| §20.14 token binding + replay | S4 | TestCageExecTokenReplayDenied + outcomes (tok.Argv executed) | — |
| §3.3 matching (basename/longest/smallest-tie/global gate_access) | S4 | outcomes req11/req12 + fdprobe global-deny | — |
| §3.3 socket absence | S4 | fdprobe nofd FDPROBE-NOSOCK (dial gate.sock refused) | — |
| §3.5/§9 CG-E110 deaths | S3 | TestCageGateDeathDetected, TestCageShimDeathDetected | — |
| §20.16 response framing | S5 | HEAD CL passthrough; 304 CL degraded to 0 by Go stdlib strip (recorded deviation, raw-client rewrite deferred); x-agentid-truncated on cap-truncated buffered responses | — |

| §3.4 egress resolve/pin/block | S5 | TestCageEgressAllScenarios (private 502 CG-E401) | — |
| §5.2 placeholder injection + DPoP | S5 | TestCageEgressAllScenarios (exact-host inject, plain unchanged, DPoP distinct) | — |
| §20.11-N4 SNI peek | S5 | fragmented/ECH/non-TLS/mismatch outcomes | — |
| §20.14 MITM injectHosts | S5 | mitm scenario (cage CA + injected bearer reaches stub) | — |

| Preflight codes E105/E106/E107 + E203 peer | S6/S7 | namespace probe, digest pair, CPU rung (TestCageNamespaceProbeClassifies, TestCageDigestPairMismatchIsCG_E106, TestCageCPURungWaiver, TestCagePeerEnforcementRejectsNonShim) | — |
| pidns collapse (kill-9) | S6 | TestCageSupervisorKill9CollapsesTree | — |
| CONNECT deny receipts | S6 | TestCageConnectDenialReceipts (signed chain, no false MITM allow) | — |

Forward rows: none outstanding for Phase 1 (ephemeral-runner
CI proof owed at pilot — external evidence class).
