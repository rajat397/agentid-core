# Cage S0 host-probe report (2026-12-31)

Slice S0 exit evidence for `docs/architecture/cage-design.md` §12.
Host: kernel `6.8.0-163-generic` (x86_64), Ubuntu user session
(uid 1000), Go 1.27. Falsifier tests:
`internal/agentid/cage_probe_linux_test.go`
(`TestCageProbeLandlockEnforcesOnThisHost`,
`TestCageProbeUsernsCreatesNetns`, `TestCageProbeSeccompFilterLoads`,
`TestCageProbeCgroupDelegation`, `TestCageProbeSystemdRunScope`).

## Probe verdicts (design §2.1)

| Probe | Claim | Measured on this host | Verdict |
|---|---|---|---|
| P1 | unprivileged userns creatable | Child via cloneflags NEWUSER|NEWNET: new netns inode, uid 0 inside mapping | **OK** |
| P2 | Landlock ABI ≥ mandate needs | `PROBE_ABI=4`; handled READ_FILE\|WRITE_FILE\|EXECUTE accepted; allowed read OK, `/etc/hostname` read denied, wider re-stack still denied (irreversible) | **OK (ABI4)** |
| P3 | seccomp filter loads, no_new_privs settable | Raw BPF filter installed via SYS_SECCOMP; `getuid` denied with EPERM, other syscalls allowed | **OK** |
| P4 | cgroup v2 delegation writable rootless | `mkdir /sys/fs/cgroup/user.slice/user-1000.slice/agentid-probe-<pid>` → EACCES | **REFUSED here** → §8 ladder: refuse when mandate requires cgroup limits (CG-E104), else degrade loudly. systemd-run backend (P7) is the viable limits path on this host. |
| P5 | netns-in-userns, loopback DOWN | Child lo flags `0x8` (IFF_LOOPBACK, no IFF_UP); parent control `IFF_UP` set; netns inodes differ (4026531840 vs 4026532656) | **OK** |
| P6 | companion/gate version pin | N/A at spike: probe children are the test binary itself. Becomes real at S1 packaging (release digest pair, CG-E106) | **DEFERRED to S1** (recorded, not waived) |
| P7 | systemd-run scope backend | `systemd-run --user --scope -- /bin/true` exit 0 | **OK** |

Exit criterion (§12): "probes report ABI/delegation truth on this
host; wrong answers fail loudly in test" — **met**: P1/P2/P3/P5/P7
pass as falsifiers; P4 is a measured refusal with the design's
loud-degrade/refuse path attached; P6 deferred with owner.

## go-landlock (§11 OPEN CHECK — resolved)

Trial module (throwaway, `/tmp/opencode/lltrial2`):
`github.com/landlock-lsm/go-landlock v0.11.3`.

- **License: MIT** (`LICENSE` file, © Günther Noack) — OPEN CHECK
  closed; vendoring permitted with notice.
- **cgo: none required.** Package contains no `import "C"`.
  Builds and enforces with both `CGO_ENABLED=0` and `=1`
  (trial: `landlock.V1.BestEffort().Restrict()` deny-all →
  `RESTRICT=ok`, outside read denied, both modes). The cgo build
  tag only selects an internal threading-workaround file
  (`bug39_workaround.go` vs `bug39_noop.go`).
- **Deps:** `golang.org/x/sys v0.49.0` (already in this repo),
  `kernel.org/pub/linux/libs/security/libcap/psx v1.2.78`
  (new transitive; capability manipulation surface — S1 evaluates
  whether supervisor wants it linked).
- **Caveat:** trial used `BestEffort()`; cage supervisor must use
  strict ABI configuration (design: never silent degrade). The
  enforce falsifier of record remains our raw-syscall probe test;
  go-landlock adoption is for S1 supervisor ergonomics.
- **Decision:** adopt go-landlock in the supervisor binary
  (built `CGO_ENABLED=0`); core gate binary stays cgo-free
  without it. Raw-syscall fallback remains proven by the probe
  tests if the library's ABI handling ever disagrees with a
  probe result.

## Spike findings (empirical, cost real bugs)

1. **Direct `unshare(CLONE_NEWUSER)` from a multithreaded Go
   process returns EINVAL on this host** (measured). The
   supervisor-realistic path — fork via cloneflags
   (NEWUSER|NEWNET) with uid/gid mappings, as in §20.15 actor
   order step 1 — works. S1 must unshare only in its
   single-threaded pre-exec bootstrap child, never from a
   running Go runtime goroutine pool.
2. **Seccomp filter must LD the arch field before comparing**
   (A register starts zeroed). Omitting `LD ABS 4` makes every
   post-install syscall fail EPERM and kills the Go runtime
   (first probe revision segfaulted/trapped with empty output;
   standalone reproduction isolated the missing load). S1
   seccomp tables must include the arch-load shape and a
   falsifier that a benign syscall (e.g. `getpid`) still works
   after install.
3. **libseccomp runtime present, no dev headers/pkg-config** on
   this host — raw BPF via `SYS_SECCOMP` (proven above) avoids
   the cgo/libseccomp dependency entirely for the probe-shaped
   filters; seccomp user-notification stays an S8 candidate.

## bwrap oracle capture (§12 S0 scope item)

`bwrap --ro-bind / / --proc /proc --dev /dev --unshare-all
--die-with-parent -- /bin/sh -c '...'` → exit 0:
`BWRAP_OK`, fresh netns `net:[4026532664]`, 71-line mountinfo
inside, no agentid mounts. Oracle viable for S1's
`TestCageMountTableMatchesOracle` diff.

## S1 implications (carried into slice planning)

- Cgroup limits rootless: unavailable at user.slice on this
  host → S2 ladder must receipt CG-E104 degrade or use the P7
  systemd-run backend as R2 (proven working above).
- Landlock supervisor: strict config, ABI4 baseline confirmed;
  EXECUTE handling accepted by kernel at ABI4.
- pidns-collapse remains falsifier-gated at S6 (not probed in
  S0; design §2.4 unchanged).
- Perf: still TARGET-UNMEASURED (design ledger unchanged).
