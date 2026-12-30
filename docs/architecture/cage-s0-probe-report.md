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
| P1 | unprivileged userns+mountns creatable | Child via cloneflags NEWUSER+NEWNET+NEWNS: netns+mntns inodes differ from parent, uid 0 asserted inside mapping | **OK** |
| P2 | Landlock ABI ≥ mandate needs | `PROBE_ABI=4`; handled READ_FILE\|WRITE_FILE\|EXECUTE accepted; allowed read OK, `/etc/hostname` read denied, wider re-stack still denied (irreversible) | **OK (ABI4)** |
| P3 | seccomp filter loads, no_new_privs settable | Raw BPF filter installed via SYS_SECCOMP; `getuid` denied with EPERM, other syscalls allowed | **OK** |
| P4 | cgroup v2 delegation writable rootless | `mkdir /sys/fs/cgroup/user.slice/user-1000.slice/agentid-probe-<pid>` → EACCES | **REFUSED here** → §8 ladder: refuse when mandate requires cgroup limits (CG-E104), else degrade loudly. systemd-run backend (P7) is the viable limits path on this host. |
| P5 | netns-in-userns, loopback DOWN | Child lo flags `0x8` (IFF_LOOPBACK, no IFF_UP); parent control `IFF_UP` set; netns inodes differ (parent 4026531840; child inode varies per run) | **OK** |
| P6 | companion/gate version pin | Spike comparator falsifier built (`TestCageProbeVersionPair`): match / mismatch / absent→loud refuse (CG-E106, never silent ok); dev-host truth = absent (unconfigured). Production digest-pair wiring is S1 packaging | **SPIKE OK; production S1** |
| P7 | systemd-run scope backend | `systemd-run --user --scope -- /bin/true` exit 0 (launch probe only; R2 limits properties MemoryMax/TasksMax via `-p` UNPROBED — S2 entry condition) | **OK (launch)** |

Exit criterion (§12): "probes report ABI/delegation truth on this
host; wrong answers fail loudly in test" — **met**: P1/P2/P3/P5/P6/P7
pass as falsifiers; P4 is a measured refusal with the design's
loud-degrade/refuse path attached; schema frozen below (§20.10).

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
  probe result. Strict-config (non-BestEffort) enforce trial is
  an S1 entry condition — BestEffort semantics are banned in
  cage supervisor configuration (design: never silent degrade).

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

(Single-run observation 2026-12-31; reproducible via the command
below. Committing the capture as a test is S1's
`TestCageMountTableMatchesOracle`.)

`bwrap --ro-bind / / --proc /proc --dev /dev --unshare-all
--die-with-parent -- /bin/sh -c 'echo BWRAP_OK;
readlink /proc/self/ns/net; ls / | head -5;
wc -l /proc/self/mountinfo;
grep -c agentid /proc/self/mountinfo || true'` → exit 0:
`BWRAP_OK`, fresh netns `net:[4026532664]`, 71-line mountinfo
inside, no agentid mounts. Oracle viable for S1's
`TestCageMountTableMatchesOracle` diff.

## Schema freeze (§20.10 S0 delta, frozen 2026-12-31)

Canonical gate-socket schema for S1+ implementation. Changes
require errata in this appendix plus a `protocol_version`
negotiation bump; unknown fields refuse loudly (design §11:
never drop-and-continue). Channel *payloads* freeze at their
slice exits; envelope, transcript, and token below are frozen
now.

- **Transport:** one SOCK_STREAM unix socket per cage at
  `<cage-runtime-dir>/gate.sock` (mode 0700, supervisor-owned
  tmpdir) or the inherited-fd variant (§6.3); abstract sockets
  rejected. Same framing either way (universal contract).
- **Framing:** `[u32be payload_len][type byte][payload]`;
  `payload_len` includes the type byte, excludes the 4-byte
  header. Wire cap 16 MiB (`body_b64` cap 8 MiB). Oversize →
  client→gate: close + `CG-E201`; gate→upstream buffered
  response over cap: truncate at cap with `truncated:true`
  receipt flag (no continuation Phase 1). JSON control frames:
  type `0x01`, UTF-8 JSON (`stream_id` in payload where
  applicable). Stream frames: DATA `0x02` / FIN `0x03` /
  RST `0x04`, each carrying `u64be stream_id` immediately
  after the type byte, before payload.
- **Handshake (§3.1 canonical; §20.8 conformed by S3):**
  `client_hello{cage_id, mandate_digest, protocol_version,
  nonce_c}` → `gate_challenge{nonce_g}` →
  `client_proof = HMAC(K_client, cage_id‖nonce_c‖nonce_g‖
  mandate_digest)` →
  `gate_proof = Sign_gate(SHA256(nonce_g‖nonce_c‖cage_id‖
  mandate_digest))`. `K_client` is the ONLY handshake HKDF
  subkey (info=`cage-client`); no `cage-gate` subkey exists.
  Session keys: HKDF, IKM = `cage-client` subkey ‖ both nonces.
  `protocol_version` mismatch → `CG-E202` + close.
- **Request envelope:** `channel`, monotonic per-connection
  `req_id` (uint64); responses echo both. HTTP streams add
  `stream_id`. Agent-supplied principal/system fields ignored;
  identity comes from the handshake-bound cage record.
- **Exec token (canonical bytes):** fields `[cage_id, resolved
  binary path, argv0..argvN joined by \x00 as one field,
  canonical cwd, env-hash, timeout_ms (u64be), gate_access
  (1 byte), effect_class, expiry-unix-seconds (u64be), nonce]`,
  each encoded `u32be(len) ‖ bytes`, concatenated;
  `signature = gate-sign(canonical)`. env-hash = SHA256 over
  `k=v\x00` entries sorted by key of the exact exec-child env
  map. Nonce store: supervisor cage-lifetime seen-set,
  appended+fsynced to supervisor.log BEFORE spawn ack.
- **Channels:** `mcp.forward` (§3.2 pass-through to
  `HandleRPC`), `exec.*` (§3.3, token above), `http.connect/
  request/response_head` + DATA/FIN/RST (§3.4, §20.16 framing:
  HEAD/304 CL passthrough untouched; absent CL on HEAD/304
  synthesizes `content_length: 0`; interim 1xx (non-final)
  consumed internally, receipted `interim_1xx:N`, never
  forwarded; `trailers_dropped:N` in response_head,
  `x-agentid-truncated: 1`), credential exchange/DPoP
  (§20.11-N2 unified flow at gate).

## S1 implications (carried into slice planning)

- Cgroup limits rootless: unavailable at user.slice on this
  host → S2 ladder must receipt CG-E104 degrade or use the P7
  systemd-run backend as R2 (launch-probed above; limits
  properties MemoryMax/TasksMax unprobed — S2 entry condition).
- Landlock supervisor: strict config, ABI4 baseline confirmed;
  EXECUTE handling accepted by kernel at ABI4.
- pidns-collapse remains falsifier-gated at S6 (not probed in
  S0; design §2.4 unchanged).
- Schema above is frozen for S1; §20.8 transcript conformance
  to §3.1 is S3-owned. Strict-config go-landlock enforce trial
  is an S1 entry condition.
- Perf: still TARGET-UNMEASURED (design ledger unchanged).
