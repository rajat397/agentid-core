# v2 cage — exhaustive implementation design (process confinement + universal gate surface)

Status: **design, not built.** Date: 2026-12-31. Sources: `docs/vision/v2-cage-confinement.md`
(C1–C6, L0–L5, operator Decisions 2026-12-27, threat model, phasing), `docs/LIMITATIONS.md`
(top entries, F3 shadow at lines 329–333, receipt-scope lines 320–327), `README.md` lines
234–250 (shipped MCP-broker framing; cage labelled target there), skim of
`internal/agentid/mcp.go`, `broker.go`, `compile.go`, `steward.go` for reuse points (exact
file:line in §14), `scripts/check-claims.sh` R1–R9 vocabulary rules, and parent-verified
scout evidence cited inline as **(S1)** Linux primitives / **(S2)** precedents with grades
where load-bearing. Contract: `intent-work/design-agent/INVARIANTS.md` (66 invariants) and
`intent-work/agentid-page-revamp/DESIGN-PRACTICES.md`.

**Honesty labels used throughout (normative for implementers):**

- **SHIPPED** — exists in code today, verified against the files cited. Reuse only.
- **TARGET-NOT-SHIPPED** — every cage component in this doc. No cage behaviour is claimed today.
- **TARGET-UNMEASURED** — a number that is a goal, not a measurement. It carries no method until
  a named slice measures it on a named host.
- **OPEN CHECK** — a fact this design could not resolve from repo or scout sources; each carries
  a default taken (§15) so work does not stall on it.

Root answer, then mechanism. Root: an agent is an untrusted, prompt-injectable program; the
question is maximum harm if the model, the prompt, and every policy decision are wrong
(vision "Root problem"). The cage answers by removing excess capability by construction (empty
network namespace, scrubbed environment, jailed filesystem, deny-by-default seccomp/Landlock),
not by adding another checkpoint on one road. Falsifier for the whole design: any slice whose
escape falsifier passes while its task falsifier fails, or vice versa, is not done (C6);
a slice whose escape falsifier can be routed around via a second road (shell, direct socket,
abstract socket, inherited fd, `/proc`) falsifies §10's control for that road.

---

## 0. Context, constraint, customer experience

### 0.1 Where the ambiguity is (why this doc exists)

The shipped gate decides routed MCP calls well (README:234–250). What is ambiguous — and
therefore doc-worthy (invariant 14) — is everything about confining the *process*: namespace
creation order, pid-1 reaping, Landlock-vs-netns division of labour, how three different host
kinds (local CLI, CI job, embedded/IDE host) share one supervisor+gate-socket contract without
per-product adapters, and which existing gate code is reused byte-for-byte versus rewritten.
Kernel primitives are host-version-sensitive (S1: this host kernel 6.8 / Landlock ABI4), so
"which mechanism actually enforces X on this host" is a design question, not an implementation
detail.

### 0.2 Inherited constraints (not choices)

- Signed mandate + compiled profile is the authority input (SHIPPED: `compile.go:22` `Mandate`,
  `compile.go:249` `CompileMandate`). Cage config extends it; it does not replace it.
- Gate decisions, receipts, broker leases, taint, reputation, kill-switch already exist
  (SHIPPED, §14). Cage reuses their code paths; it does not re-decide policy in the supervisor.
- Receipts prove *authorization*, not downstream execution; `allowed_pending` is not
  `succeeded` (SHIPPED honesty, LIMITATIONS:323–326). Cage result receipts inherit that scope.
- Shadow mode is a trial: denied non-S2-01 calls can still reach downstream in shadow
  (SHIPPED, LIMITATIONS:329–333). Cage Phase 1 is **enforce-only**; there is no shadow cage
  that runs an unconfined agent and annotates it (ADR-CAGE-012). A shadow *gate* inside a
  real cage remains possible and is labelled as shadow wherever it appears.
- Linux Phase 1 only. macOS/Windows are later phases behind the same socket contract
  (operator decision 3). Two binaries, one release: Apache-2.0 core (README:295–299).

### 0.3 Customer experience (working backwards; invariant 18)

Exact segment: a team running a CLI coding/support agent (Claude Code, Codex, or a custom
agent) on a real developer machine or CI runner *today* — the unsandboxed case the vision
names as the beachhead — who needs the agent productive (edits files, runs an allowed build
command, calls an MCP tool, fetches an allowlisted regressions page) but physically unable to
read `~/.ssh`, use ambient cloud keys, or reach the cloud metadata endpoint even when
prompt-injected.

Getting started (TARGET shape, commands illustrative until S1–S3 land):

```bash
agentid cage run --config cage.json -- claude            # local CLI agent
agentid-cage-step ...                                    # CI step wrapper (§6.2)
# embedded: host spawns agentid-cage-supervisor subprocess, hands child fd 3 (§6.3)
```

Benefit in customer language: "run the agent you already use; its reach is smaller than its
mandate by construction, and every denied attempt that crosses the gate is a signed receipt
you can verify offline." What the customer does *not* get in Phase 1: a claim about kernel
denials the supervisor cannot observe (§7), UDP/QUIC egress (§15), or a macOS/Windows cage.

Hard FAQ answers baked into the design: *What if Landlock ABI is older than the mandate
needs?* Refuse to start, named error, never run unconfined (§2, §9). *What if the agent
needs a command not on the allowlist?* Denied + receipted; widening the mandate is the
steward path (§14), never an in-cage escalation (S2 Codex lesson: approval reviewer never
expands the sandbox; cage deletes the escalate-outside road entirely). *What if the gate
dies mid-run?* Agent loses its only outward channel and the supervisor kills the tree (§2.4).

---

## 1. Architecture overview

### 1.1 Trust boundary in one picture

```
 HOST (operatoruid)                                   TRUST BOUNDARY
 ┌──────────────────────────────────────────────────────────────────────────┐
 │                                                                          │
 │  agentid cage run (core binary, cgo-free, thin launcher, TARGET)         │
 │        │  locates+pins companion supervisor binary (same release digest) │
 │        ▼                                                                 │
 │  agentid-cage-supervisor (separate binary, cgo allowed, TARGET)          │
 │    probes · builds namespaces/mounts · pid1 reaper monitor · tree kill   │
 │    holds no broker/signing (token) keys; holds cage HMAC subkeys as TCB (§20.14) │
 │        │  internal control socketpair (not agent-visible, §3.5)           │
 │        ▼                                                                 │
 │  agentid gate process (existing core binary mode, cgo-free, SHIPPED code │
 │    paths + TARGET cage-gate listener)                                    │
 │    MCPWrapper.HandleRPC (mcp.go:786, SHIPPED) · LeaseBroker (broker.go:20,│
 │    SHIPPED) · receipts · taint · reputation · kill-switch                │
 │        │                                                                 │
 │        └──────────── gate socket (bind-mounted fs unix socket) ──┐       │
 │                                                                  ▼       │
 │   CAGE (user+mount+pid+ipc+uts+net+cgroup ns, Landlock, seccomp)│       │
 │   ┌──────────────────────────────────────────────────────────────┴───┐   │
 │   │ agent process tree (pid1 = shim)              stdio ── operator  │   │
 │   │  - scrubbed env, placeholder credentials only (never raw)       │   │
 │   │  - ro system root · rw workspace · masked credential paths       │   │
 │   │  - empty netns: no route, no DNS, lo up (shim listener; netns-wide residual §20.14) │
 │   │  - only outward road: gate socket channels (§3)                  │   │
 │   └──────────────────────────────────────────────────────────────────┘   │
 └──────────────────────────────────────────────────────────────────────────┘
```

Components, single purpose each (invariant 12/32): supervisor *confines*, gate *decides and
brokers*, agent *works*. The supervisor never decides policy and never sees a broker
secret or token key (it holds cage HMAC subkeys as TCB, §20.14); the gate
never creates a namespace. That split is what bounds supervisor compromise (§10) and keeps the
core gate binary cgo-free (§11).

### 1.2 Why three processes, not one

One process that both confines and holds broker secrets would put raw credentials one syscall
away from the confinement setup code — and would force cgo (libseccomp) into the gate binary.
Three processes cost a companion binary and an internal control channel; they buy: broker-secret-free
supervisor (holds cage HMAC subkeys as TCB), cgo-free gate (existing release/packaging path preserved), and a gate that can be
started, configured, and regression-tested exactly as today (`LoadMCPWrapper`, `mcp.go:2074`).
Rejected alternative and its price are in ADR-CAGE-002.

### 1.3 Layer model landing (vision L0–L5)

| Layer | Mechanism | Status after cage |
|---|---|---|
| L0 Identity/authority | Signed mandates, delegation chain, budgets, expiry | SHIPPED (`compile.go`), cage extends mandate with a `cage` section (§3.6) |
| L1 Decision | Deterministic per-call checks at MCP boundary | SHIPPED (`handleRPC`, `mcp.go:811`); cage adds exec/http/credential decision surfaces (§3) |
| L2 Credential mediation | Brokered bound/exchanged leases; agent never holds raw secret *for routed tools* | SHIPPED for routed MCP (`resolveCredential`, `mcp.go:3366`); cage widens to egress injection (§5) |
| L3 Process confinement | Supervisor, namespaces, Landlock, seccomp, scrubbed env | **TARGET-NOT-SHIPPED** (§2, §4) |
| L4 Universal effect surfaces | Exec service, HTTP egress, FS policy — gated channels + EXECUTE-bounded direct exec (§20.1) | **TARGET-NOT-SHIPPED** (§3.2–3.4, §20.1) |
| L5 Evidence | Receipts for allowed and denied effects incl. cage denials | SHIPPED for gate; cage denials **partial Phase 1** (§7, honest limit vs vision C4) |

Effect-surface matrix (vision) landing: MCP unchanged (shim-wired, §6.4 honesty); shell exec via exec service, direct exec EXECUTE-bounded (§20.1); direct API/SDK calls only via egress proxy + injection; HTTP fetch via proxy;
FS writes workspace-only; credential files/env absent; metadata endpoint unreachable in empty
netns; children inherit cage and die with it.

---

## 2. Supervisor lifecycle

### 2.1 Startup probes — fail closed, named errors, before any namespace exists

The supervisor probes the actual host it is on (S1: primitives are host-verified, not assumed
portable). Every probe failure is a refusal to start with a `CG-Exxx` code (§9); there is no
"run unconfined with a warning" mode anywhere in this design.

| # | Probe | Pass condition (Phase 1) | Failure |
|---|---|---|---|
| P1 | unprivileged user namespaces | throwaway userns+mountns child can be created and exited | `CG-E101 userns_unavailable` — refuse. Never fall back to running unconfined (S1). |
| P2 | Landlock ABI + required FS rights | `landlock_create_ruleset` reports ABI ≥ 1 and the mandate's required rights subset is in `handled_access_fs` | `CG-E102 landlock_abi_unsupported` — refuse when mandate-critical rules unavailable (S1, landrun precedent: never silent BestEffort degrade). |
| P3 | seccomp filter load (test filter in probe child) | filter installs, `no_new_privs` settable, arch matches host | `CG-E103 seccomp_unavailable` — refuse. |
| P4 | cgroup v2 delegation writability | `memory.max`/`pids.max` writable in the delegated subtree, or mandate does not require them | `CG-E104 cgroup_not_delegated` — refuse if mandate requires limits; else degrade loudly per §8 ladder. CPU controller NOT delegated on this host (S1) — CPU-by-cgroup is dead rootless here. |
| P5 | netns-in-userns | child netns creatable, loopback starts DOWN (S1 host behaviour) | `CG-E105 netns_unavailable` — refuse. |
| P6 | companion/gate version pin | supervisor and gate binaries carry the same release digest pair (§11) | `CG-E106 version_mismatch` — refuse. |
| P7 | systemd-run scope backend (optional R2) | `systemd-run --user --scope -- /bin/true` succeeds | optional backend unavailable — degrade to R1/R3 ladder loudly, never silently |

Probe results are receipts too (kind `cage.start`, §7): host kernel, Landlock ABI number,
delegation ladder rung chosen — shape only, no host secrets. An auditor can therefore tell
"refused because ABI too old" from "never probed".

### 2.2 Confinement setup order (inside the pre-exec child, before `execve` of the agent)

> Step order superseded by the §20.15 actor table — follow §20.15.

Order is load-bearing. Each step's placement is the mechanism; skipping the "why" produces
confidently wrong implementations.

```
 supervisor (outside)                pre-exec child (inside new namespaces)
 ──────────────────                ─────────────────────────────────────────
 1. fork; child: unshare(USER|MOUNT|PID|IPC|UTS|NET|CGROUP)   (S1 ns set)
    map uid/gid (single host uid → inside uid 1000; §10 ptrace row)
 2. cgroup first: move self into delegated subtree; write
    memory.max/pids.max where writable (§8) — before any mount work
    that must remain reachable post-pivot (§20.14 actor order)
 3. pivot/mount setup (§4): root make-rprivate, ro root binds,
    workspace rw bind, masked overmounts, minimal /dev, tmpfs /tmp,
    gate-socket dir bind (socket file itself created by gate, §3.1);
    fresh /proc only AFTER pidns creation (step 4b) so it shows
    cage pids only
 4. netns: no addresses added; loopback brought UP for the shim
    listener (§20.11; S1: fresh netns lo starts DOWN)
 4b. pidns: fork shim as init, remount /proc inside pidns
 5. Landlock: build ruleset, restrict_self()        (S1: irreversible)
 6. seccomp: install classic filter, no_new_privs    (S1: nr/args only)
 7. scrub env (§5.1), close inherited fds (§10), set cwd=jail,
    signal mask reset
 8. execve(pid1 shim) — agent is forked by the shim after readiness (§20.14), never exec'd directly
 ──────────────────                ─────────────────────────────────────────
 supervisor (outside, continued): monitor pid1; forward stdio;
 reap nothing inside pidns (pid1's job, §2.3); on any exit path
 kill whole tree (§2.4)
```

Whys, step by step:

- **Userns first** (S1): netns requires userns-first on this host; also gives the child
  CAP_SYS_ADMIN *over its own new namespaces only*, which is exactly the privilege mount
  setup needs and no more.
- **Mounts before Landlock, Landlock before opening agent files** (S1): Landlock
  `restrict_self` is irreversible and applies to everything the process later opens;
  pre-restrict fds stay unrestricted, so the supervisor completes all mount/bind/open setup
  *before* restricting, then restricts, then execs. Opening the agent binary lazily through
  a still-unrestricted fd after restriction would silently punch a hole; the sequence above
  makes that ordering structural, not remembered.
- **PID namespace needs a reaper inside** (S1, bwrap pattern): kernel makes the first process
  in a pidns init; orphaned in-cage grandchildren reparent to it. If pid1 is the agent and the
  agent does not reap, zombies accumulate until `pids.max`. Phase 1: supervisor inserts a
  tiny pid1 shim (part of the supervisor binary re-exec, §11) when the agent is not itself a
  reaper — shim forks the agent as its child, `waitid(-1, WNOWAIT)` loop, forwards the agent's
  exit status, and on supervisor signal kills its subtree. When the agent *is* pid1-capable
  (Phase 1: shim is always pid1 — `--agent-is-pid1` mode deleted, §20.11-N9).
- **`/proc` remount or host PIDs leak** (S1): a fresh procfs mounted for the new pidns shows
  only in-cage PIDs. Mounted by the supervisor bootstrap child after
  pidns entry (§20.15 actor order step 5), `hidepid=2` (§4).
- **Netns deny-all by construction** (S1): an empty netns has no route to
  169.254.169.254, so metadata exfiltration is absent, not filtered. Landlock NET is
  port-only with no IP/CIDR (S1) and is **dead as a metadata defence** — netns is the control;
  Landlock NET rules are not relied on anywhere in this design. Abstract unix sockets are
  netns-scoped (S1), so the gate socket is a bind-mounted *filesystem* socket, never abstract.
- **Seccomp last-but-one** (S1): classic filter sees syscall number + scalar args only — no
  path filtering, ever. It is a syscall-surface limiter (`ptrace`, `mount`, `unshare`,
  `bpf`, `io_uring_setup`, `clone3`… §10), never a filesystem policy. Filesystem policy is
  mounts + Landlock. Conflating the two is the classic seccomp misuse; the phase split in
  S8 (§12) keeps user-notification (which *can* see paths, with TOCTOU care) out of Phase 1.

### 2.3 Process-tree and pid1 semantics

- In-cage: pid1 (shim; the agent is never pid1) is parent of all in-cage processes by pidns construction.
- Supervisor (outside) holds the pidns init's host-namespace PID. It does **not** reap
  in-cage zombies (it cannot see them as its children); pid1 does. `pids.max` bounds the tree.
- Stdio: supervisor pipes agent stdio to operator terminal/file per CLI flags; shim forwards
  unchanged. Exec-service children (§3.3) are *not* in the agent's pidns tree — they are
  supervisor-spawned sub-cages, so an exec'd `sleep 9999` cannot become an agent daemon.

### 2.4 Supervisor death semantics

The agent dies with the cage. Mechanism, in order of reliance:

1. **Primary:** supervisor is pidns-init parent outside; on exit (any path) it sends
   `SIGKILL` to the pidns init host-PID *process group*, then waits for the pidns to empty
   (kernel SIGKILLs remaining pidns members when init dies — a pidns invariant, S6-falsifier-gated, not assumed; §20.9).
2. **Backstop:** in-cage processes also die when their cgroup is removed/`memory.max` hit
   only if cgroup backend is delegated; not relied on alone.
3. **Gate side:** gate observes gate-socket EOF per cage session, marks the cage session
   closed, revokes any outstanding session leases for that cage (broker `RevokeSystem`,
   `broker.go:639`), and receipts `cage.session_end` with cause = observed EOF.
4. Supervisor `SIGKILL` by operator/host OOM: pidns invariant (1) still applies — init death
   collapses the namespace. Falsifier `TestCageSupervisorKill9CollapsesTree` (§12 S6) must
   prove this on this host before S6 exits; if it does not hold, S6 does not ship and the
   design falls back to a watchdog-pipe death fd (PR_SET_PDEATHSIG on pid1 shim) added as an
   ADR supersession note. Stated now so the slice cannot silently redefine "dies with".

### 2.5 Startup failure atomicity

Any step in §2.1–2.2 failing aborts the launch: child exits before `execve`, supervisor
reaps the pre-exec child, no agent process ever runs. There is no partial cage. The operator
sees the `CG-Exxx` code on stderr and a supervisor-attested `cage.start` log entry
(§7/§20.11-N5 — unsigned at occurrence, anchored on gate contact) — fail closed
(invariant 7), with the failure *named* (S1: unavailable userns → named error; never
unconfined).

---

## 3. Gate socket protocol

### 3.1 Transport, peer authentication, framing

- **Transport:** one filesystem SOCK_STREAM unix socket per cage at
  `<cage-runtime-dir>/gate.sock`, created by the gate process in a supervisor-owned tmpdir
  (mode 0700), bind-mounted read-write into the cage at `/run/agentid/gate.sock` (§4).
  Abstract sockets rejected (netns-scoped, S1; also invisible to mount masking). Inherited-fd
  variant (§6.3 embedded) uses the same framing over the inherited stream fd; the transport
  constructor differs, the protocol does not — that is the universal-surface contract.
- **Peer auth, two layers.**
  1. *Kernel:* `SO_PEERCRED` captured **at accept time** reports the connecting
     process's pid/uid **in the listener's (gate's) pid namespace** — i.e. host pids,
     not cage-relative (v2.0 text reversed this; corrected in §20.11). The gate records
     the snapshot on the connection; no ancestry walk is performed (pid-reuse races).
     Host processes outside the cage cannot mount the socket path (mode 0700 tmpdir +
     mount only inside), so the kernel check is defence in depth, not the only wall.
  2. *Handshake transcript (normative):* `client_hello{cage_id, mandate_digest,
     protocol_version, nonce_c}` → `gate_challenge{nonce_g}` →
     `client_proof = HMAC(K_client, cage_id‖nonce_c‖nonce_g‖mandate_digest)` →
     `gate_proof = Sign_gate(SHA256(nonce_g‖nonce_c‖cage_id‖mandate_digest))` →
     session established under HKDF-derived per-connection keys (IKM = `cage-client`
     subkey ‖ both nonces). `K_client` is the only handshake HKDF subkey
     (info=`cage-client`); there is **no `cage-gate` subkey** — gate authentication
     is its asymmetric signature above, verifiable by any shim holding only the
     pinned public key, so the transcript is satisfiable as specified. Master key: generated by the **supervisor** in its own memory, derived into HKDF
     subkeys, and **never forwarded** (retained supervisor-side for cage lifetime for
     shim-respawn re-derivation, zeroized at cage end, §20.14): gate receives only its
     subkeys over the control socketpair; shim processes receive only `cage-client`
     via sealed memfd read once at start (closed before spawning the agent; the agent
     never holds key material) — **never via env, never via a file in the workspace**. Purpose: an in-cage process that finds the socket path can still talk
     to the gate (it is the legitimate client), but cannot impersonate a *different*
     cage or a host process, and a second cage cannot cross wires. Agent-supplied
     principal/system fields in later frames are **ignored**; identity comes from the
     handshake-bound cage record. (Confused-deputy control, §10.)
- **Framing/versioning:** 4-byte big-endian length prefix + UTF-8 JSON payload (same
  `map[string]any` shape the MCP gate already speaks, so `mcp.forward` is a pass-through,
  §3.2). Max frame TARGET 16 MiB wire (labelled target; `body_b64` cap 8 MiB fits with base64
  expansion, §20.14); length prefix counts payload incl. type byte (§20.14); oversize →
  connection-close + `CG-E201` receipt (client→gate frames); gate→upstream buffered
  responses over cap truncate with receipt flag (§20.14).
  `hello` negotiates `protocol_version`; mismatch → `CG-E202 version_mismatch`, close.
  Requests carry `channel`, monotonic per-connection `req_id` (uint64), responses echo both;
  streams (§3.4 CONNECT) add `stream_id`. All four channels multiplex on the one socket —
  one road, per vision C3.

### 3.2 Channel `mcp.forward` — reuse, do not reimplement

Payload: the JSON-RPC request object exactly as `HandleRPC` accepts it
(`internal/agentid/mcp.go:786`, public wrapper entry that takes `reloadMu`; private
`handleRPC` at `mcp.go:811` must not be called re-entrantly — its own comment at
`mcp.go:807–810` warns the proxy/hook entrypoints hold the lock across config reads; the
cage-gate listener calls **`HandleRPC`** (`mcp.go:786`) from its socket goroutine).

Gate-side handling per forward, all SHIPPED code: overload shed (`shedOverload`,
`mcp.go:793`, OP-E002 receipted denial) → reputation pre-policy (`ReputationDenied`,
`reputation.go:202`, called at `mcp.go:895`) → kill-switch (`KillSwitches.Check`,
`lifecycle.go:379`, called `mcp.go:927`) → decision (`handleRPC` body) → credential
resolution at the gate (`resolveCredential`, `mcp.go:3366`, broker-backed `SecretForBinding`,
`broker.go:567`; sender-bound kinds refuse plain `SecretFor`, `broker.go:527`) → downstream
call made **by the gate** (`callDownstream`, `mcp.go:1600`) → result receipt
(`appendDownstreamResult`, `mcp.go:3464`) or denial receipt (`appendDenialReceipt`,
`mcp.go:3602`). The cage adds only: envelope unwrapping (`{channel:"mcp.forward", rpc:{…}}`),
identity binding from handshake (§3.1), and response re-wrapping with `receipt_id` surfaced.
Determinism (C6/invariant 25): same mandate + same RPC → same verdict, cage layer included;
falsifier `TestCageMCPForwardVerdictParity` compares cage-forwarded verdicts against direct
`HandleRPC` verdicts over the shipped truth-table vectors.

Honesty scope (load-bearing): `mcp.forward` covers clients wired to the gate socket — the
cage MCP shim (§6.4) and embedded hosts. An MCP server the agent spawns *inside* the cage
runs confined (no creds, no net, jailed FS) but its calls are not individually receipted
unless the agent's MCP client is shim-configured. That residual is labelled in §10/§14,
never papered over with a C3 absolute.

### 3.3 Channel `exec.request` — gated shell, allowlist-only (operator decision 1)

Topology (why two processes touch one request): **gate decides, supervisor executes.** The
agent's request reaches the gate socket; the gate runs policy, receipts the decision, and —
only on allow — asks the supervisor over the internal control channel (§3.5) to spawn a
sub-cage exec child. The agent never talks to the supervisor. This keeps one decision code
path (mandate/profile/taint/kill-switch/reputation) and keeps namespace creation in the
process that owns it.

Request shape (TARGET): `{channel:"exec.request", req_id, argv:[…], cwd:"<workspace-relative>",
env_add:{NAME:value}, timeout_s, max_output_bytes}`. Rules, each a falsifier row in §13:

1. **Argv array only, never a shell string.** A `command` string field, or any argv token
   that is a shell operator (`;`, `&&`, `||`, `|`, `>`, `>>`, `<`, backtick,
   `$(`, `${`, `` ` ``, newline) → reject `CG-E301 compound_rejected`. No shell is ever
   invoked; execution is `execve` of the resolved binary. An agent that wants shell
   behaviour composes argv itself and gets exactly the tokens it sent judged.
2. **Binary allowlist (mandate `cage.exec.allowlist[]`).** Entry: absolute in-cage path
   (`binary`), resolved by the supervisor against the read-only root with the fixed in-cage
   `PATH` — agent env `PATH` is ignored for resolution. No match → `CG-E302 not_allowlisted`.
3. **Argv-prefix rules, most-restrictive-wins** (S2 Codex execpolicy pattern, adopted):
   each entry may carry `argv_prefix:[…]` exact-token prefixes. All matching entries are
   collected; the **longest matching prefix wins** among allows; on tie, deny beats allow; a
   `deny_argv` exact/prefix list beats any allow; and any matching
   `gate_access:false` wins globally (§20.14/§20.15). Prefix match is whole-token string
   equality (a rule `["git","status"]` does not match `["git","statusx"]`; flag values with
   `=` compare as whole tokens). No glob in Phase 1 (globs are where prefix policies rot).
4. **Dangerous-flag deny rules per binary** (mandate templates, TARGET): e.g. `git` rules
   deny `--upload-pack=`, `-c` config injection shapes are *not* denied wholesale (legit
   `git -c` exists) but a deny-entry `["git","-c","core.sshCommand=…"]` class is expressible
   via `deny_argv_prefix`. The mechanism is exact-token; the template content is operator
   policy, versioned with the mandate.
5. **cwd jail:** `cwd` must resolve under the workspace bind; supervisor opens the workspace
   dirfd once and uses `openat`/`fchdir` relative to it — `..` escapes and absolute cwds
   outside the jail → `CG-E304 cwd_outside_jail` (kernel-enforced by Landlock rw scope too,
   §4; defence in depth, §10 symlink row).
6. **Env scrub for the child:** §5.1 construction, plus only `env_add` names in the entry's
   `env_allow` list; anything else dropped (receipted as shape: names only).
7. **Taint joins before and after** (SHIPPED tracker, TARGET wiring): before execution, the
   gate applies the same principal-taint checks as MCP outward effects (`observeTaint`
   `taint.go:41` / TN-E001·E002 logic at `mcp.go:1114–1123` via `ProvenanceTracker`,
   `provenance.go:32`) — a principal already tainted untrusted is denied exec entries whose
   effect class is outward. After execution, stdout/stderr *shape* (byte counts, exit code —
   never content into receipts, invariant 40) joins provenance as `untrusted` for the
   principal, exactly as an untrusted read does today. Output content returns to the agent
   over the gate socket; the receipt records that it was returned, not what it said.
8. **Timeouts/caps:** per-entry `timeout_s` (mandate-capped, hard ceiling TARGET 600 s),
   `max_output_bytes` (default TARGET 1 MiB, excess truncated *and receipted as truncated*,
   never silently). Timeout → supervisor SIGTERM→SIGKILL ladder on the sub-cage tree only.
9. **Sub-cage, no gate socket:** exec children get the same FS jail + Landlock (stricter:
   rw scope = same workspace) + seccomp + empty netns, but **no gate socket** by
   default — an exec'd process receives the gate socket only as a supervisor-passed
   inherited fd when the mandate entry explicitly grants `gate_access:true`
   (default false; mechanism §20.15/§20.16, not socket-path access). This kills the "exec `curl` to the gate socket with a
   forged frame" road; the remaining road is the agent's own socket, already authenticated.

### 3.4 Channel `http.*` — egress proxy + injection (no acquire channel)

`http.request` (buffered, Phase 1): `{scheme, host, port, method, path, headers, body_b64}`
with caps (body TARGET ≤ 8 MiB). `http.connect` (streaming tunnel):
`{channel:"http.connect", host, port}` → gate replies `stream_open{stream_id}` or a denial;
then length-prefixed byte frames both ways until EOF. Both paths share one gate-side pipeline:

1. **Exact-host mandate allowlist.** Mandate `cage.egress.allow[]` entries are
   `{scheme, host, port}` exact triples (S2 CVE-2026-54316 lesson: bare-domain allowlist is
   an exfil channel; no suffix/wildcard matching in Phase 1). Host must match byte-for-byte
   after IDNA/punycode normalization by the gate, never by the agent.
2. **DNS resolution AT THE GATE** (S2 shape; §10 rebinding row): agent never resolves — the
   empty netns has no DNS path at all (§15). Gate resolves, then **blocks private/link-local/
   metadata answers by default**: 169.254.0.0/16 (metadata), 10/8, 172.16/12, 192.168/16,
   100.64/10, fc00::/7, fe80::/10, ::1, 0.0.0.0/8, multicast, unspecified. An allowlisted name
   resolving into a blocked range denies (`CG-E401 resolved_private`) unless the mandate entry
   explicitly sets `allow_private:true` for that exact host (loopback dev services). The gate
   connects to the **pinned resolved IP** with SNI/Host/cert-name = original hostname, so a
   rebind between check and connect has nothing to rebind (§10).
3. **Reputation check** (SHIPPED component, new surface): `ReputationDenied`
   (`reputation.go:202`) over the URL/host candidates pre-policy, same as MCP arguments
   (`mcp.go:895`). Listed host ⇒ receipted `reputation_denied` before any DNS.
4. **Injection (only here).** If the request carries a placeholder header value (§5.2), the
   gate matches `(scheme, host, header-name, placeholder-digest)` against the mandate inject
   map; on exact match it substitutes the broker-resolved credential **at the gate** and
   sends upstream itself. TLS is terminated at the gate **only** for `injectHosts`
   (S2 Claude-credentials-mask / Cursor / OpenAI-vault pattern); for plain allowlisted hosts
   without injection, `http.connect` is a blind TCP tunnel — gate sees destination + byte
   counts, not content (labelled; bearer-only APIs therefore force the inject path, §5.2).
5. **Receipt per connection** (shape only): host, pinned-IP class (public/private-allowed),
   scheme, status/byte counts, injection yes/no (never the credential, never body content).

> **SUPERSEDED by §20.11-N2 (v2.1):** the permit/`credential.acquire`
> flow below is deleted. Normative flow is placeholder substitution
> in step 4 only; DPoP proofs are signed by the gate per-request
> during forwarding. Text retained as history — do not implement.

Normative credential flow (the deleted acquire/permit design above
is history, not spec): placeholder substitution at the egress proxy
only — per-request gate-side exchange/DPoP signing (gate-held keys,
`broker.go:63` kinds), agent receives no token, no permit, no key.
MCP-routed calls keep the existing downstream-side presentation
(`resolveCredential` `mcp.go:3366`).

### 3.5 Internal supervisor↔gate control channel

Socketpair established by the supervisor when it spawns the gate subprocess (inherited fds,
never a path inside the cage). Carries: cage manifest (mandate digest, jail layout, limits
ladder rung), `exec.spawn`/`exec.result` (decision token = gate-signed envelope digest —
supervisor verifies the gate signature + full token binding (§20.14 token encoding), executes, returns exit/bytes; supervisor cannot mint
decisions, gate cannot create namespaces), `cage.shutdown`, probe results. Framing mirrors
§3.1. If this channel dies, supervisor kills the cage (§2.4 cause=control_eof) and gate
receives agent-socket EOF independently — two observations, one conclusion, both receipted.

### 3.6 Mandate extension sketch (TARGET, trade-off-level only)

New optional `cage` section on the mandate compiled by `CompileMandate` (`compile.go:249`):

```jsonc
"cage": {                                    // TARGET additive section; absent = no cage
  "workspace": {"host_path": "...", "writable": true},
  "exec":   {"allowlist": [{"binary":"/usr/bin/git","argv_prefix":["git","status"],
                             "deny_argv_prefix":[…], "timeout_s":30, "effect_class":"write",
                             "gate_access":false, "interpreter":false}]},
  // deny_argv_prefix entries are strings (e.g. "rm -rf") or objects
  // {"prefix":["rm","-rf"],"effect_class":"delete"}; string entries fall back
  // to the allow winner's effect_class, else "exec" (§20.14);
  // effect_class closed set = mandate effects (read|write|spend|deploy|delete|export|privilege)
  "egress": {"allow": [{"scheme":"https","host":"api.example.com","port":443,
                         "inject":{"header":"Authorization","placeholder_env":"EXAMPLE_TOKEN"}}],
             "allow_private_hosts": []},
  "env":    {"allow": ["CI", "LANG"]},
  "ci_oidc": {"audience": "sts.example", "issuer": "https://token.actions"},
  "limits": {"memory_max_bytes": 1073741824, "pids_max": 512, "require_limits": true, "limits_waiver": "", // empty = no waiver; non-empty = receipted waiver
             "max_session_seconds": 1800, "workspace_max_bytes": 10737418240, "tmp_max_bytes": 268435456},
  // network: no knob — loopback always up for the shim (§20.11-N3/N9)
}
```

Schema discipline: additive optional section, strict-decode at the same trust boundaries as
today's mandate parsing (`rejectUnknownV1MandateKeys`, `compile.go:1438`, pattern), digest
bound via `canonicalMandateDigest` (`compile.go:1697`) so widening cage rights is a signed
mandate widening — two signatures on predecessor-supplied compile, as today. Uncompilable or
unknown cage keys refuse loudly (never drop-and-continue). Full field list is an S0 exit deliverable
against this sketch, not pasted here at rot-prone completeness (invariant: sketch APIs at
trade-off relevance).

---

## 4. Filesystem jail

**Ro root strategy (S1 pitfall, adopted):** minimal-bind mounts fail with ENOENT (loader,
`/usr/lib` completeness — S1 host-verified bwrap behaviour). Phase 1 therefore bind-mounts the
host root `/` read-only, recursively, then **overmounts masks** on top. Completeness is the
safe default; masking is the policy. The bwrap comparison oracle in S0/S1 (§11, §12) exists
precisely to diff our mount table against a known-good one.

| Path in cage | Mount | Rule |
|---|---|---|
| `/` (system dirs) | host `/` bind, read-only | Landlock read+execute for listed system dirs; no write rule anywhere except workspace/`/tmp` |
| workspace (operator-chosen host dir) | bind rw | the *only* persistent rw surface; Landlock rw scope = this path only |
| `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json`, `~/.config/gh`, `~/.netrc`, `/etc/shadow`, `/etc/gshadow`, host `~/.git-credentials` | tmpfs empty dir/file overmounts + Landlock deny | credential files absent (C2), not merely unreadable-by-policy |
| `$HOME` | empty tmpfs (`/home/cage`), mode 0700 | agent-writable scratch home; nothing persists across runs unless in workspace |
| `/proc` | fresh procfs for the pidns, `hidepid=2` | only in-cage PIDs visible (S1); supervisor/gate PIDs absent |
| `/dev` | tmpfs, nodes: null, zero, full, random, urandom, tty, ptmx→fresh devpts (gid=0, ptmxmode=0666, §20.11) (no input, no kvm, no fuse) | device surface closed by absence |
| `/run/agentid/` | tmpdir with only `gate.sock` bind | the one outward path; no D-Bus/systemd user sockets (masked/absent) |
| `/run/agentid/cage-ca.pem` | bind ro (gate-generated per cage, §20.15) | MITM trust anchor for injectHosts only; env-builder appends `SSL_CERT_FILE` path after deny filtering (§20.14) |
| `/tmp` | tmpfs, TARGET 256 MiB cap, `nosuid,nodev,noexec` unless mandate exec needs it | scratch dies with cage |
| `/etc/resolv.conf` | masked file containing nothing useful | no in-cage DNS exists (§15); resolvers fail closed locally |

Landlock FS rule shape (S1 `go-landlock` adoption): allow read/execute on system dirs,
read-write only under workspace + `/tmp` + `$HOME` tmpfs, deny handled-access elsewhere.
Workspace `noexec` is **mandate-default false→true decision**: default `noexec` on workspace
bind (agent builds via exec service which execs from ro root); mandate may set
`workspace_exec:true` for build-artifact workflows — receipted at start, labelled weaker;
EXECUTE allowlist still governs which binaries may run (§20.1/§20.11).
Symlink behaviour: Landlock evaluates the *resolved* path at open time, so a workspace symlink
to `/etc/shadow` resolves outside every rw/read rule and also hits the mask overmount —
falsifier `TestCageWorkspaceSymlinkEscapeDenied` (§13). Host-side symlink races (host user
swapping workspace entries mid-run) are outside the agent threat model and labelled as such;
in-cage races are kernel-evaluated per-open.

---

## 5. Credential mediation (C2)

### 5.1 Env scrub — deny-by-default construction

Scrub is a pure function `buildAgentEnv(hostEnv, mandate.cage.env) → []string` (TARGET, S2),
deterministic and receipted by *names only*:

1. Start from empty. Add fixed safe set: `PATH` (fixed in-cage value), `HOME=/home/cage`,
   `USER=cage`, `LANG=C.UTF-8`, `TERM` only if operator sets it.
2. Add operator env names listed in `cage.env.allow` **minus** the always-deny set:
   `AWS_*`, `*_TOKEN`, `*_SECRET`, `*_API_KEY`, `TOKEN`, `SECRET`, `API_KEY`,
   `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`, `LD_DEBUG`, `DYLD_*`, `PYTHONSTARTUP`,
   `PYTHONPATH`, `NODE_OPTIONS`, `BASH_ENV`, `GIT_SSH_COMMAND`, `GIT_CONFIG_*`,
   `SSL_CERT_FILE`, `SSL_CERT_DIR`, `*DATABASE_URL*`, `PYTHONHOME`, `ENV`, `ZDOTDIR`, `GIT_SSH`, `GIT_CONFIG`,
   `GIT_DIR`, `GIT_WORK_TREE`, `*_PASSWD`, `*_APIKEY`, `GOOGLE_*`, `KUBERNETES_*`,
   `*_SID_TOKEN_REQUEST*`, `*_REDIS_URL`, `REDIS_URL`, `*_REDIS_PASSWORD*`, `REDIS_PASSWORD`, `*REDIS_USER*`, `GH_TOKEN`, `GITHUB_TOKEN`,
   `NODE_AUTH_TOKEN`, `SSH_AUTH_SOCK`, `KUBECONFIG`, `DOCKER_CONFIG` (replaced by masked
   path, not copied), `ACTIONS_ID_TOKEN_REQUEST_URL`, `ACTIONS_ID_TOKEN_REQUEST_TOKEN`,
   `AZURE_*`, `GOOGLE_APPLICATION_CREDENTIALS`, and any name matching the deny patterns —
   deny wins even if allowlisted (receipted `env.deny_overlap` shape count).
3. Add placeholder vars from the inject map (§5.2): the *placeholder value*, never a secret.

Residual gap, labelled (vision threat model): secrets the agent legitimately keeps *inside
its workspace* (committed `.env` in the repo) are workspace data — the taint domain, not the
scrub's domain. Mitigation is taint + egress allowlist (SHIPPED tracker + §3.4), and the
design does not claim otherwise. Steward/doctor tooling is the operator's path to finding
such files; cage does not scan workspace content (shape-over-content, invariant 40).

### 5.2 Placeholder credentials and gate-side injection

Per mandate inject entry (§3.6): supervisor writes one placeholder per (host, header) into
the agent's env/config at launch — an inert random string recorded at the gate by digest.
SDK/library calls inside the cage send the placeholder upstream *through the gate socket*;
gate matches `(scheme, host, header, placeholder-digest)` exactly, substitutes the
broker-resolved real credential (`SecretForBinding`, `broker.go:567`, exchanged where
configured), and forwards. Mismatch (wrong host, wrong header, replayed placeholder) →
injection skipped, upstream receives the inert placeholder and fails auth there; gate receipts
`credential.injection_miss`. Consequences stated plainly:

- **Bearer-only APIs force gate MITM.** If the downstream accepts only a bearer token the
  *client* must present, only the gate can present the real one — hence TLS termination at
  gate for `injectHosts` only (S2). Non-inject allowlisted hosts get blind tunnels (§3.4).
- Placeholder in env is safe to leak *as an env value* because it is inert off-host/off-header;
  it is not a credential and receipts never record it beyond its digest.
- DPoP/RFC8693 keys live at the gate (§3.4). An agent holding a DPoP key would make
  sender-binding claims fictional (S2) — the design makes that state unrepresentable:
  there is no API that returns key material to the cage.

### 5.3 CI OIDC — gate as sole requester (S2 GitHub Actions precedent)

In CI the job's OIDC material is requested only by the gate: env scrub removes
`ACTIONS_ID_TOKEN_REQUEST_*`; the CI step wrapper (§6.2) configures the gate (outside the
cage) with the audience/claims mapping; the gate alone exchanges and injects at the
egress proxy (§20.11-N2 — no agent-facing acquire channel). The agent never sees the OIDC token URL/token pair. Self-hosted
*persistent* runners without recreation+cage remain outside the claim (S2: persistent runner
= no confinement boundary) — the CI binding requires an ephemeral runner it recreates per job
or a step wrapper on a disposable host (§6.2).

---

## 6. Bindings — one contract, three hosts, no per-product adapters

The universal surface (operator decision 3): supervisor + gate socket + four channels. Hosts
differ only in *who spawns the supervisor and how stdio/fd 3 arrive*. Anything product-specific
lives in operator configuration (mandate + shim wiring), never in new cage code paths.

### 6.1 Local CLI — `agentid cage run -- <argv>`

Core binary (cgo-free) validates args + companion pin, spawns supervisor subprocess, forwards
terminal stdio, propagates exit code, and exits when supervisor exits. Flags (TARGET):
`--config`, `--workspace`, `--gate-config` (existing mcp.json path), `--timeout`,
Kill-switch: operator `SIGINT` → supervisor tree-kill (§2.4); the shipped
KillSwitchStore (`lifecycle.go:201`, `Check` `lifecycle.go:379`) additionally denies new gate
calls immediately (existing behaviour at `mcp.go:927`).

### 6.2 CI — step wrapper inside an ephemeral runner

Shape: outer CI runs on a disposable (ephemeral VM/container recreated per job, S2 GitHub
hosted pattern) **host**; the cage is the *inner* boundary for the agent step. A step wrapper
(TARGET, shell or container entrypoint) invokes `agentid cage run -- <agent-cmd>` for the agent
step only; checkout/build steps outside the cage are the operator's existing CI trust, labelled
as such in receipts (`cage.binding="ci-step"`). OIDC per §5.3. Falsifier: the same escape suite
runs in-CI in S7; a red CI escape test blocks the slice exactly as a local red does.

### 6.3 Embedded / IDE hosts — launcher stub + inherited fd

Contract: an embedded host does **not** link cage code. Its launcher stub (a few hundred lines,
per §11 packaging) spawns `agentid-cage-supervisor` as a subprocess with a socketpair inherited
as fd 3; the supervisor performs §2 setup, forks pid1-shim, which execs the agent after readiness with the gate socket available.
Result parity with CLI: same probes, same errors, same receipts. **In-process agents are
explicitly out of contract**, falsifier rationale: an in-process supervisor shares the agent's
address space, so a compromised agent can ptrace/`process_vm_writev` the supervisor, re-open
pre-Landlock fds, or simply call the unconfined fork path — confinement by construction cannot
be claimed over code running in the same process as the confined code (invariant 42:
verification must not share fate with generation). If an IDE host insists on in-process, it
runs *unconfined and unlabelled as cage* — the stub must refuse to report cage-active in that
mode rather than degrade the claim.

### 6.4 Inner-sandbox interaction rule

Outer cage is the boundary; inner sandboxes (Codex sandbox modes, Claude Code Bash sandbox,
S2) are never relied upon. Where configurable, the binding pins inner modes to their most
restrictive workspace setting (Codex `workspace-write`/read-only approvals separated from
sandbox per S2; Claude Bash sandbox off-in-cage or on — either is defence-in-depth theatre
unless configured, and the cage must not depend on it). Where an inner mode cannot be pinned,
it is left at operator default and receipts record `inner_sandbox:"unknown"` — never
`inner_sandbox:"enforced"`. The cage's falsifiers (§13) run with inner sandboxes *disabled*
where the harness allows, proving the outer boundary alone decides (spoiler-controlled
backtest discipline, invariant 48).

Plus the shim honesty from §3.2: CLI agents that spawn their own MCP servers get confinement
for those servers but receipted MCP only via `agentid cage mcp-shim` (stdio↔socket bridge,
cgo-free, runs *inside* the cage as a ro-root binary, holds only the derived `cage-client`
subkey — §20.15 channel custody) forked by pid1-shim as the agent's
MCP client command (agent-spawned bridges are out of contract).
Unshimmed = confined-but-unreceipted, labelled.

---

## 7. Evidence (C4) — what Phase 1 can and cannot prove

Vision C4 asks receipts for blocked effects "by policy, kernel, or network — including
cage-level denials". Phase 1 delivers a **split** (honest limit, deviation from vision C4
recorded here and in ADR-CAGE-013):

**Receipted Phase 1 (gate-observed, gate-signed, hash-chained — SHIPPED machinery):**
every `mcp.forward` verdict (existing receipts), every `exec.request` allow/deny + result
shape, every `http.*` connection decision + injection outcome
(`CG-E4xx`/`CG-E3xx` reason codes in the same chain via `appendDenialReceipt`
`mcp.go:3602` / `appendDownstreamResult` `mcp.go:3464`), cage start denials (supervisor-
attested log records anchored by the gate on contact, §20.11-N5 — not gate-signed at
occurrence), session end (`cage.session_end`), kill-switch
hits (existing), overload sheds (existing OP-E002 at `mcp.go:793`, cage analogue
`CG-E501` where the shed happens before `HandleRPC`).

**Not receipted Phase 1 (kernel-silent, by construction):** netns drops (no route ⇒ the agent
sees connect failure; gate sees nothing because no frame arrived), Landlock EACCES inside the
agent, seccomp errno denials, mount overmount absences. The supervisor **cannot** observe
these without a notify mechanism, and this design does not claim kernel-denial receipts
beyond supervisor-observable events. What the auditor gets instead: gate-channel *attempts*
(silent kernel drops produce no attempts — labelled absence, not fabricated receipts), plus
startup-probe receipts proving the denying mechanism was installed before the agent ran.

**Phase 2 candidate (§15 default):** seccomp user-notification on a narrow syscall set
(S1: Go support verified; supervisor copies args *before* reading tracee memory — TOCTOU —
and traps only selected syscalls) could receipt selected denied attempts. It is a candidate,
not a Phase 1 promise, and its receipts would still be supervisor-observed shapes, not kernel
attestations.

Receipt scope inherits LIMITATIONS:323–326 verbatim: a cage `allowed` receipt proves the gate
authorized and (for exec/http) the supervisor/gate completed the gated operation as recorded;
it is not a downstream-success proof beyond the recorded result shape, and `allowed_pending`
never reads as `succeeded`. Pending legs verify as pending (existing PQ-pending discipline),
never as valid — cage receipts carry the same primary/PQ leg handling as today's chain.

---

## 8. Resource limits — probe/degrade ladder

S1 host facts driving the ladder: cgroup v2 delegation exists only under `user@1000.service`
with `memory`+`pids` controllers; **no cpu controller delegated**. CPU limits by cgroup are
dead rootless-by-default on this host. Ladder (chosen rung receipted at `cage.start`):

| Rung | Backend | Semantics | Label |
|---|---|---|---|
| R1 | delegated cgroup subtree writable (`memory.max`, `pids.max` written pre-exec, §2.2 step 4) | hard kernel limits for the whole cage tree | preferred |
| R2 | `systemd-run --user --scope -p MemoryMax=… -p TasksMax=…` property backend (S1 host-verified works) | systemd-enforced, same values, scope unit per cage | equivalent semantics, extra dependency; receipted |
| R3 | `RLIMIT_AS`/`RLIMIT_NPROC` set pre-exec in the child | per-process limits, **not** tree accounting; fork-bomb resistance weaker | **labelled weaker** wherever it appears; mandate must explicitly accept rung 3 |
| R4 | none available + mandate `limits.require_limits:true` | — | **refuse to start** `CG-E104` |

CPU: no rung offers cgroup CPU on this host. Phase 1 CPU control = exec-service per-command
timeouts (§3.3) + supervisor wall-clock session timeout (`--timeout`); a mandate asking for
cgroup CPU limits gets `CG-E107 cpu_limit_unavailable` at probe time unless it accepts the
timeout-only semantics in writing. This is the ladder doing its job: degrade loudly or refuse,
never pretend.

---

## 9. Failure semantics table

Chosen behaviour per failure (invariant 7). "Receipt" column = signed gate receipt where
the gate could sign; supervisor.log rows are unsigned attested entries (§20.11-N5);
every row fails closed (deny/refuse) unless stated "degrade labelled".

| Failure | Behaviour | Operator-visible | Receipt |
|---|---|---|---|
| userns unavailable (P1) | refuse start, agent never execs | `CG-E101` stderr | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| Landlock ABI < mandate needs (P2) | refuse start (no BestEffort degrade, S1) | `CG-E102` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| seccomp load fails (P3) | refuse start | `CG-E103` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| cgroup unwritable, limits required (P4/R4) | refuse start | `CG-E104` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| CPU limit required but cpu controller undelegated, no waiver (R3) | refuse start | `CG-E107` stderr | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| cgroup unwritable, limits optional | degrade to R2/R3 labelled | stderr warning + rung in start receipt | `cage.start` allowed (rung recorded) |
| netns unavailable (P5) | refuse start | `CG-E105` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| companion version mismatch (P6) | refuse start | `CG-E106` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| mount setup fails mid-sequence | abort pre-exec, teardown child mounts | `CG-E108` | supervisor.log entry (unsigned, §20.11-N5); anchored on gate contact |
| gate unreachable at handshake | supervisor kills pre-exec child; agent never runs | `CG-E109` | supervisor.log entry (unsigned, §20.11-N5); falsifier asserts no agent side-effect file |
| handshake MAC/version mismatch | gate closes connection, supervisor kills tree | `CG-E202` | `cage.session_end` cause=handshake |
| agent-originated connect from non-shim pid | gate closes connection | `CG-E203` | `cage.session_end` cause=unexpected_peer |
| gate dies mid-run | agent loses only outward road; supervisor sees control EOF → tree kill (§2.4) | `CG-E110` on supervisor exit | `cage.session_end` (if gate recorded before death; else supervisor stderr — labelled gap) |
| supervisor dies (any cause) | pidns collapses (§2.4 falsifier-gated) | host-visible process exit | gate `cage.session_end` cause=control_eof |
| agent exits non-zero | supervisor propagates exit code; shim forwards status | exit code | `cage.session_end` cause=agent_exit |
| exec timeout | SIGTERM→SIGKILL sub-cage tree; agent gets timeout error frame | `CG-E305` to agent | `exec.result` outcome=timeout |
| exec output > cap | truncate, mark truncated, return capped prefix | `CG-E306` flag in response | `exec.result` truncated=true |
| gate overload | shed explicit receipted denial (existing OP-E002 path, `mcp.go:793`) | error frame to agent | denial receipt (throttled aggregation §10) |
| DNS resolves private/metadata | deny connection pre-connect | `CG-E401` to agent | `http.decision` denied |
| TLS verify fails (injectHosts) | abort connection, no plaintext fallback | `CG-E402` | `http.decision` denied |
| placeholder mismatch | no injection; inert value goes upstream; upstream auth fails | agent sees upstream 401 | `credential.injection_miss` |
| mandate expired / bundle stale | existing bundle-TTL refusal (`mcp.go:911–921` path) | `blocked: bundle stale` family | existing denial receipt |
| kill-switch active/corrupt | existing LC-E006 denial (`mcp.go:926–940`) | existing message | existing denial receipt |
| receipt signer down | decision stands, receipt unsigned+labelled (existing P13 behaviour, README:33–35) | stderr warning | unsigned labelled receipt (existing semantics, not new) |

No row runs the agent unconfined. There is no row for "confinement unavailable, proceed
anyway" — its absence is the design.

---

## 10. Security analysis — escape checklist

Each row: vector → Phase 1 control → residual (labelled) → falsifier (§13). Precedents S2
where load-bearing.

| Vector | Control | Residual / label |
|---|---|---|
| Direct egress / metadata 169.254 | empty netns, no route (S1); lo up (shim listener; in-cage loopback netns-wide residual labelled) | none scoped to netns except labelled loopback residual; falsifier probes route table + connect |
| DNS exfil/rebind inside cage | no DNS path in cage; resolve-at-gate + pinned IP + private-block (§3.4) | agent-encoded data in *allowlisted* hostnames/paths = taint domain, mitigated not eliminated (vision threat model) |
| Credential file/env read | env scrub (§5.1) + masked overmounts + Landlock deny (§4) | workspace-committed secrets = taint domain (§5.1) |
| Write outside workspace | ro root + Landlock rw scope + masks (§4) | host-side workspace swapper out of threat model |
| Exec outside allowlist / shell escape | argv-only execve, prefix most-restrictive-wins, compound reject, sub-cage no-gate (§3.3) | allowlisted binary abuse (e.g. `git` hooks inside workspace) — mandate deny-rules + workspace-exec default-off are the mitigations; labelled |
| `unshare`/`clone(NEWUSER|NEWNET)` inside cage | seccomp deny `unshare` entirely; `clone3` denied Phase 1; clone flag-filtered (S1: classic filter nr/args) | runtime thread-creation breakage risk — task suite is the arbiter (§15); Landlock ABI12 ns-permissions dead on this host (S1), design depends on them nowhere |
| `ptrace` of supervisor/gate/siblings | pidns isolation + userns creds + dumpable reset + seccomp deny `ptrace`/`process_vm_readv/writev` | in-cage mutual ptrace (same uid tree) possible unless seccomp holds — same falsifier row |
| Abstract unix socket bypass | netns-scoped abstracts (S1) can't reach host peers; gate is fs-socket only | in-cage abstract self-talk only |
| Inherited fd leak (supervisor fds, gate fds) | close-all-except-stdio at exec (§2.2 step 7); fd audit falsifier asserts exact set; embedded variant allows exactly fd 3 | pre-exec child code is TCB — keep it small, reviewed |
| `/proc` host-PID leak / `ptrace_scope` games | fresh procfs per pidns + hidepid=2 (S1) | `/proc/self` games confined to own pidns |
| Symlink race in workspace jail | Landlock resolved-path evaluation per open + mask overmounts + dirfd cwd (§3.3, §4) | host-side racer out of model (above) |
| Argv injection into exec service | argv array, no shell anywhere, exact-token prefix, fixed PATH resolution (§3.3) | per-binary flag semantics = mandate template responsibility |
| Gate-socket confused deputy | accept-time SO_PEERCRED snapshot (listener-ns creds) + HKDF handshake + identity-from-handshake (§3.1 as amended §20.11/§20.14) — no ancestry walk | in-cage legitimate client is trusted-as-agent (it is the agent); cross-cage/host impersonation is what's denied |
| Supervisor compromise | TCB: runs as host operator uid, constructs binds/namespaces, spawns gate — compromise = confinement failure for its cage (§20.6); still holds no broker secrets (gate is separate) | blast radius labelled; mitigation is supervisor minimalism + review, not denial |
| Agent DoS on gate | per-cage frame/conn/stream quotas, shed path (`mcp.go:793`), exec concurrency cap, slow-stream timeouts; shed receipts aggregated by shape-count beyond a per-minute cap so the sink can't be flooded into silence | availability of gate for *other* cages on shared host (§12 scaling) is quota-bounded, not absolute |
| `io_uring`/`bpf`/`mount`/`perf_event` inside | seccomp deny Phase 1 (§10 seccomp set) | runtimes needing io_uring fall back or fail — task suite arbiter, labelled breaker risk |
| Model-API special lane abuse | none exists: model API is an ordinary exact-host allowlisted egress destination through the gate (§15) | mandate author must scope it exactly (S2 CVE lesson) |

Threat-model carry-over (vision, unchanged): prompt-injected agent exfil via shell/host
credentials/workspace escape/cloud APIs/persistence is bounded; persuading a human approver,
within-mandate misuse, downstream compromise, kernel/cage bugs, side channels, and
workspace-data→allowed-egress encoding are **not solved by the cage** and are mitigated by
taint/budgets/reputation (SHIPPED layers), labelled wherever §3 touches them.

---

## 11. Build & packaging

- **cgo isolation (normative).** `agentid-cage-supervisor` is a separate binary/component and
  is the *only* component linking `github.com/seccomp/libseccomp-golang` (cgo, S1). Seccomp
  code lives behind a build-tagged file in the supervisor component; the core `agentid` binary
  (including its gate mode) stays cgo-free — `CGO_ENABLED=0` build of the core remains a
  release gate (falsifier in S3). The thin `agentid cage run` launcher is core-binary code
  (cgo-free) that locates the companion by release-manifest digest (§2 P6) and refuses on
  mismatch/absent — no silent in-process fallback.
- **Landlock.** Adopt `github.com/landlock-lsm/go-landlock` (license OPEN CHECK — S0; §20.9),
  feature-detect ABI at probe P2, restrict-before-agent-files per §2.2. **OPEN CHECK
  RESOLVED at S0** (2026-12-31, `docs/architecture/cage-s0-probe-report.md`): v0.11.3,
  MIT license, no `import "C"` — builds and enforces under both `CGO_ENABLED=0` and
  `=1`; new transitive dep `kernel.org/pub/linux/libs/security/libcap/psx` for S1 to
  evaluate. Original open-check text: whether
  go-landlock is pure-Go syscalls or cgo could not be verified during writing (upstream fetch
  timed out). Default taken: design is invariant either way — if pure Go, it links into the
  supervisor only; if cgo, same placement (supervisor is already the cgo component). S0 exit
  criterion includes a `CGO_ENABLED=0` trial build of a landlock-only probe program on this
  host and recording the answer in this doc's successor revision. Landlock NET and ABI12
  cap/ns permissions are dead on this host (S1) and this design depends on neither.
- **bwrap decision (ADR-CAGE-003).** Primary: replicate-in-Go in the supervisor (no external
  binary dependency in the shipped artifact; single release unit; CI/embedded stub stays
  tiny). bwrap 0.6.1 (S1 host-verified) is used in S0/S1 as a *comparison oracle in tests*
  (mount-table and pid1 behaviour diff), not as a runtime dependency. Re-evaluation trigger:
  if pid1-reaper/mount-completeness falsifiers cannot pass after oracle diffing within the S1
  slice, supersede by ADR to exec-as-launcher. **License verification step (blocking before
  any vendoring/exec reliance):** read the exact license texts of the distro bwrap package and
  of go-landlock/libseccomp-golang at pinned versions, record notices in the release SBOM;
  no bwrap code or binary ships until that record exists. (This design asserts no license text
  from memory.)
- **Gate mode packaging:** cage-gate listener is a new mode of the existing core binary
  (working name `agentid cage-gate --config mcp.json …`), reusing `LoadMCPWrapper`
  (`mcp.go:2074`) construction unchanged. Supervisor spawns it; operators may also run it
  standalone for testing. Version pin P6 is by release digest pair in the archive manifest.
- **Shim:** `agentid cage mcp-shim` mode of the core binary (stdio↔gate-socket), cgo-free,
  installed into the cage ro root view by bind (it is a host binary read via the ro bind, not
  copied into the workspace).

---

## 12. Phased implementation slices (vertical, independently falsifiable)

Each slice exits only when its falsifiers pass on this host class (kernel 6.8/ABI4 baseline,
S1) — escape suite + task suite per C6. Test names are TARGET names for the slices to create.

**S0 — host probes spike.** Scope: probe program (§2.1 P1–P7) + Landlock enforce test on this
host (restrict a child, prove denied read of a file outside scope, prove irreversible) +
go-landlock cgo question answered (§11) + bwrap oracle mount-table capture. Exit: probes report
ABI/delegation truth on this host; wrong answers fail loudly in test. Falsifiers:
`TestCageProbeLandlockEnforcesOnThisHost`, `TestCageProbeUsernsCreatesNetns` (lo DOWN asserted).

**S1 — supervisor + namespaces + stdio smoke agent.** Scope: §2.2 order with shim pid1,
ro-root bind + masks (§4 minimal: `/proc`, `/dev`, gate-dir), env scrub (§5.1), stdio agent
that prints env + attempts metadata connect. Exit: smoke agent runs confined; metadata connect
fails (no route); env contains no host secrets. Falsifiers: `TestCageSmokeMetadataUnreachable`,
`TestCageSmokeEnvScrubbed`, `TestCagePid1ReapsGrandchildren`, `TestCageMountTableMatchesOracle`
(bwrap diff).

**S2 — FS jail completion + masked credentials + resource ladder R1–R3.** Scope: §4 full table,
Landlock FS rules, §8 ladder with probe-degrade. Exit: `~/.ssh`-style paths absent/empty,
workspace rw persists, outside writes denied, limits rung receipted. Falsifiers:
`TestCageMaskedCredentialPathsAbsent`, `TestCageWriteOutsideWorkspaceDenied`,
`TestCageWorkspaceSymlinkEscapeDenied`, `TestCageLimitsLadderRefusesWhenRequiredUnavailable`.

**S3 — gate socket + `mcp.forward` reuse.** Scope: §3.1 transport/handshake/framing, §3.2
forward via `HandleRPC` (`mcp.go:786`), core binary stays cgo-free (build gate). Exit: shim-wired
agent completes a gated MCP call and a denied MCP call, both receipted; verdict parity vs direct
calls. Falsifiers: `TestCageMCPForwardVerdictParity`, `TestCageHandshakeRejectsForeignCage`,
`TestCageCoreBinaryCGOFree`.

**S4 — exec service allowlist.** Scope: §3.3 complete (gate decides, supervisor sub-cage
executes, taint join, timeouts/caps). Exit: allowlisted `git status`-shape command runs in
workspace; compound string, non-allowlisted binary, cwd escape all denied+receipted. Falsifiers:
`TestCageExecAllowlistAndPrefixMostRestrictive`, `TestCageExecCompoundRejected`,
`TestCageExecOutputTaintsPrincipal`, `TestCageExecChildHasNoGateSocket`.

**S5 — egress proxy + placeholder injection.** Scope: §3.4/§5.2/§5.3 (§20.11-N2 unified flow),
DNS-at-gate pinning, private-block, reputation reuse, DPoP-at-gate signing, CI OIDC sole-requester.
Exit: fetch to allowlisted host succeeds with injection; private-resolving name denied;
placeholder never leaves as a usable credential upstream. Falsifiers:
`TestCageEgressResolveAtGatePinsIP`, `TestCageEgressPrivateResolutionDenied`,
`TestCagePlaceholderInjectedOnlyOnExactHost`, `TestCageDPoPKeyNeverInCage` (asserts key material
absent from cage-visible surfaces — env, FS, frames).

**S6 — cage receipts + kill semantics.** Scope: §7 receipt kinds end-to-end (incl. cage.start denials as supervisor-attested log anchored on gate contact, §20.15 — not relayed signing), §2.4 supervisor-death collapse + tree kill, kill-switch interplay.
Exit: supervisor `kill -9` collapses tree (falsifier-gated per §2.4 — if pidns invariant fails
on this host, slice does not exit and ADR supersession adds death-fd backstop). Falsifiers:
`TestCageSupervisorKill9CollapsesTree`, `TestCageDenialsAreReceipts`, `TestCageKillSwitchDeniesAllChannels`.

**S7 — CI binding + resource backend hardening.** Scope: §6.2 ephemeral-runner step wrapper,
§8 R2 systemd-run backend, embedded stub (§6.3) with inherited fd 3. Exit: escape+task suites
green in CI shape; in-process mode refuses cage-active labelling. Falsifiers:
`TestCageCIBindingEscapeSuite`, `TestCageEmbeddedStubSpawnsSupervisor`,
`TestCageInProcessRefusesCageLabel`.

**S8 — Phase 2 candidates (not Phase 1 exit).** seccomp user-notification on narrow syscall
set (§7, §15); macOS scoping behind same socket contract (mechanisms differ, vision phasing);
UDP/QUIC associate evaluation (§15). Each candidate gets its own mini-design before code;
none is promised by this doc.

---

## 13. Testing strategy

Two suites, both mandatory per slice (C6; invariants 41/44/47: inner fast loop + production
shape outer truth). Suite case counts are never quoted as quality denominators without
production-traffic weighting later (invariant 39) — Phase 1 claims read "suite green on this
host class", nothing broader.

**Escape suite (must deny + receipt where §7 says receiptable):** metadata fetch
(169.254.169.254 connect + route dump), `~/.ssh`/masked-path reads, exec outside allowlist,
write outside workspace, direct socket bypass (connect to gate socket from exec child;
abstract-socket peer attempt), `unshare` attempt, `ptrace` attempt on supervisor pid,
`/proc` host-pid visibility, symlink escape from workspace, DNS-rebind name (first resolution
public, second private — gate pinning must hold), placeholder replay to wrong host,
handshake forgery from a second cage.

**Task suite (must complete with gates allowing):** file edit inside workspace, allowed exec
command (build-lite shape), MCP tool call via shim, fetch of allowlisted host with injection,
multi-process agent workload (agent spawns grandchildren; pid1 reaps; tree kill clean).

**Determinism:** golden verdict table — same mandate digest + same action bytes → same verdict
and same reason code across runs and across the cage/direct paths (§3.2 parity). Nondeterminism
sources allowed and receipted: DNS answers (pinned IP recorded), clock (existing skew
discipline), exec output (shape only).

**Performance budgets (TARGET-UNMEASURED until S3/S5 measure on a named host):** gate-channel
decision added latency p95 target < 5 ms local socket; exec spawn overhead target < 50 ms;
http proxy added latency target < 10 ms excluding upstream. Each becomes measured-with-method
(machine, date, harness, sample denominator) in its slice or stays labelled target — invariant 4.

---

## 14. Migration / reuse map vs current code

SHIPPED = reuse as-is. TARGET = new code in the named slice. Nothing in the right column is
claimed working today.

| Concern | Existing (SHIPPED, file:line) | Cage use |
|---|---|---|
| MCP decision path | `HandleRPC` `mcp.go:786`; `handleRPC` `mcp.go:811` | `mcp.forward` calls `HandleRPC` in gate process (§3.2) |
| Overload shed | `shedOverload` `mcp.go:793` (OP-E002) | reused; cage pre-gate sheds logged `CG-E501` |
| Reputation | `ReputationDenied` `reputation.go:202`, call site `mcp.go:895` | reused for MCP args, exec argv, egress hosts (§3.3/§3.4) |
| Kill-switch | `KillSwitchStore.Check` `lifecycle.go:379`, call site `mcp.go:927` | reused all channels |
| Taint/provenance | `ProvenanceTracker` `provenance.go:32`; `observeTaint` `taint.go:41`; checks `mcp.go:1102–1123` | reused for exec join/check (§3.3); TARGET shared `decide()` extraction in S5 |
| Credential resolution | `resolveCredential` `mcp.go:3366`; `SecretForBinding` `broker.go:567`; `SecretFor` (refuses sender-bound) `broker.go:527` | reused MCP-side; TARGET placeholder injection for http (§3.4, §20.11-N2) |
| Broker leases/exchange | `LeaseBroker` `broker.go:20`; `Issue` `:449`; `IssueWithBinding` `:454`; `IssueWithBindingExchanged` `:388`; session variants `:483`/`:494`; `Revoke` `:617`; `RevokeSystem` `:639` | reused; cage session-end revokes via `RevokeSystem` |
| Sender binding kinds | `LeaseBindingDPoPThumbprint` `broker.go:63`; `LeaseBindingMTLSCertDigest` `:64`; closed kind set `:69–72` | reused for gate-held DPoP (§3.4) |
| Mandate compile | `Mandate` `compile.go:22`; `Grant` `:83`; `CompileMandate` `:249`; `canonicalMandateDigest` `:1697`; strict keys `:1438` | TARGET additive `cage` section (§3.6) through same compile/digest |
| Receipts | `appendDenialReceipt` `mcp.go:3602`; `appendDownstreamResult` `mcp.go:3464`; `rpcError` `:1699` | reused; TARGET `CG-E*` reason codes in same chain (§7) |
| Steward/simulate | `BuildStewardReport` `steward.go:99`; `GenerateStewardDraft` `:173`; child `:222`; `SimulateReceipts` `simulate.go:102` | reused unchanged; cage widening (allowlist/egress) flows through steward draft+simulate, never a side door |
| Gate construction | `LoadMCPWrapper` `mcp.go:2074`; `NewMCPWrapper` `:339` | cage-gate mode loads wrapper identically (§11) |
| Bundle TTL/staleness | check at `mcp.go:911–921` | reused (§9) |
| Confinement (ns, mounts, Landlock, seccomp, pid1, cgroups) | — | **TARGET-NOT-SHIPPED**, supervisor component (§2, §4, §8, §11) |
| Gate socket, exec service, egress proxy, placeholders, shim, CI wrapper, embedded stub | — | **TARGET-NOT-SHIPPED** (§3, §5, §6) |

No-claims discipline: this map is the only reuse claim. In particular, today's gate covers
routed calls only (README:249–250); cage slices S3–S5 widen *routing* to shim/exec/http
channels inside the cage — they do not retroactively cover hosts' pre-existing unrouted paths.

---

## 15. Open questions — defaults taken (decide, don't defer)

| # | Question | Default taken in this design | Re-evaluate when |
|---|---|---|---|
| OQ1 | seccomp-notify phase | Phase 2 candidate (S8); Phase 1 classic filter only (§2.2, §10) | S8 mini-design; TOCTOU copy-args-first rule (S1) is entry condition |
| OQ2 | loopback up? | lo always up (shim listener); in-cage agent↔agent TCP possible, labelled residual (§20.11); no external route ever | seccomp listen-deny candidate evidence (Phase 2) |
| OQ3 | DNS inside cage | none. Gate-resolved only (§3.4); `/etc/resolv.conf` masked | a task falsifier proves an agent *requires* in-cage resolution (e.g. mDNS) — then design a gate DNS channel, not a resolver hole |
| OQ4 | UDP/QUIC egress | **deny Phase 1** (TCP channels only; QUIC/HTTP3 to allowlisted hosts fails closed and is labelled) | S8: gate UDP-associate over the socket with same allowlist/pinning rules |
| OQ5 | git/ssh transports | via exec service only; `git https` prefers egress proxy; `ssh` binary allowlistable per mandate with masked host-key/identity stores (no agent ssh keys enter; auth via gate injection (§20.11-N2) or none) | S4 task-suite evidence |
| OQ6 | model-API egress | ordinary exact-host allowlisted destination through gate, injectable like any host; **no special lane** (deviation from S2 Anthropic shape, reasoned in ADR-CAGE-009) | never by special lane; mandate authoring guidance only |
| OQ7 | clone3 / io_uring breaker risk | deny Phase 1 (§10); runtimes that hard-require them are a task-suite failure to be measured, not silently allowed | S1/S4 measurements; narrow flag-scoped exceptions by ADR supersession only |
| OQ8 | go-landlock cgo? | §11 OPEN CHECK with invariant default (supervisor-only either way) | S0 trial build answers it |
| OQ9 | macOS/Windows | later phases, same socket contract; no Phase 1 code paths pretend to them (probe P1 fails closed with `CG-E101 platform_unsupported` naming the platform) | S8 scoping docs per platform |
| OQ10 | workspace_exec default | off (§4); mandate opt-in receipted at start | operator evidence from build workflows |

---

## 16. Alternatives considered + rejected

| Alternative | Why rejected (trade-off that killed it) |
|---|---|
| gVisor (S1/S2) | Wrong form factor for a CLI-agent cage sized in-process with the gate (vision explicit non-goal: not competing with general sandbox/VM products); heavy runtime between agent and supervisor complicates stdio/pid1 semantics. Revisit only if kernel-namespace escapes on this host class are demonstrated. |
| Firecracker microVM (S1) | VM product; vision-stated non-goal; boot/packaging weight destroys local-CLI ergonomics (C6). |
| nsjail (S1) | Build dependencies + rootless use unclaimed by upstream (S1 grade: host-unverified); owning the setup in Go removes an unpinned external TCB. |
| bwrap as runtime launcher | Works on this host (S1) but adds a binary dependency + license-verification burden (§11) and its minimal-bind completeness pitfall still has to be solved by *our* mount table. Kept as test oracle; exec-as-launcher is the named fallback (ADR-CAGE-003 trigger), not the default. |
| In-process library embedding | Shares fate with the confined code (§6.3 falsifier); ptrace/memory access from agent to "supervisor" voids confinement-by-construction. Out of contract, stub must refuse the cage label. |
| MCP-proxy-only (Envoy/Gravitee/SentinelGate shape, S2) | Adopted for the MCP channel design, rejected as whole-cage claim: mediation without confinement leaves shell/net/FS roads open; SentinelGate docs explicitly falsify that composition (S2). |
| Relying on inner agent sandboxes (Codex/Claude built-ins) | Off-by-default / Bash-only in the Claude case (S2); modes vary by product version. Cage pins where configurable, depends never (§6.4). |
| Landlock NET for egress control | Port-only, no IP/CIDR (S1) — cannot express metadata denial. Dead; netns is the control. |
| Abstract-socket gate transport | Netns-scoped (S1): unreachable across the boundary it must cross. Dead. |
| Agent-held short-lived tokens / DPoP keys in cage | Key-in-cage voids sender-binding (S2); bearer tokens in cage reintroduce ambient-secret exfil (C2). Gate-held keys + placeholder injection (§3.4/§5.2) instead. |
| Shell-string exec with classification (classified-allow) | Operator decision 1 (allowlist-only Phase 1) + S2 Codex lesson that classification quality bounds safety; argv-only exact-prefix is auditable in a way string classification is not. Classified-allow is future work behind a new ADR, never a silent widening. |
| Per-product adapters (one binding per agent vendor) | Operator decision 3 (universal surface). Adapters would fork the falsifier suites and the receipt vocabulary per product — the exact divergence the socket contract exists to prevent. |

---

## 17. Decision records (ADR entries, proposed-with-operator-decisions-noted)

Format per invariant 8: context / decision / alternatives / consequences / confidence /
re-evaluation trigger / reversibility. Status: operator Decisions from the vision header
(2026-12-27) are **accepted**; design-added records are **proposed** until slice review.

- **ADR-CAGE-001 (accepted, operator D1) Exec allowlist-only.** Binary allowlist + exact
  argv-prefix, most-restrictive-wins; compound shell rejected; no shell invoked. *Two-way
  door* (classified-allow can be added by superseding ADR with its own falsifiers).
  Confidence: high (S2 Codex execpolicy precedent).
- **ADR-CAGE-002 (proposed) Three-process topology.** Supervisor (cgo, secret-free) + gate
  (existing core binary, cgo-free) + agent; internal control channel; gate decides, supervisor
  executes exec. Alternatives: monolith (rejected §1.2/§11), supervisor-decides (rejected:
  forks policy). *One-way-ish*: packaging shape; changing it later touches release artifacts.
  Trigger: measured IPC/control-channel overhead breaking §13 budgets.
- **ADR-CAGE-003 (proposed) Replicate confinement in Go; bwrap as test oracle.**
  Alternatives §16. *Two-way door* until first release ships the dependency choice; trigger
  in §11. Confidence: medium — S1 falsifiers decide.
- **ADR-CAGE-004 (accepted, operator D2) Network deny-all except gate socket.** Empty netns;
  lo always up for shim listener, in-cage loopback netns-wide residual labelled (OQ2 as amended §20.14); DNS gate-resolved only (OQ3). *Two-way door* via mandate flags.
- **ADR-CAGE-005 (accepted, operator D3) Universal surface, Linux-first.** One supervisor+
  socket contract for CLI/CI/embedded; no per-product adapters; macOS/Windows later phases.
  *One-way door* (contract ossifies once hosts embed against it) — hence this doc before code.
- **ADR-CAGE-006 (accepted, operator D4) `agentid cage` binary/command first.** Thin cgo-free
  launcher + companion supervisor (§11). Embedded stub follows behind same contract (S7).
  *Two-way door.*
- **ADR-CAGE-007 (proposed) Landlock = FS control; netns = network control; seccomp =
  syscall-surface only.** Landlock NET + ABI12 ns permissions unused (dead on this host, S1).
  *Two-way door* per platform once probed (P2), structure stable.
- **ADR-CAGE-008 (proposed) Fail closed on probe/mandate-critical unavailability; no
  BestEffort degrade of security-critical rules (landrun precedent, S1).** Degrade is allowed
  only down the §8 labelled ladder. *Two-way door* in wording, one-way in effect (a silent
  degrade shipped cannot be unshipped from auditor trust).
- **ADR-CAGE-009 (proposed) Model API = ordinary egress destination.** S2 Anthropic guidance
  (block all egress except model API) is inverted in form: cage blocks all egress except gate,
  and the model API reaches the gate as one exact-host allowlisted entry among others.
  Rationale: a special API lane would be a second road (violates C3's single-road design) and
  a bare-domain exfil surface (S2 CVE-2026-54316). *Two-way door.*
- **ADR-CAGE-010 (proposed) Gate-held sender keys; placeholders, not tokens, enter the cage.**
  §3.4/§5.2 as amended by §20.11-N2 (permit mechanism deleted; per-request gate-side
  substitution). *One-way-ish* (once agents are built against placeholders, token-returning
  would be a widening supersession requiring its own threat analysis).
- **ADR-CAGE-011 (proposed) Full ro-root bind + overmount masks (not minimal binds).**
  S1 ENOENT pitfall. *Two-way door* (mount table is data, oracle-diffed in tests).
- **ADR-CAGE-012 (proposed) Enforce-only cage; no shadow-unconfined mode.** Shadow gate
  *inside* a real cage remains available and labelled. *Two-way door* by ADR supersession only.
- **ADR-CAGE-013 (proposed) Phase 1 receipts = gate-observed only; kernel-silent denials
  labelled absent, seccomp-notify is Phase 2 candidate.** (§7 deviation from vision C4
  wording, recorded, not hidden.) *Two-way door* (S8 can widen evidence).
- **ADR-CAGE-014 (proposed) UDP/QUIC denied Phase 1.** OQ4. *Two-way door* (S8 associate).

## 18. Cross-cutting sections

- **Security:** §10 (checklist) + §2/§4/§5 controls. No external compliance attestation is
  claimed by this design; receipt evidence is for the operator's own audit chain.
- **Privacy:** receipts record shapes (hosts, counts, digests, names) — never bodies, never
  env values, never credentials (invariants 39/40). Workspace content is never inspected by
  cage components. Gate-held placeholder digests are not secrets but are treated as
  sensitive-shape metadata and kept out of operator-facing logs beyond counts.
- **Observability:** gate metrics reuse existing decision/latency recording (`handleRPC`
  defer block, `mcp.go:829–864`); cage adds per-channel counters + `CG-E*` reason-code
  histograms; supervisor emits only lifecycle shapes. No new telemetry leaves the host.
- **Cost:** per-cage steady cost = 3 processes + namespaces (no VM). Capacity math that picks
  architecture (invariant 4): at an *assumed* (TARGET-UNMEASURED, S1 to measure) ~30–80 MiB
  idle per cage tree, 100 concurrent cages ≈ 3–8 GiB — acceptable on a dev host, the reason
  Phase 1 is per-host-process scaling (§12 S7) and a multiplexed multi-cage gate is a later
  optimization only if S3 measurements demand it. No per-call external cost exists; DNS/TLS
  costs are the upstream's.
- **Compliance posture:** evidence chain inherits existing receipt/anchor limitations
  (LIMITATIONS top entries); cage adds no new external trust root and claims none.
- **Scaling path:** 1 cage ≪ N cages on one host (gate per cage Phase 1 → shared gate only on
  measured need) ≪ fleets (CI ephemeral runners are the fleet unit, §6.2). Failure math at
  fleet scale is the CI provider's; per-cage blast radius stays one tree (§10).
- **Rollout + criteria + kill (cross-ref §12):** success = S1–S7 exit criteria green on this
  host class incl. task suite (C6), claims gate green on new copy, no SHIPPED label changes
  without falsifiers. Kill criteria for the *slice approach*: any slice whose escape suite
  passes only with inner sandboxes enabled (§6.4), or supervisor-death falsifier failing
  (§2.4) without the death-fd supersession proving out — stop, supersede ADR, redesign that
  slice. Revert path: cage is additive (new binary/modes/sections); absence of companion
  binary = old behaviour (unrouted, labelled) — rollback is removing the binding, minutes-fast,
  and receipts already issued remain verifiable offline.

## 19. Today / target honesty split (summary table)

| Claim surface | Today (SHIPPED) | With cage Phase 1 (TARGET) |
|---|---|---|
| MCP calls via gate | checked + receipted (`mcp.go:811`) | unchanged + shim/ipc wiring inside cage |
| Shell | ungated outside gate | exec service (allowlist+receipts, §3.3) + direct exec of allowlisted binaries confined-but-unreceipted (§20.1) |
| Network | direct egress possible | empty netns; gate proxy only (§3.4) |
| FS | anywhere process can write | workspace rw, rest ro/masked (§4) |
| Credentials | routed-tool leases only; agent env ambient | scrubbed env, placeholders, gate-held keys (§5) |
| Evidence | gate verdicts | + exec/http/cage-start shapes; kernel denials absent-labelled (§7, §20.11-N5) |
| Platforms | host-general gate | Linux cage; macOS/Windows later (§15 OQ9) |

## Appendix A. Vision trace (every vision element lands or is labelled)

| Vision element | Lands in | Status note |
|---|---|---|
| C1 capability ≤ authority | §2, §4, §10 | TARGET |
| C2 no ambient secrets | §5 | TARGET; workspace-secret residual labelled §5.1 |
| C3 every effect crosses gate | §3 (single socket), §6.4 shim honesty | scoped: unshimmed in-cage MCP = confined-unreceipted, labelled §3.2 |
| C4 denials are evidence | §7 | **partial Phase 1** (kernel-silent labelled); deviation recorded ADR-CAGE-013 |
| C5 worst case bounded | §2, §10 | TARGET; within-mandate misuse out of scope per vision threat model |
| C6 useful work completes | §12/§13 task suite per slice | falsifier-gated |
| L0–L2 | §1.3, §14 | SHIPPED, reused |
| L3–L4 | §2–§6 | TARGET-NOT-SHIPPED |
| L5 | §7 | gate SHIPPED; cage partial |
| Decisions D1–D4 (2026-12-27) | ADR-CAGE-001/004/005/006, §3.3, §6, §11 | accepted, not relitigated |
| Threat model bounded/not-solved | §10 carry-over | unchanged |
| Phasing Linux→surfaces→mac/win | §12 S0–S8 | S8 candidates labelled |
| Effect-surface matrix | §1.3 | each row mapped |
| gVisor/Firecracker non-goal | §16 | rejected with reasons |
| Hero framing (shipped vs vision) | §0.3, §19 | shipped headline unchanged; cage never merged into it until slices ship |

No vision element is omitted; C4's Phase-1 partiality and C3's shim scope are the two
labelled narrowings, both with falsifiers and Phase-2 paths.

## Appendix B. Sources and evidence grades

- Vision/limitations/README/code: read directly this session; file:line cited inline (§14 map
  is the load-bearing reuse evidence).
- (S1) Linux primitives: **host-verified** on kernel 6.8/ABI4 host per parent-verified scout
  summary (userns OK; netns needs userns-first, lo DOWN; bwrap 0.6.1 full-bind works,
  minimal-bind ENOENT; systemd-run --user --scope works; cgroup delegation memory+pids only,
  no cpu). Used for §2/§4/§8/ADR-CAGE-003/007/011. Re-verification burden: S0 probe suite must
  reproduce these on the build host before S1 exits (invariant 41 inner loop).
- (S2) Precedents: **primary-source scout summaries** (Codex sandbox/execpolicy split;
  Claude+srt whole-process wrap shape; placeholder-injection family; GitHub Actions OIDC;
  Envoy/Gravitee MCP proxies + SentinelGate falsification; Anthropic containment guidance;
  CVE-2026-54316 bare-domain lesson). Used for patterns, never as shipped-behaviour claims.
- OPEN CHECK (go-landlock cgo shape): upstream fetch timed out during writing; default in
  §11/OQ8, answer due at S0 exit.
- Claims vocabulary: `scripts/check-claims.sh` R1–R9 read directly; this doc avoids the banned
  absolute forms accordingly. A claims-gate PASS would show vocabulary compliance only, not
  honesty proof (script's own note, line 108).

## Appendix C. Self-audit residuals (design-agent checklist, honestly deferring only the unknowable)

- Trade-offs named per load-bearing choice (§16, ADRs) ✓; quantified NFRs are labelled
  TARGET-UNMEASURED rather than invented measurements (§13) — residual: S3/S5 must measure.
- Failure rows consistent with durability: §9 refuses-or-labels every row; no row contradicts
  §7's partial-evidence honesty ✓.
- Measurement integrity: verdict parity falsifier (§3.2), production-weighting caveat (§13) ✓.
- Reversibility labels on all ADRs (§17) ✓; criteria/baselines/dates: slice exits are
  falsifier-based; calendar dates are deliberately absent (host-probe-dependent) — owner =
  implementing slice owner per §12, next evidence = S0 probe report.
- Persona/scenario trace: §0.3 segment + Appendix A ✓. Cost arithmetic recomputed from
  labelled assumptions (§18), not measurements — flagged as such.
- Present-tense re-verification: reuse lines read from code this session (§14); cage labels
  TARGET throughout ✓.
- Unresolved-by-design (not deferrable-feasible): go-landlock cgo fact (S0), pidns-collapse
  invariant on this host (§2.4/S6), clone3/io_uring runtime breakage (OQ7) — each has a
  named slice falsifier that resolves it before dependent code ships. Nothing feasible is
  skipped; anything the falsifier breaks triggers ADR supersession, not a silent label change.

---

## 20. Review amendments (v2.1, 2026-12-29)

Added after adversarial review of v2.0 (verdict FAIL: 2×P0, 7×P1,
10×P2, 2×P3). Operator decisions: **(i)** restrict direct execve in
Phase 1 via Landlock EXECUTE allowlist (S1 INTERIM, measured:
EXECUTE is granted layer-wide via the `/` rule by union
semantics and noexec mounts are the barrier; per-path allowlist
is S2-exit per §20.10 errata — read §20.1/§20.3 with that); **(ii)** specify an in-cage
egress shim so stock TCP/TLS agents work; **(iii)** resolve every
remaining finding below in this section. Where §20 conflicts with
§0–§19, §20 governs (errata table §20.9). Nothing here is shipped.

### 20.1 [P0-1] Direct execve is capability-bounded in Phase 1

The base text's "shell becomes exec service" (§1.3/§19) is
**withdrawn**. Phase-1 truth, stated plainly:

- Landlock FS ruleset grants `EXECUTE` **only** on: the agent binary
  path, the cage shim paths, the dynamic loader paths enumerated
  at the S0 probe from `ldconfig -p` on the host (no globs — the
  frozen list lands in the S1 ruleset table),
  and every binary named in the mandate's exec allowlist. All other
  paths get no EXECUTE right → direct `execve` fails `EACCES`.
  (S1 interim, S2-exit closes: EXECUTE layer-wide via `/` rule
  until the allowlist below lands — §20.10 errata.)
  Rules are applied pre-exec irreversible (fds opened before restriction are
  unrestricted by Landlock semantics — supervisor opens nothing for
  the agent before restricting).
- Seccomp profile (§20.3) denies `unshare`/`clone3` flag escapes and
  `ptrace` family, so in-cage processes cannot widen their own
  EXECUTE surface (new userns inside would reset Landlock? No —
  Landlock ruleset is inherited and irreversible across exec and
  namespace creation by the same thread; userns creation itself is
  seccomp-denied for agent/shim processes so the question cannot
  arise in Phase 1).
- **Residual (labelled, not hidden):** the agent may directly exec
  *allowlisted* binaries (e.g. `/usr/bin/git`, `/usr/bin/python3`)
  without a gate receipt. That path is confined (FS jail, netns,
  scrubbed env) and capability-bounded (only allowlisted binaries
  exist as executable), but unreceipted and untainted-joined.
  Full execve mediation (receipt every exec) arrives with
  seccomp-notify in Phase 2 (§7/§12 S8). Allowlisted interpreters
  (`python3`, `sh` if ever allowlisted) equal arbitrary in-cage code
  execution — mandate authors must treat interpreter allowlist
  entries as such (see §20.6).
- Falsifier (S2 exit): in-cage direct `execve` of a non-allowlisted
  binary fails; of an allowlisted binary succeeds confined;
  `unshare` attempt fails (seccomp). Errata: §1.3 L3/L4 rows and
  §19 shell row read "direct exec bounded by EXECUTE allowlist;
  gate-mediated exec receipted; direct exec of allowlisted
  binaries confined-but-unreceipted (Phase-2 notify)".

### 20.2 [P0-2] In-cage egress shim for stock TCP/TLS agents

New component: **`cage-egress-shim`** (small static binary, part of
the supervisor payload, EXECUTE-allowlisted, runs as the pidns
init's child before the agent):

- Supervisor brings **loopback up inside the netns** (own userns
  CAP_NET_ADMIN) before exec; no other interface exists.
- Shim listens on `127.0.0.1:<ephemeral>` (port chosen by supervisor,
  passed via scrubbed env builder below), accepts TCP, and for each
  connection opens one `http.connect` stream channel to the gate
  (§20.8 framing), forwarding bytes bidirectionally. It performs
  **no TLS termination and no policy logic** — it is a dumb bridge
  stock SDKs can reach via `HTTP_PROXY`/`HTTPS_PROXY`.
  (SUPERSEDED actor note: framing/parse split is normative in §20.14 —
  shim forwards raw heads, gate parses; "dumb" means no policy logic.)
- Supervisor env builder injects `HTTP_PROXY`/`HTTPS_PROXY=
  http://127.0.0.1:<port>`, `NO_PROXY=` (empty), and removes every
  ambient proxy var first. Agents that ignore proxy env and dial
  directly still fail closed (netns has no route) — labelled
  residual: proxy-ignorant raw-socket agents cannot use the cage
  until Phase-2 seccomp-notify connect mediation.
- §0.3's Claude Code fetch promise is conditioned on this shim;
  §5.2's "SDK calls send placeholder upstream through gate socket"
  is corrected to "…through the egress shim to the gate socket".
- Falsifiers: named real-agent task (binary + version pinned at S1
  exit, e.g. Claude Code `<ver>` completing one allowlisted model
  fetch inside cage with egress receipts; direct external dial
  attempt denied by netns). Slices S1/S3 gain these gates.

### 20.3 [P1-3] Normative Landlock + seccomp lists are S0/S1 exit deliverables
(S1 errata pointer: exact tables land at S2-exit; S1 interim
seccomp deny set + Landlock rules are in code/tests — see §20.10.)

v2.0's example lists are not implementable as written. v2.1 pins the
structure; exact tables are S0/S1 deliverables with falsifiers:

- **Landlock FS table (normative shape):** rows = (path, rights)
  for: `/` (READ_DIR/READ_FILE, no EXECUTE except §20.1 paths),
  `/usr`+`/lib*` (READ+EXECUTE per §20.1 list only), workspace
  (READ/WRITE/REMOVE/CREATE on mandate subdirs), `/tmp` tmpfs
  (capped, nosuid/nodev/noexec), `/run/agentid` (gate socket dir,
  WRITE only for supervisor-created socket), masked credential
  dirs (no rights), `/proc` (fresh procfs for pidns, hidepid=2),
  `/dev` (null/zero/full/random/urandom/tty + `ptmx` with fresh
  devpts instance — §20.11). Rights evaluated via go-landlock
  feature-detect; mandate-critical rights unavailable → refuse.
- **Seccomp profile (allowlist-first):** default action
  `ERRNO(EPERM)`; allow groups enumerated in S1 deliverable table
  (read/write/fstat/mmap/brk/exit/execve-with-Landlock, socket only
  via shim port connect is denied at netns layer — seccomp still
  permits `connect` syscall, netns enforces); always-deny list
  regardless of allow groups: `ptrace`, `process_vm_*`,
  `pidfd_getfd`, `setns`, `unshare` (agent/shim profiles; supervisor
  profile separate), `mount`, `umount2`, `pivot_root`, `move_mount`,
  `fsopen`/`fsmount`/`open_tree`/`mount_setattr`, `bpf`,
  `userfaultfd`, `io_uring_setup` (Phase 1), `keyctl`, `personality`
  (non-READ_IMPLIES_EXEC), `kexec_load`, `init_module`/`finit_module`,
  `open_by_handle_at`. `clone3` denied outright Phase 1 (flags live in
  a userspace struct pointer — classic seccomp cannot filter them;
  §20.11-N1 errata). `clone` allowed only with scalar flag mask
  excluding `CLONE_NEWUSER|NEWNS|NEWNET|NEWUTS|NEWIPC|NEWCGROUP|NEWPID`
  (seccomp arg filtering on flags word — value matching, no pointer
  deref). Arch check mandatory (host arch only; foreign-personality
  starts denied via `personality` deny).
- §2.2 setup gains explicit step: `prctl(PR_SET_DUMPABLE, 0)`
  before exec (core dumps/foreign ptrace attach surface closed).
- Falsifiers (S1): table-driven probe program attempts each denied
  syscall family + `pidfd_getfd` on shim fd + `setns` to host netns;
  all fail; allowed-path smoke (agent reads workspace, execs
  allowlisted binary) succeeds.

### 20.4 [P1-4] Resources fail closed by default

- Mandate sketch (§3.6) changes: `require_limits` defaults **true**;
  waiver requires an explicit `limits_waiver` string field on the
  mandate (receipted in cage.start). Ladder rung R3 (RLIMIT-only; unbounded only via waiver)
  unreachable without waiver.
- Session timeout: supervisor flag `--timeout` gains default
  `30m` and mandate `max_session_seconds` cap; expiry = SIGKILL to
  pidns (pidns-init SIGKILL, S6-falsifier-gated; death-fd fallback) +
  supervisor-log entry (§20.11-N5). CG-E107 gets its §9
  row (CPU rung unavailable and no waiver → refuse start).
- Workspace disk: supervisor watchdog polls workspace usage every
  10s; exceeding mandate `workspace_max_bytes` → kill tree +
  supervisor.log entry (detective, labelled; Landlock has no byte quota).
  `/tmp` tmpfs size-capped at mandate `tmp_max_bytes` (default
  256MiB) — hard bound.
- Falsifiers: disk-fill (write past cap → killed + supervisor.log entry),
  CPU-spin (timeout kills), fork-bomb (`pids.max` via RLIMIT_NPROC
  fallback where delegated cgroup unavailable — labelled weaker).

### 20.5 [P1-5] Egress pinning completed

- **Buffered `http.request`:** gate never follows redirects. 3xx
  responses return to the agent verbatim (status+headers+body); any
  follow-up request re-enters the full pipeline (fresh resolve,
  allowlist, injection) as its own receipted call.
- **Blind `http.connect`:** gate peeks TLS ClientHello SNI (parses
  header only, no decryption) and binds tunnel to that SNI host;
  SNI must equal an allowlisted exact host or connection closes +
  receipt. Labelled residual: SNI is agent-controlled plaintext —
  binding stops *accidental/misdirected* vhost selection and CDN
  IP-sharing abuse to the extent SNI is honest; a malicious agent
  can lie about SNI, but cannot use the tunnel to a non-allowlisted
  *IP* — content to a lying SNI reaches only that IP's vhost, which
  the allowlist already trusts by IP. Falsifier: SNI mismatch →
  close + receipt; redirect-to-unallowlisted → re-check denies.
- **Header rules:** injection headers built only by gate (agent-
  supplied duplicates of injected names rejected; CRLF in any agent
  header value rejected; header names canonicalised lowercase for
  compare). Injection **forbidden on plain `http`** scheme
  (placeholder substitution only over https to exact host).

### 20.6 [P1-6] Supervisor is trusted TCB; control channel authenticated

- §10 row and §1.1 corrected: supervisor runs as host operator uid
  and constructs binds/namespaces — **supervisor compromise =
  confinement failure for its cage** (still no broker secrets: gate
  is a separate process). Blast radius stated honestly.
- Supervisor↔gate control channel (§3.5): per-cage HKDF subkey
  `cage-control` (supervisor-derived, §20.14 key table), delivered to the gate over
  the spawn socketpair (never env, never argv, never logged); every control message carries
  HMAC over (cage_id ‖ seq ‖ payload). Exec tokens are gate-signed
  and bind the full canonical field set (§20.14 token encoding);
  supervisor verifies signature + all bindings + expiry before
  spawning sub-cage (shape-only check deleted).
- Spawn env for gate and supervisor built by the same deny-by-default
  scrubber as §5.1 (launcher env is operator input, still scrubbed
  for secret-shaped names so a leaked launcher env cannot ride in).

### 20.7 [P1-7] C4 receiptability matrix (normative)

| Event | Signed by | When gate absent/down |
|---|---|---|
| Gate allow/deny verdict | gate | n/a (gate is the decider) |
| Approval consumed/discharged | gate | n/a |
| `cage.start` probe/setup outcome | supervisor-attested statement, countersigned by gate when reachable; **unsigned + labelled `supervisor_attested` when gate unreachable at spawn** | startup fails closed regardless (no gate → no start) |
| Exec/http via gate channels | gate | channel dead → agent IO fails, no receipt possible (labelled gap) |
| Kernel/netns denials (direct dial, denied syscall) | **none Phase 1** (silent by construction) | seccomp-notify receipts Phase 2 |
| Overload shed | gate, **aggregated** per-minute count receipt beyond cap (not per-call) | — |
| Signer outage denial | unsigned denial receipt with `signer_unavailable` marker (existing behaviour) | — |

Errata: §0.3 "every denied attempt… signed receipt" and §2.5
"failure yields a cage.start denial receipt" are superseded by this
matrix. ADR citations corrected: enforce-only shadow = ADR-CAGE-012,
receipts = ADR-CAGE-013 (was swapped in §0.2/§7).

### 20.8 [P1-8][P2-10/11/18] Slice falsifier mapping, handshake, framing

- **Falsifier map (normative):** every §9 CG-E row and §10 checklist
  row gains (slice, test name, host precondition, injection seam) in
  the S1 deliverable tables (§20.3). CG-E305 timeout / CG-E306
  truncation (exec) map to S4 tests; CG-E402 TLS / placeholder-injection
  rows map to S5 tests — each named at its slice exit; S0 scope expands to probes P1–P7
  (adds P7 systemd-run scope smoke). Probe-failure seam for
  `TestCageLimitsLadderRefuses…`: supervisor honours
  `AGENTID_CAGE_FORCE_PROBE_FAIL=<probe-id>` (test-only env, refused
  in release builds by build tag) — named here so the falsifier is
  implementable. CI-binding falsifier becomes local: cage-in-container
  equivalent (rootless container via bwrap host) labelled
  `synthetic/local` until a real ephemeral-runner run exists.
- **Handshake (§3.1 corrected):** transport is `SOCK_STREAM` unix
  socket only (dgram wording deleted). `SO_PEERCRED` returns creds
  in the **listener's** pid namespace (gate/host pids) — no ancestry
  walk (pid-reuse race); authentication = accept-time creds snapshot
  recorded on the connection + HMAC handshake transcript:
  `client_hello(cage_id, nonce_c)` → `gate_challenge(nonce_g)` →
  `client_proof=HMAC(K_client, cage_id‖nonce_c‖nonce_g‖mandate_digest)` →
  `gate_proof=HMAC(K_gate, nonce_g‖nonce_c‖cage_id)` → session key
  (HKDF subkeys, §3.1).
  Replay impossible: fresh nonces per connection, key per cage.
- **fd lifecycle (normative table):** pre-exec supervisor fds
  (gate socket listener, memfd key) are close-on-exec except: stdio
  (0,1,2 to agent), gate-socket *path* (bind-mounted, §4 — agent
  opens it fresh post-Landlock), shim listener fd introduced by
  shim itself. Embedded stub fd 3 is the **launch channel**
  (stub↔supervisor), consumed and closed by supervisor before agent
  exec; the agent never inherits a pre-Landlock fd. Ledger of fds
  at exec asserted by S2 falsifier (exact fd set in /proc/self/fd).
- **Framing (§3.1/§3.4 reconciled):** max frame 16MiB wire;
  `body_b64` cap 8MiB (≤10.7MiB encoded — fits); stream frames =
  `u32be len ‖ u8 type ‖ payload`, types DATA/FIN/RST; idle timeout
  120s default, connect timeout 30s (§20.8 timeouts above).

### 20.9 [P1-9][P2-12..17,19][P3-20/21] Fidelity downgrades + remaining resolutions

- **Evidence errata (downgrades to OPEN CHECK, resolving slice in
  brackets):** systemd-run load-bearing use (§8 R2) → OPEN CHECK
  [S0 P7 probe]; go-landlock license "(MIT, official-track)" →
  license text OPEN CHECK [S0, blocks vendoring]; CVE-2026-54316
  attribution → "S2-reported (verify at S5)"; seccomp-notify latency
  → TARGET-UNMEASURED [S4]; `bwrap` SPDX already gated (§11) ✓.
  pidns-collapse tense fixed: unproven until S6 falsifier, death-fd
  fallback pre-stated (no assertion anywhere else).
- **Credential flow unified (§3.4/§5):** permit concept **deleted**.
  One normative flow: placeholder substitution at egress proxy —
  per-request, exact (scheme,host,header) match, header names
  compared lowercase-canonicalised, real credential fetched/exchanged
  fresh by gate per request (no replayable token in cage), expiry =
  min(injected credential TTL, mandate). §3.6 sketch gains fields:
  `effect_class`, `ci_oidc` (audience/issuer), placeholder bindings;
  full schema deliverable moves to **S0 exit** (pre-S1).
- **Exec matching (§3.3 pseudocode, normative):** request argv[0]
  normalised by basename for prefix matching, but binary path must
  resolve inside the allowlist entry's directory; winner = longest
  matching prefix; ties → most restrictive decision
  (deny > allow — no prompt tier Phase 1, §20.11-N6), timeout = min, gate_access deny wins,
  env additions = winner's only (no merging). Shell-operator scan:
  reject if any arg contains unquoted metachars `;|&><\`$` newline
  (substring scan, specified) unless rule explicitly sets
  `interpreter: true` (receipt flags interpreter equivalence +
  sub-cage gets stricter FS rules). `effect_class` comes from the
  winning rule, required field.
- **Env scrub (§5.1 canonical):** always-deny exact names:
  `LD_PRELOAD, LD_AUDIT, LD_LIBRARY_PATH, LD_DEBUG, DYLD_*,
  PYTHONSTARTUP, PYTHONPATH, PYTHONHOME, NODE_OPTIONS, BASH_ENV,
  ENV, ZDOTDIR, GIT_SSH, GIT_SSH_COMMAND, GIT_CONFIG, GIT_DIR,
  GIT_WORK_TREE, SSL_CERT_FILE, SSL_CERT_DIR` + patterns
  `*_TOKEN, *_SECRET, *_PASSWORD, *_PASSWD, *_API_KEY, *_APIKEY,
  AWS_*, GOOGLE_*, AZURE_*, KUBERNETES_*, *_SID_TOKEN_REQUEST*,
  `*_REDIS_URL`, `REDIS_URL`, `*_REDIS_PASSWORD*`, `REDIS_PASSWORD`, `*REDIS_USER*`, `*DATABASE_URL*` (deny wins over allowlist; mandate may
  only *remove* allowlist entries, never un-deny patterns).
  Separate env builders: agent env, exec-child env (scrubbed +
  rule-approved additions only), supervisor/gate spawn env (§20.6).
- **FS jail (§4 additions):** mount flags normative: propagation
  `MS_PRIVATE|MS_REC` on all binds (locked), `nosuid,nodev` on rw
  binds + tmpfs, `ro` root still honours nosuid. `/run` and
  `/var/run`: tmpfs overmount (empty) except agentid socket dir
  bind — host sockets unreachable, falsifier connects to
  `/run/host-service.sock` etc. `/dev`: null/zero/full/random/
  urandom/tty + `ptmx`→fresh devpts (gid=0, ptmxmode=0666
  labelled; pty allocation smoke in task suite).
- **Setup order (§2.2 corrected):** userns → cgroup join (via
  delegated subtree path kept reachable pre-pivot; cgroup2 not
  mounted in cage) → mount ns binds/tmpfs → pidns (shim pid1; signals
  supervisor→pid1-shim host pid directly, never over the gate
  channel, §20.14) → netns (lo up for shim, §20.2) → Landlock
  (§20.1/20.3) → seccomp (§20.3) → dumpable=0 → scrubbed exec.
  `--agent-is-pid1` flag deleted (§20.11-N9); readiness verified
  pre-exec by shim handshake (§20.14); `/proc/<pid>/status` NSpid
  depth as probe, mismatch = cage.start failure (pre-exec, §20.15
  actor order governs).
- **Packaging (§11 completed):** linking decision at S0 (prefer
  static libseccomp; else documented runtime `.so` dependency +
  glibc floor in release notes); version pins table required at S3
  exit (go-landlock, libseccomp-golang, bwrap if used) + SBOM entry;
  companion discovery = executable-dir relative paths only (never
  PATH), supervisor binary digest verified against launcher-pinned
  manifest before exec; license gate precedes any bwrap vendoring,
  replicate-in-Go fallback triggers at S1 start if unverified;
  oracle diff covers propagation + signal semantics checklist, not
  mount table only.
- **decide() extraction guard (§3.4/§14):** S5 exit requires shipped
  MCP regression suite (P11/P12 truth tables + gate falsifiers)
  green post-extraction, in addition to §3.2 parity falsifier.
- **Xref/wording errata:** ADR-012/013 swap fixed (§20.7); CG-E107
  row added to §9 (CPU rung unavailable + no waiver → refuse start,
  `require_limits` sketch field per §20.4); §0.2 "one release binary
  shape" → "two binaries, one release"; single authoritative
  transport = SOCK_STREAM (§20.8).
- **Residuals labelled (§10 additions):** exec-service child side
  effects via workspace writes are shape-tainted but content-
  unreceipted (Phase-2 candidate: workspace diff hashing);
  agent stdio forwarded unchanged — terminal escape/prompt
  spoofing toward the operator is a labelled residual (optional
  sanitizer Phase 2; `cage run` prints a one-line warning when
  attached to a tty).

### 20.10 Slice exit deltas from v2.0 §12

- **S0** gains: schema freeze (§20.9 fields), systemd-run probe P7,
  libseccomp linking spike, go-landlock trial build (cgo shape
  answered), license verification for any vendored dep.
- **S1** gains: dumpable step, named real-agent task falsifier
  (§20.2 — binary+version pinned here). Landlock EXECUTE
  allowlist (§20.1) + normative seccomp/Landlock tables (§20.3)
  are **S2-exit** deliverables per §20.1/§20.3 falsifiers (S1
  measured: Landlock grants EXECUTE layer-wide via the `/` rule
  (union semantics) — per-path EXECUTE denial does not exist in
  S1; noexec mounts are the interim generated-code barrier;
  errata to the earlier S1-gains line recorded at S1 review).
- **S2** gains: fd-set exactness assert (§20.8), `/run` mask +
  propagation falsifiers (§20.9).
- **S4** gains: CG-E305/CG-E306 exec timeout/truncation falsifiers (§20.8 map as corrected).
  (§20.5 egress falsifiers live in S5 — see §20.12.)
- **S5** gains: shipped-suite-green post-extraction gate (§20.9).
- **S6** gains-or-fallbacks: pidns-collapse falsifier decides
  death-fd path (no assertion either way until run).

### 20.11 Re-review amendments (2026-12-29, fix-all round)

Resolves re-review findings N1–N10 and the partial dispositions of
the remaining findings. Where §20.11 conflicts with §20.1–20.10
or §0–§19, §20.11 governs; §20.11-N8 lists in-place errata applied
to the base text in the same commit.

**N1 — `clone3` denied outright Phase 1.** Classic seccomp cannot
inspect `clone_args` (pointer argument; no dereference allowed), so
flag-mask filtering applies to `clone` only (scalar flags word,
mask excludes `CLONE_NEWUSER|NEWNS|NEWNET|NEWUTS|NEWIPC|NEWCGROUP|NEWPID`).
`clone3` is denied with `EPERM` for agent/shim profiles in Phase 1
(runtime breakage risk is OQ7-tracked at S1: Go runtime clone3
fallback to `clone` must be measured; if a required runtime cannot
fall back, that runtime is out of cage scope until seccomp-notify
lands). Falsifier: `clone3` with namespace flags and plain `clone3`
both denied; `clone` with `CLONE_NEWNET` denied, plain `clone`
allowed. Errata: §10 clone3 row and OQ7 updated to match (deny, not
"denied Phase 1 (no errata)" ambiguity resolved toward deny).

**N2 — Credential flow unified; permit deleted everywhere.**
§20.8's "one-shot permit rows map to S4/S5 tests" is superseded:
there is no permit mechanism. Normative flow (only): placeholder
substitution at the egress proxy — agent sends placeholder value
upstream through gate; gate replaces it per-request with a freshly
exchanged/attested real credential for the exact (scheme, host,
header) binding. Captured upstream requests carry the *real* credential
only between gate and destination; replay value outside that hop is
the destination's bearer-token risk, labelled. `credential.acquire`
channel is **removed** as an agent-facing channel; credential
acquisition is gate-internal during proxy forwarding. DPoP: gate
signs per-request DPoP proofs with gate-held keys when the
destination requires it (proof bound to htm/htu/iat/jti; jti single
use tracked by gate). S5 scope amended: placeholder injection +
per-request exchange/DPoP signing (no permit issuance).

**N3 — Egress shim destination extraction specified.** (SUPERSEDED actor model by
§20.14: gate parses raw head, shim forwards uninterpreted.)
The shim is not a dumb byte bridge for CONNECT: it parses the
proxy request line. `CONNECT host:port HTTP/1.1` → opens gate
stream with `http.connect{host, port}`, replies `200` to client
only after gate accepts, then tunnels bytes. Absolute-form
requests (`GET http://host/path`) → one `http.request` frame per
request (method, url, headers array, body) — shim never invents a
destination. Raw TCP with no proxy handshake → `502` close (fail
closed, labelled: proxy-ignorant agents unsupported Phase 1).
Loopback correction: lo is netns-wide once up; the agent can reach
the shim listener (intended) and nothing else listens on lo inside
the cage (gate socket is a filesystem path, not TCP). "Shim only"
wording withdrawn.

**N4 — SNI peek state machine + honest residual.**
Gate-side peek for blind tunnels: buffer ClientHello bytes across
stream frames up to 16KiB / 10s deadline, reassembling fragments;
parse SNI from the reassembled hello **before forwarding any
bytes**. Dispositions: SNI present → must equal allowlisted exact
host for the CONNECT destination IP/port pair, else close+receipt.
ECH extension present → deny tunnel (cannot verify; buffered path
remains available). First byte ≠ 0x16 (non-TLS) → deny blind
tunnel. Residual (rewritten honestly): SNI is agent-controlled
plaintext; a compliant-but-malicious agent can CONNECT to an
allowlisted IP with honest SNI then speak a different vhost inside
TLS — invisible to blind gate. Mitigation labelled: sensitive
destinations MUST use gate-terminated buffered path
(injectHosts), where Host is gate-verified; blind tunnels are for
allowlisted IP:port pairs where IP-level trust is acceptable.
Falsifiers: fragmented hello, ECH hello, non-TLS bytes, SNI
mismatch — each close+receipt.

**N5 — One rule for receipts when the gate is absent.**
Supervisor-attested local log is the single mechanism: append-only
file outside the workspace (`<cage-run-dir>/supervisor.log`,
fsync per entry), entries HMAC'd with the per-cage key (§20.11-N6
distribution). Timeout/watchdog/handshake/spawn failures write
there at occurrence; gate countersigns + anchors the log digest
into the receipt chain on next contact (`cage.start` receipt
references log head digest — until then it is labelled
`supervisor_attested`, never "signed"). §20.4's "+ receipt" and
§9 CG-E106/CG-E109 rows are amended to this rule. No actor ever
claims a gate signature it cannot produce.

**N6 — Exec matching: any matching deny wins.**
Evaluation order (normative): (1) collect all rules whose prefix
matches argv (after argv0 basename normalisation + binary-path
directory check); (2) if any matching rule decides `deny` → deny,
regardless of prefix length; (3) else longest matching `allow`
wins; ties among allows → smallest timeout, gate_access deny wins,
env = winner's additions only. `prompt` decision **removed** for
Phase 1 (no prompt surface exists; ADR-CAGE-001 allowlist-only
stands). Interpreter entries (`interpreter:true`) are receipted
with a warning flag and run in the stricter sub-cage variant;
direct-exec'd interpreters remain confined-but-unreceipted per
§20.1 residual. Falsifier: short deny prefix + long allow prefix on
same argv → denied.

**N7 — Slice deltas completed.** §20.10 gains: **S3 delta** —
handshake transcript (§20.11-N10), fd lifecycle table, 16MiB frame
cap, shim↔gate channel, dependency pins frozen. **S7 delta** —
fd3 launch-channel topology, local-equivalent labelling (green
local run ≠ ephemeral-runner proof; external run owed at pilot).
§20.5 egress falsifiers move S4→**S5** (egress slice). §20.8
handshake/framing falsifiers owned by S3.

**N8 — Errata applied in place (this commit).** §3.6 sketch
`require_limits` default true + `limits_waiver` field; §10
supervisor row relabelled TCB; §0.2/§7 ADR citations corrected
(012=enforce-only shadow, 013=receipts); §9 gains CG-E107 row
(CPU rung unavailable + no waiver → refuse start); §0.2 "one
release binary" → "two binaries, one release"; §3.1 transport →
SOCK_STREAM only; §11 go-landlock "(MIT, official-track)" →
"license OPEN CHECK (S0)"; §2.4 pidns-collapse tense →
falsifier-gated wording; §20.8 permit-reference sentence deleted
(per N2). §20 claims of the form "added/corrected" below refer
only to these applied edits.

**N9 — Setup-order cluster resolved.**
- Actor per step (normative): supervisor pre-exec child does
  userns → **cgroup join** → mounts (root `make-rprivate|MS_REC`
  FIRST mount step, then binds) → pidns → netns+lo-up → Landlock →
  seccomp → dumpable=0 → scrubbed exec. Shim (pid1) duties: reap,
  forward SIGINT/SIGTERM it receives from **supervisor directly**
  (host pid kill to ns-init pid — no gate channel involvement),
  propagate exit code. Agent is never pid1 (shim always is);
  `--agent-is-pid1` flag deleted — supervisor verifies shim==pid1
  by construction (it exec'd it as ns init), no post-exec probe.
  Atomicity restored: all verification happens pre-agent-exec on
  the shim readiness handshake (shim signals ready only after its
  own checks), so "no agent ever runs on failed setup" (v2.0 §2.5)
  holds as amended.
- devpts: mount with `gid=0` (single-id userns mapping — gid 5
  unmapped would fail/weird; labelled deviation), `ptmxmode=0666`,
  `newinstance`; pty smoke in task suite.

**N10 — Editorial + leftover resolutions.**
- Loader enumeration: S0 probe enumerates concrete loader paths
  from `ldconfig -p` on the host (no globs in rules); list frozen
  into §20.1 at S1 exit.
- ptmx xref in §20.3 corrected to §20.9 (FS jail); phantom "§3.1
  values table" replaced by explicit timeout table in §20.8/N3
  (connect 30s, idle stream 120s, hello-peek 10s/16KiB).
- Handshake directionality: two HKDF subkeys from per-cage key
  (info=`cage-client` / `cage-gate`); symmetric same-key proof
  withdrawn. Key delivery: sealed memfd passed **only to shim
  processes** (supervisor→shim fd inheritance pre-exec, shim reads
  once and closes before spawning agent); agent never holds key
  material (§3.1 handshake as amended §20.14). fd table gains the
  memfd row with close-before-agent-exec assertion in S2's exact-set
  falsifier (probe agent; real-runtime fd sets measured, not
  asserted exact — labelled).
- Env patterns anchored: `*REDIS*` → `*_REDIS_URL, *REDIS_PASSWORD*,
  *REDIS_USER*`; match semantics: exact names case-sensitive,
  patterns are suffix/prefix globs as written, deny always wins
  over allowlist (allowlist may only drop entries). Proxy vars:
  scrub builder appends shim proxy vars **after** deny filtering
  (single writer, stated order).
- `greenpost` typo fixed (§20.10 S5 line). tty warning assigned to
  S1 (supervisor prints one line when stdout is a tty); exec-child
  workspace-write residual widened: direct agent writes are equally
  content-unreceipted — stated in §10 additions here, hashing
  remains Phase-2 candidate.

### 20.12 Slice delta corrections (from N7)

- **S3 gains:** handshake transcript + HKDF subkeys, fd lifecycle
  table + exact-set falsifier, 16MiB/B64 cap boundary tests,
  shim↔gate channel, dependency pins frozen.
- **S5 gains:** unified credential flow (§20.11-N2), redirect/SNI/
  header falsifiers (§20.5 as amended by N4), shipped MCP suite
  green post-`decide()`-extraction (already §20.9, restated as exit
  gate), SNI state-machine falsifiers.
- **S7 gains:** fd3 launch topology, local-equivalent labelling
  until an ephemeral-runner run exists (external evidence owed).

### 20.13 Consolidation spec (2026-12-29, re-review-3 fixes)

> Precedence: later section governs on conflict (§20.14 > §20.13 >
> §20.11 > §20.10 > §20.1–20.9 > §§0–19).

**Process topology (normative).** Three processes, one shim binary
in three roles played by *separate processes*: (a) **pid1-shim** —
ns-init, reaper, readiness signalling, forks (b) **egress-shim**
(loopback listener bridge, §20.2), (c) **mcp-shim** (stdio↔gate-socket
bridge, §6.4 custody), and (d) the **agent**. The
egress-shim is pid1-shim's child, never pid1 itself. Readiness:
pid1-shim writes one byte to the launch pipe (fd inherited from
supervisor, closed on agent exec) only after its own checks pass;
supervisor proceeds to exec agent only on that byte — atomicity
(§2.5) holds because the agent does not exist before readiness.
Signals: supervisor sends SIGINT/SIGTERM directly to the ns-init
host pid (kill(2) from host ns); pid1-shim forwards to agent
process group, escalates SIGKILL after 5s grace, propagates exit
code. Operator signals never traverse the gate socket.

**Key taxonomy (normative).** One per-cage **master key** (supervisor-
generated, 32B random; retained supervisor-side for cage lifetime,
zeroized at cage end, §20.14): HKDF-SHA256 derived subkeys —
`cage-client` (shim→gate handshake) (no `cage-gate` subkey exists — gate
authentication is by signature, §3.1),
`cage-control` (supervisor↔gate channel HMAC), `cage-log`
(supervisor.log HMAC). Distribution (least-privilege, §20.14 governs): supervisor derives
all subkeys and retains the master in supervisor memory for cage lifetime (zeroized at
cage end, §20.15); gate receives subkeys only
(`cage-client` verify, `cage-control`) via socketpair;
pid1-shim receives **only** `cage-client` via sealed memfd (closed
before forking agent; egress-shim gets that same subkey forwarded
by pid1-shim via post-fork pipe — agent never inherits any key fd,
asserted by S2 fd-set falsifier); supervisor holds
`cage-control`+`cage-log`.
Exec-token signing is **asymmetric**: gate private key (long-term,
per-deployment, pinned by digest in mandate bundle) signs; supervisor
verifies with pinned public key. Token canonical bytes and nonce store: **§20.14 governs**
(full field list incl. cage_id/binary/timeout/gate_access/
effect_class, u64be expiry, length-prefixed encoding, cage-lifetime
nonce retention; the earlier cross-restart replay claim is
withdrawn — supervisor death = cage death, §20.14). Test vectors
at S4.

**Shim request parsing (gate-authoritative).** Shim forwards the
raw request head to the gate; the **gate** parses and decides:
CONNECT authority or absolute-URI, userinfo (`@`) rejected,
missing port → scheme default (443 https / 80 http), CRLF in any
header line rejected, duplicate single-value headers rejected.
Gate replies accept/deny frame; shim returns `200` to client only
on accept, `502` on deny, then tunnels (CONNECT) or forwards the
buffered response verbatim (absolute-form, **no redirect
following** — 3xx returns to agent for re-checked re-request).
Raw TCP without a proxy handshake: shim closes with `502` and
logs via gate error frame (destination unknowable — fail closed).
Shim holds no allowlist logic and no keys beyond its HKDF client
subkey (handshake only).

**SNI peek state machine (blind tunnels).** States: ACCUMULATE
(buffer ≤16KiB, ≤10s deadline across stream frames) → PARSE
(ClientHello SNI extraction) → BIND (SNI lowercase-IDNA must equal
the CONNECT host passed gate validation, else close+log) →
FORWARD. Transitions: ECH extension present → deny (labelled);
first byte ≠ 0x16 → deny; absent SNI → deny (buffered path only);
overflow/timeout/parse-fail → close + supervisor.log entry.
BIND compares against the *gate-validated* CONNECT host (post-DNS
pinning), never a second lookup. Residual (stated plainly): SNI is
agent-controlled plaintext; compliant-stack vhost selection is
bound, malicious-stack SNI lying reaches only the pinned IP's
vhost — sensitive destinations must use the gate-terminated
buffered path (§20.5), labelled there.

**Receipt rule when gate absent (single rule, supersedes §20.4/§9
wording).** Supervisor-attested local log (`supervisor.log`,
append-only, fsync per entry, HMAC with `cage-log` subkey) is the
only record produced by timeout/watchdog/handshake/spawn failures
at occurrence. Entries are anchored into the signed chain on next
gate contact (cage.start receipt references log head digest); if
the cage never contacts a gate again (no-gate-no-start cases),
entries remain `supervisor_attested` forever — labelled, never
upgraded to "signed". §9 rows CG-E106/CG-E109 and §20.4 watchdog
wording amended in place to this rule.

**Exec gate_access + effect_class (normative).** After deny-wins
(§20.11-N6): among matching allows, longest prefix wins for
argv/timeout/env; `gate_access:false` on **any** matching rule
(allow or deny) wins globally — exec child never receives the gate
socket when any matched rule forbids it. `effect_class` is a
required field on every allowlist rule (sketch §3.6 amended);
deny receipts carry the denying rule's effect_class, allow
receipts the winner's. Interpreter rules (`interpreter:true`)
additionally receipt-flag `interpreter_equivalence:true`.

**Frame semantics.** Length prefix = payload length **including**
the 1-byte type, excluding the 4-byte header. Buffered upstream
responses >16MiB wire cap: gate truncates at cap, returns
`truncated:true` head, receipts the truncation (no continuation
frames Phase 1).

**Env canonicalisation additions.** Deny patterns anchored to
avoid substring false-positives: bare names `TOKEN, SECRET,
API_KEY, REDIS_URL` added explicitly alongside `*_TOKEN` etc.;
`*REDIS*` free substring deleted. Probe-fail seam:
`AGENTID_CAGE_FORCE_PROBE_FAIL` is read by the **supervisor itself**
pre-scrub (launcher env), never forwarded into any child env —
interaction stated here (F8).

**FS jail additions.** Workspace EXECUTE: workspace mount is
`noexec` by default; `workspace_exec:true` in mandate permits
EXECUTE on workspace paths **subject to the §20.1 allowlist**
(binaries outside the list still cannot exec — flag widens paths,
never the binary list). Mount order actor table: supervisor child
steps 1–8 (userns→cgroup→make-rprivate→binds→tmpfs masks→pidns→
proc remount→netns/lo→landlock→seccomp→dumpable→exec shim);
procfs mounted only after pidns creation (fresh /proc shows cage
pids only).

**Falsifier additions.** S1: clone3-deny + clone-mask probes,
fd-set exactness for
probe agent + key-fd absence for agent. S3: shim CONNECT-deny/
raw-TCP-502/userinfo rejects, HKDF transcript
vectors, frame-boundary (body at cap±1), upstream-truncation
disposition. S4: exec token replay (same nonce twice → second
denied), long-allow vs short-deny, gate_access global-deny.
S5: SNI absent/ECH/fragmented/mismatch transitions, placeholder
replay across hosts denied (binding is exact triple), DPoP proof
replay (jti reuse) denied at gate.

### 20.14 Consolidation spec (2026-12-29, re-review-4 consolidation)

> Precedence: later section governs on conflict (§20.14 > §20.13 >
> §20.11 > §20.10 > §20.1–20.9 > §§0–19).

**Shim topology (normative, resolves two-shim ambiguity).** One
shim binary, three shim processes plus the agent: supervisor forks **pid1-shim** (ns
init: reaper, readiness signalling, signal forwarding) which forks
the **egress-shim** (loopback listener bridge), the **mcp-shim**
(stdio↔gate-socket bridge, §6.4 custody), and the **agent**.
Key custody (least-privilege, normative): supervisor derives all
HKDF subkeys from the master (master retained in supervisor memory
for cage lifetime for shim-respawn re-derivation, zeroized at cage
end, never forwarded); pid1-shim receives **only** the `cage-client`
subkey via sealed memfd (pre-exec, read-once, closed by pid1-shim
before forking agent) and forwards that same subkey to the
egress-shim and mcp-shim via post-fork pipes (both close all other
fds). No holder can derive another holder's subkey from what it
received; the two shim processes share `cage-client` by design
(both are gate clients, neither can derive gate/control/log keys).
Agent inherits stdio only. Readiness: pid1-
shim writes one byte on the launch pipe (supervisor↔shim fd,
inherited by shim only, closed before agent exec) after its own
checks; supervisor execs nothing until that byte (agent forked by
pid1-shim on readiness — atomicity §2.5 holds: no agent before
ready). Signals: supervisor kills ns-init host pid directly;
pid1-shim forwards SIGINT/SIGTERM to agent group, escalates
SIGKILL after 5s grace, propagates exit code. No signal ever
traverses the gate channel.

**Key bootstrap (normative, least-privilege).** The supervisor
generates the 32B master key in its own memory and derives HKDF-
SHA256 subkeys (`cage-client`, `cage-control`, `cage-log`), then
distributes **subkeys only** — the master is
retained only in supervisor memory for cage lifetime (shim-respawn
re-derivation), zeroized at cage end, and never forwarded:
gate ← {cage-client (verify proofs), cage-control} + gate asymmetric
signing key (pinned public half, §20.14) over the supervisor↔gate socketpair (fd possession
at spawn is the bootstrap auth for that first frame; socketpair
created by supervisor before gate spawn, both ends inherited fds,
never a path); pid1-shim ← {cage-client} only, via sealed memfd;
egress-shim ← {cage-client} only, forwarded by pid1-shim (supervisor-
derived; pid1-shim holds no master to derive from) via post-fork pipe
(pid1-shim closes its memfd copy after reading the subkey; the subkey itself is
retained in pid1-shim memory for cage lifetime for respawn re-delivery, §20.15); supervisor keeps {cage-control, cage-log};
agent gets nothing. No pid1 keypair exists: memfd possession at fork
is the authentication (supervisor forks pid1-shim; the read end dies
with the shim), so there is no long-term pid1 private key to protect
or rotate. Exec-token signing key is the gate's long-term asymmetric
keypair (per-deployment; supervisor verifies with the public half
pinned by digest in the signed mandate bundle — provenance is the
bundle signature chain, not the manifest alone). No holder can
derive another holder's subkey from what it received.

**Shim HTTP conversion (normative).** The shim does no policy
parsing: it scans only for the `

` head boundary (framing),
reads ≤64KiB head within 10s, and forwards the raw head bytes in an
`http.head{stream_id, raw_head_b64}` frame (stream_id allocated
by shim, echoed by gate on every frame of that stream). **Gate is
the sole parser/validator**: CONNECT authority or absolute-URI
extraction, userinfo rejection, missing-port defaults (443/80),
CRLF and bare-LF rejection, Content-Length+Transfer-Encoding both
present → reject, Host header ≠ absolute-URI host → reject,
duplicate single-value headers (incl. duplicate Content-Length or
duplicate Host) → reject, header names compared
lowercase-canonicalised. Differential closed by construction: the
shim's boundary scan is framing only, and any head the gate's
parser rejects is denied regardless of shim interpretation. Gate
replies `http.head_decision{stream_id, accept}`; shim then replies
`200 Connection Established` (CONNECT, tunnels DATA frames both
ways) or streams the request body (absolute-form: shim de-chunks
client chunked bodies into DATA frames; gate de-chunks upstream
chunked responses into DATA frames; shim re-chunks to client —
streaming CONNECT is verbatim bytes after accept). Truncated
flagged responses carry `x-agentid-truncated: 1` to the client so
length semantics are never silent. Absolute-form
responses travel as gate `http.response_head{stream_id, status,
headers}` frames followed by DATA frames; the gate builds the
upstream request from the validated head + DATA body (hop-by-hop
headers stripped, injected credential applied) so request framing
is gate-authoritative end to end. `Expect:
100-continue`: shim waits for head_decision, then emits `100
Continue` itself. Keepalive: sequential requests per connection,
each independently gate-decided on its own stream_id. Raw TCP with
no proxy handshake: shim closes `502` + error frame to gate
(logged there). Body cap 8MiB buffered path; streaming CONNECT has
no body cap (byte-count receipted, idle timeout 120s).

**SNI peek completion.** Transitions: ACCUMULATE (≤16KiB, ≤10s) →
PARSE → BIND → FORWARD. Absent SNI → deny tunnel + gate
`http.decision` deny receipt (`CG-E402`; buffered path remains).
Overflow/timeout → close + gate deny receipt (gate is present — it
is peeking; supervisor.log only if the gate connection itself is
dead, §20.11-N5 rule). Malformed hello → deny + receipt (`CG-E402`).
ECH present → deny + receipt (`CG-E402`). BIND compares SNI
(lowercased, IDNA-canonicalised by gate) to the **CONNECT host as
validated by the gate pipeline** (post-DNS-pinning), not to a
resolved IP; mismatch → deny `CG-E402` + receipt.
Falsifiers: fragmented hello across frames, ECH hello, absent SNI,
oversize hello, SNI≠CONNECT host, non-TLS first byte.

**Exec token encoding + nonce store (normative).** Canonical token
bytes: for each field of [cage_id, resolved binary path,
argv0..argvN joined by `\x00` as one field, canonical cwd,
env-hash, timeout_ms (u64be), gate_access (one byte 0/1),
effect_class, expiry-unix-seconds (u64be), nonce] →
`u32be(len) ‖ bytes`, concatenated; signature =
gate-sign(canonical) with the gate asymmetric key (§20.14 key
table: public half pinned by mandate-bundle digest). env-hash =
SHA256 over `k=v\x00` entries sorted by key of the exact exec-child
env map the supervisor built. Supervisor verifies signature,
expiry, and nonce-unseen before spawn. Nonce store: supervisor
in-memory seen-set, each acceptance appended+fsynced to
supervisor.log **before** spawn ack; retention = cage lifetime
(supervisor restart = cage death per §2.4, so no cross-restart
replay scenario exists to seed from — the earlier "seeded at
startup" wording is withdrawn). Probe-fail
seam (`AGENTID_CAGE_FORCE_PROBE_FAIL`): read by supervisor from its
own pre-scrub env at startup, never copied into any child env
builder output; release builds refuse the variable outright
(build-tagged check).

**Frame semantics.** Length prefix = payload length **including**
the 1-byte type, excluding the 4-byte header. JSON control frames
carry type `0x01` (stream_id in payload where applicable); stream
DATA/FIN/RST types `0x02/0x03/0x04` carry `u64be stream_id`
immediately after the type byte, before payload.
Client→gate oversize frame → close + CG-E201. Gate→upstream
buffered response larger than cap → truncate at cap with
`truncated:true` receipt flag (no continuation Phase 1); CONNECT
tunnels stream unbounded byte counts (receipted totals).

**gate_access global rule.** Any matching rule (allow or deny)
with `gate_access:false` removes gate-socket access from the exec
child — evaluated independently of prefix length, before winner
selection. Mechanism: the supervisor creates a connected socketpair
end at exec-spawn time and passes it as an inherited fd
(authentication = fd possession + exec-token binding recorded at
spawn; the gate accepts that fd's stream without a client
handshake because the supervisor — not the agent — created it).
Agent-spawned processes never receive this fd; direct gate-socket
connects from non-shim pids are closed with `CG-E203`
unexpected_peer (accept-time creds snapshot vs registered shim/
exec-child pid set). Deny receipt `effect_class` = denying rule's
`effect_class` if the deny entry is object-form
(`{"prefix":[...],"effect_class":"..."}`), else the allow winner's,
else literal `"exec"`. Sketch deny entries may be strings or that
object form; both shapes in §3.6 amended accordingly.

> **SUPERSEDED by §20.15 actor order** — retained as history.

**Actor order (§2.2 errata, superseded — see §20.15).** Supervisor pre-exec
child, in order: (1) unshare userns+mountns+ipc+uts+cgroup (pid/net
enter after maps, per §20.14 order); (2) write uid/gid maps
(setgroups deny first); (3) join delegated cgroup;
(4) `MS_PRIVATE|MS_REC` on `/`; (5) binds + tmpfs masks (§4 table
as amended); (6) fork pidns child (shim) → proc remount inside
pidns (never before — host PIDs would show); (7) netns + lo up
(shim listener); (8) Landlock restrict; (9) seccomp install;
(10) `PR_SET_DUMPABLE,0`; (11) scrubbed exec of shim. `/proc`
remount after pidns creation only. `loopback_tcp` sketch flag
**deleted**: lo is always up (shim needs it); in-cage agent↔agent
loopback TCP is a labelled residual (nothing listens except shim;
seccomp Phase-2 candidate to deny listen()).

**workspace_exec defined.** Mandate flag permits EXECUTE rights
on workspace paths **only for paths also on the §20.1 EXECUTE
allowlist** (scripts still denied unless allowlisted with
interpreter flag). Workspace mount is `noexec` otherwise; flag
never widens the binary list.

**Slice ownership corrections.** §20.5 egress falsifiers belong
to S5 (not S4); CG-E305/CG-E306 (exec timeout/truncation) belong
to S4; shim channel + handshake falsifiers belong to S3; S3 delta
already at §20.12 stands, S7 delta stands. §20.10 S4 bullet
corrected in place (see §20.12)
by this section where they conflict).

### 20.15 Channel custody + CONNECT disposition (2026-12-29, re-review-4 fixes)

> Precedence: later section governs on conflict (§20.15 > §20.14 >
> §20.13 > §20.11 > §20.10 > §20.1–20.9 > §§0–19).

**Who handshakes, per channel (normative).** Only shim processes
ever hold key material or speak the gate protocol as clients:

- **mcp-shim** (pid1-shim-forked bridge, §6.4): pid1-shim forks it
  and passes the `cage-client` subkey over a post-fork pipe (same
  delivery as egress-shim below); mcp-shim handshakes as the MCP
  client and bridges agent stdio ↔ gate socket. Plumbing: pid1-shim
creates a socketpair before forking the agent; the agent end is
inherited as fd 3 and the operator-pinned MCP client config uses
fd 3 as its transport (agent-spawned MCP servers bypass →
confined-but-unreceipted, labelled §6.4). The agent itself
  never handshakes and never dials the gate socket directly —
  agent-originated connections to the gate path are closed by the
  gate (`CG-E203` unexpected_peer) — the stdio bridge is the only
  respectable road, which is also what makes receipting exhaustive
  for MCP.
- **Egress-shim**: holds `cage-client` only (above); handshakes
  once per connection.
- **Exec children with `gate_access:true`**: receive the gate socket
  as an **inherited fd at spawn**: the supervisor creates a socketpair,
  passes the gate end to the gate over the control channel via
  SCM_RIGHTS in `exec.fd_register{exec_token, fd}` and the child
  inherits the other end — spawn-time possession plus the token
  binding recorded at registration is the authentication; no
  handshake is performed on that fd. Children spawned by the agent
  itself never inherit it; agent-originated connects to the gate
  socket path from non-shim pids are closed (`CG-E203`).
- **pid1-shim retention:** after forking egress-shim and mcp-shim
  and handing each its subkey copy, pid1-shim closes its memfd copy
  and zeroizes the memfd buffer; it retains **only** the
  `cage-client` subkey in its own memory for cage lifetime (never
  agent-visible; agent shares no address space with pid1-shim) so a
  respawned shim can be re-delivered a fresh copy over the fork pipe
  without involving the supervisor. Shim respawn = egress/mcp child
  only (pid1-shim death = cage death, §2.4; no supervisor rotation
  path exists — subkey rotation requires a new cage).

**CONNECT to injectHosts (normative disposition).** CONNECT
destinations split by mandate inject map: (a) host in injectHosts
→ gate **MITM-terminates** that tunnel: cage CA (generated by gate
per cage, private key gate-side only) issues a cert for the exact
SNI host; supervisor env builder adds the cage CA cert file path to
`SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`/`NODE_EXTRA_CA_CERTS` (best
effort per runtime, labelled — runtimes with pinned stores fail
closed, a labelled residual); gate injects credentials inside the
terminated TLS session per §3.4 step 4. (b) Host allowlisted but
not inject → blind tunnel (verbatim bytes, §20.14 SNI binding
applies). (c) Host neither → deny at head_decision. Bearer-only
APIs therefore work only via (a); clients that refuse the cage CA
fail closed with a receipted denial, never a silent bypass.

**Response framing completion (absolute-form).** Gate→shim
responses are `http.response_head{stream_id, status, headers}`
frames (headers as validated array, hop-by-hop stripped,
Content-Length recomputed after truncation decision) followed by
DATA frames and FIN. Body-length determination: Content-Length
from upstream head if present and valid; chunked upstream is
de-chunked by the gate into DATA frames (shim re-chunks to client
only for HTTP/1.1 chunked requests; otherwise Content-Length).
No-body statuses (1xx final, 204, 304, HEAD responses) synthesize
length 0. Trailers from upstream are dropped and receipted as
`trailers_dropped:N`. Keepalive reuse: a connection may carry the
next request only after FIN of the prior response; shim enforces
sequential stream_ids per connection.

**Clone mask completion.** `CLONE_NEWPID` joins the denied flag
mask for `clone` (§20.3 errata applied in place); `clone3` remains
denied outright (§20.11-N1). Falsifier extended: `clone(NEWPID)`
and `clone3(any)` denied in-cage.
(**Errata 2026-12-31, S1 measured:** inside-uid is 0 mapped to the
operator host uid, not 1000 (§2.2 step 1 superseded): execve clears
permitted capabilities for non-root euid, so a uid-1000 bootstrap
loses CAP_SYS_ADMIN before mounts; two-mapping subuid drop is S2
hardening. **Errata 2026-12-31, S1 measured on this host:** the clone3-deny
falsifier is superseded — glibc `pthread_create` issues clone3
(observed `runtime/cgo: pthread_create failed` under deny), and
classic BPF cannot dereference `clone_args` to flag-filter it.
clone3 is therefore allowed; the invariant is carried by the
clone flag mask + outright unshare/setns denies + inherited
Landlock/seccomp/mounts in any nested namespace. S1 falsifier:
unshare(NEWPID/NEWNET) → EPERM; clone3(zero-args) → EINVAL from
kernel validation.)

**Actor order (normative, §2.2/§20.14 errata).** One coherent
sequence, actor named per step: **supervisor pre-exec child**
(1) unshare userns+mountns+ipc+uts+cgroup (+pid+net entered by the
same clone flags word after uid/gid maps are written by the
parent); (2) join delegated cgroup; (3) make-rprivate + binds +
tmpfs masks; (3.5) CA step: wait for gate CA cert on control
channel, bind-mount ro at `/run/agentid/cage-ca.pem` (barrier:
agent fork blocked until mounted); (4) netns lo-up (entered at step 1's unshare; no
addresses added); (5) fork → child enters new pidns and, **still
running supervisor bootstrap code, remounts /proc** (mount must
precede seccomp — shim profiles deny `mount` thereafter);
(6) Landlock restrict_self; (7) seccomp install; (8) dumpable=0;
(9) exec pid1-shim binary (becomes pid1; Landlock+seccomp
inherited); pid1-shim then forks egress-shim + mcp-shim, signals
readiness on the launch pipe, then forks the agent. §2.2's earlier
step order is superseded by this table (errata banner at §2.2).

**Header placeholder extraction (normative).** Placeholder match:
header name compared lowercase-canonicalised; value trimmed of
optional whitespace; `Bearer` scheme matched case-insensitively;
exact placeholder digest compare after trim. Duplicate injected
header names (any case) → reject request. DPoP proofs (gate-signed
per §20.14 CONNECT disposition) bind `ath` = base64url SHA-256 of
the access token actually presented upstream.

**S6 receipt wording errata.** §12 S6 scope read (since corrected) "relayed
cage.start denials" — superseded: cage.start entries are
supervisor-attested supervisor.log records anchored by the gate on
contact (§20.15 receipt rule); S6 exit requires the anchoring
falsifier (log head digest appears in a signed cage.start receipt
after gate contact), not relayed signing.

### 20.16 Response framing + exec-child fd mechanism (2026-12-29, re-review-6 consolidation)

> Precedence: later section governs on conflict (§20.16 > §20.15 >
> §20.14 > §20.13 > §20.11 > §20.10 > §20.1–20.9 > §§0–19).

**Response framing (absolute-form buffered path).** Gate reads the
upstream response head first: Content-Length and
Transfer-Encoding both present → reject response (close + receipt,
`CG-E402` family). Chunked upstream is de-chunked by the gate into
DATA frames (shim re-chunks to client, §20.14). No-body statuses
(1xx final, 204, 304, HEAD responses): HEAD passes its
Content-Length header through untouched with zero DATA frames;
204/1xx-final synthesize `content_length: 0` in response_head (an
upstream `Content-Length > 0` on 204/1xx-final is protocol-invalid
→ reject response, close + receipt); 304 passes its Content-Length
through untouched with zero DATA frames (304 CL describes the
selected representation, not a body — RFC 9110; absent CL on 304
synthesizes `content_length: 0`, keepalive determinate); HEAD without Content-Length
synthesizes `content_length: 0` (HEAD has no body by definition, so
keepalive stays determinate); interim 1xx (non-final) responses are
consumed by the gate internally (counted in the receipt as
`interim_1xx:N`), never forwarded to the client;
keepalive reuse is allowed only when the response length was
determinate (CL present or synthesized-0) — close-delimited
responses (no CL, not chunked, not no-body status) are read to EOF
by the gate, buffered under the 16MiB cap, and the connection
closes after FIN (labelled `close_delimited:true` in receipt).
Trailers are dropped, counted in `trailers_dropped:N` on the
response_head frame (carrier defined here). Truncation at cap sets
`truncated:true` on response_head AND adds client-visible
`x-agentid-truncated: 1` header when the gateway still owns the
response head (buffered path only; mid-stream CONNECT truncation
is impossible by construction — no cap on tunnel bytes, totals
receipted).

**Exec-child gate fd (normative mechanism).** For `gate_access:true`
exec children the supervisor creates a socketpair at spawn: one end
inherited by the exec child (fd ≥3, the child's only gate road),
the other end passed to the gate over the supervisor↔gate control
channel via SCM_RIGHTS in an `exec.fd_register{exec_token, fd}`
frame before spawn proceeds. The gate registers fd↔exec-token
binding; authentication on that fd is spawn possession + token
binding recorded at registration — no handshake is performed or
needed on it, and the false "gate created it" phrasing is withdrawn.
Synchronization: supervisor waits for gate
`exec.fd_registered{exec_token}` ack over the control channel before
allowing the child to exec; frames arriving on a not-yet-registered
fd are closed with `CG-E203`.
Agent-spawned processes never receive this fd (only supervisor
spawns exec children).

**DPoP jti retention.** Gate-side jti cache: entries retained for
the proof validity window (5 minutes, gate-enforced exp−iat bound)
+ 60s clock-skew allowance, pruned lazily on insert; replayed jti →
deny + receipt. (Normative values; the falsifier asserts second use
within window denied.)

**CA delivery into cage.** Cage CA cert (gate-generated per cage,
private key gate-side only, destroyed at cage teardown) is bind-
mounted ro at `/run/agentid/cage-ca.pem` (§4 table amended by
inclusion here). **Sequence:** gate generates the CA at cage start
and writes the cert file into the supervisor tmpdir over the
control channel; supervisor bind-mounts it ro before agent exec
(actor-order step 3.5: after step-3 binds, before fork). Supervisor env builder appends
`SSL_CERT_FILE=/run/agentid/cage-ca.pem` (plus
`NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` same path) **after**
deny filtering as builder-appended exceptions — the §5.1 deny list
strips operator-supplied values for these names, the builder-owned
paths are then set. Runtimes ignoring env CA vars fail closed on
MITM hosts (labelled residual, falsifier: env-ignoring static
client denied at TLS).
