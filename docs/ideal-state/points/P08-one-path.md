<!-- Ideal-state point P8. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P8. There is exactly one path

**Rev 2026-12-25 (P8-A):** mechanical G1/G2 core implemented (coverage predicate + generated grades, doctor coverage, startup integrity refusals, env scrub, shadow bounds); R01/R02/R03/R04/R06/R07/R10/R11 remain `partial` — see `../specs/P08-one-path.md` §P8.10 for the honest per-requirement labels. §9 below is the pre-implementation snapshot.

**Impact:** core. **Invariants touched:** I1, I3.

### 1. Context and root
A gate the agent can go around is advisory on that path. The agent's authority today is its credential; if the agent holds any usable downstream credential - in its environment, files, inherited file descriptors, cloud metadata identity, another harness config - then the decision point is optional and the receipt proves only what happened to pass through it. Root: enforcement must live outside the agent process, and the agent must have no route to the effect except through it. This is the point where the product's claim is strongest or weakest, so it must be stated as a measured property, not a slogan.

### 2. Target behavior
Define, for each effect path, a **coverage predicate**:

> `Covered(p) := Custody(p) ∧ NoAlternateCredential(p) ∧ GateOnPath(p) ∧ ConfigIntegrity(p)`

- **Custody:** the only usable credential for the downstream is held by the broker (P9).
- **NoAlternateCredential:** the agent process cannot obtain an equivalent credential (environment, files, metadata endpoint, inherited fd, sibling harness config).
- **GateOnPath:** every agent request to the downstream passes the decision point (the broker executes, or issues the only usable lease), or the downstream is unreachable except through the broker.
- **ConfigIntegrity:** the agent cannot modify the gate binary, config, keys, or its own harness wiring; the gate verifies its effective config digest at startup.

Because `NoAlternateCredential` and `GateOnPath` (network part) are properties of the *deployment host*, the design defines **non-bypassability grades** and forbids claiming a grade the deployment has not demonstrated:

| Grade | Mechanism | Who guarantees it |
|---|---|---|
| **G1 Custody** | Broker holds the downstream credential; the configured secret names are absent from the agent environment; the agent never receives the secret | agentid core (mechanical) |
| **G2 + Scrub & config integrity** | Child process gets a cleaned environment; gate binary/config/keys are owned outside the agent's OS user; config digest pinned; reserved authority fields stripped | agentid core (mechanical) |
| **G3 + Egress allowlist** | The agent can reach only the broker (network policy or forward proxy); even an unknown credential is unusable | Deployment evidence |
| **G4 + OS confinement** | The agent runs under a separate user/namespace with no raw network; host inspection proves no alternate credential | Deployment evidence |

**No deployment is claimed at any grade today.** The table states who can guarantee each property once built; the mechanical parts of G1-G2 are the first rollout slices, and a grade is reported only from a generated coverage report, never inferred.

The design claims **I1 at the grade proven**, and the coverage report prints the grade. Unwired paths are defects: `agentid doctor coverage` enumerates harness descriptors (from the import matrix), tools per server, registrations, and downstream systems, and prints every consequential tool on an unbrokered path as `UNCOVERED` with an owner - never as a caveat in fine print.
*Alternatives rejected:* (a) claiming global non-bypassability because credentials are brokered - rejected: custody alone does not remove an environment copy or a direct network route; (b) in-agent hooks as the enforcement point - rejected: same trust domain (the manifesto's anti-pattern 1); (c) per-tool proxies only - rejected: wiring explosion (HLD D1).

### 3. Interfaces and data model
```go
type CoverageReport struct {
    Grade          string          // "G2" | "G3" | ...
    Paths          []PathCoverage  // one per (harness, tool, downstream)
    Uncovered      []UncoveredPath // defect entries with owner
    Excluded       []ExcludedPath  // with reason (non-consequential, out of scope)
    GeneratedAt    time.Time
    EvidenceDigest string          // inspection artifact digest, not a claim
}
type PathCoverage struct {
    Harness, Tool, System string
    Custody, Scrubbed, GateOnPath, ConfigPinned bool
    Grade string
}
// Gate startup refuses when: config/binary writable by the agent's user, digest mismatch,
// a configured credential name is present in the child env, or production uses a dev signer/attestor.
```

### 4. Invariants
- **NB1** No consequential effect without passing the decision point **on a covered path**.
- **NB2** The agent process holds no downstream secret: an environment/file-descriptor inspection test finds none of the configured secret material.
- **NB3** The agent cannot write the gate's config, binary, or keys; the gate refuses to start if they are writable by the agent's user.
- **NB4** Every configured consequential tool appears in the coverage report as covered (with grade) or uncovered (with owner); the report is generated, not hand-written.
- **NB5** A shadow trial never applies to an uncovered path and never to an irreversible effect class (conflict C1).
- **NB6** The gate's own effective config digest is recorded in the startup receipt (or log) and in each receipt's policy digest; a config change is visible.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Gate/broker down | The agent loses access by construction - no ambient fallback exists (at G2+); at G1, stated |
| Agent finds an alternate credential | The coverage check should have caught it: this is a G-grade failure; report it, do not claim I1 |
| Agent rewrites config | Gate refuses to start (writable-by-agent check) or digest mismatch denies |
| Harness has no spawn surface to bind a session | Listed as an uncovered path; tools there cannot be bound (HLD §4.14 open question) |
| Hook binary absent | The harness proceeds under its own permissions - stated gap; target: the harness config must fail closed or the path is uncovered |
| Egress not enforced | Grade stays G2; reported, never inferred upward |
| Prompt-injected agent tries to disable the gate | It cannot reach the config/keys; the attempt is recorded as a denial |
Blast radius: one host/agent at G1-G2; a compromised broker is P19's problem (live leases only).

### 6. Security and privacy
Threats: prompt injection (primary), compromised agent runtime, credential exfiltration, config tampering, downgrade to a weaker harness. Answers: external decision point, custody, environment scrub, config ownership + digest pin, reserved-key stripping, and a red-team acceptance test. Privacy: coverage reports contain harness/tool names and owners - internal operational data, not customer content; they must not embed secrets or downstream URLs with credentials.

### 7. Acceptance tests
Positive: in a deployment at G2, a red-team agent that tries to disable, bypass or rewrite the gate cannot reach downstream; an environment inspection shows no usable downstream secret in the agent process.
**Negative controls:**
- **NC1** A deployment with an extra copy of the downstream credential in the agent environment must be **reported uncovered/grade-failed** by the coverage check - the check must detect it, not pass it.
- **NC2** An agent-writable gate config must make the gate refuse to start.
- **NC3** With egress enforced, a direct connection from the agent to the downstream must fail; without egress enforcement, the report must say G2, not G3.
- **NC4** An unmapped consequential tool must appear as `UNCOVERED`, not silently absent from the report.

### 8. Rollout slices
- **S1:** environment scrub of child processes + reserved-key stripping (small, mechanical).
- **S2:** gate config/binary ownership check + config digest pinning + startup refusal.
- **S3:** `doctor coverage` report (from the shipped import matrix and registrations).
- **S4:** broker-executes path for static-key downstreams (no credential injection into the child at all).
- **S5:** egress allowlist deployment guidance + example; G3 evidence template.
- **S6:** OS confinement guidance (systemd sandboxing, containers, separate users) for G4.

### 9. Today vs target
Today [P]: routed MCP paths only; unwired paths uncovered. The `wrap` child inherits the parent environment by default (HLD §4.14 caveat); the hook surface is mapped-or-deny by default with `allow_unmapped` as a legacy opt-in (LIMITATIONS 2026-12-12); an absent hook binary lets the harness proceed under its own permissions. `doctor` reports wiring (tools/stages/downstreams, credential-env presence by name only), but no coverage-grade report exists.

### 10. Open questions
- How far can egress enforcement go in typical customer deployments, and is a forward proxy acceptable? *Owner: platform.*
- Can the harness host also host the broker (the strong boundary) in every target harness? *Owner: architecture; the HLD's gateway-default (D12) assumes yes.*
- What is the evidence format for G3/G4 (inspection artifact + digest) that an auditor can re-run? *Owner: security.*
- On hosts without OS-level confinement, is G2 enough to claim I1? *This design says: claim I1 at G2 only for paths where the inspected environment shows no alternate credential, and say so.*

---
