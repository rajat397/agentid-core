# Target completion design

**Status:** draft v0.1 · 2026-12-13 · design (not shipped)
**Scope:** the six remaining target items from [ideal-state-design.md](ideal-state-design.md) §9:
one signed pack across harnesses, central/hosted enforcement, multi-region evidence chains,
native HSM custody, the full per-harness import matrix, and behavior-derived classification.
**Sources:** this repository (code verified 2026-12-13 at `eec94bd`), `ideal-state-design.md`,
`LIMITATIONS.md`, `PROGRAM-STATE.md` (agent-identity), NIST NCCoE concept paper (DRAFT, Feb 2026),
and the ten-organization design-practices synthesis (`intent-work/design-agent/INVARIANTS.md`).
**Constraint:** the root module stays external-dependency-free; anything needing cgo or an SDK
lives in an `optional/` module (the `optional/spire` pattern) or behind a command seam.

---

## 1. Context and customer experience

The core gate is shipped: a credential-holding PEP validates an action envelope against a
signed mandate, mints dual-signed receipts, and an auditor verifies evidence offline. What is
missing is the *operational shell around it*: one artifact an operator can distribute, a
service that distributes it, an import path for every harness teams actually use, a custody
story for production keys, and a way to classify tools from evidence instead of declarations.

The customer experience we are designing toward:

- **Platform owner:** signs one mandate pack; every harness in the fleet enforces the same
  pack digest; the control plane distributes updates with a bounded staleness window and
  collects evidence; revocation propagates within the documented bound.
- **Developer:** runs one import command per harness; gets a draft mandate + tools registry
  from their existing config; nothing is silently widened.
- **Auditor:** receives per-region bundles with cross-anchors; verification is offline and
  never contacts the control plane; a fork is reported as a conflict, never merged.
- **Security owner:** gate signing keys live in a KMS or HSM; the HSM binding does not force
  cgo into the core; every key transition is a dual-controlled, recorded ceremony.

---

## 2. Requirements

### 2.1 Functional catalog (grouped by actor; exhaustive for this scope)

**Operator (pack distribution)**
- R1. Compile a mandate + tools registry + profile into one signed **pack** with a stable digest.
- R2. Project a pack onto each supported harness without widening authority.
- R3. Apply a pack to a harness directory and record the pack digest in every artifact.
- R4. Refuse a pack whose signature does not verify against an explicitly trusted key.

**Operator (control plane)**
- R5. Publish signed pack versions to a registry with monotonic versioning.
- R6. Distribute packs and status lists to gates with a max-age contract; gates keep last-good until TTL, then deny.
- R7. Route approval requests to channels and record envelope-bound signed approvals.
- R8. Index evidence uploaded from gate spools; never hold gate signer keys.
- R9. Document the combined revocation-propagation bound (§1.2 of the ideal-state design).

**Operator (keys and regions)**
- R10. Sign with a key held in an HSM through a command seam without cgo in the core.
- R11. Rotate keys with dual control and verifiable records (shipped) including HSM-held keys.
- R12. Keep per-region chains separate; prove continuity with cross-anchors; report forks as conflicts.
- R13. Supersede ADR D4 only with a ratified spec (this document) and a commissioned second region.

**Developer (harness import)**
- R14. Import each supported harness's config shape into a draft mandate + tools registry.
- R15. Reject unknown fields and unsupported shapes loudly (never partial-import silently).
- R16. Report per-harness projections and conflicts across harnesses.

**Security owner (classification)**
- R17. Propose effect stages from observed evidence; raising a stage is automatic, lowering requires a signed operator decision.
- R18. Review proposals with their evidence before they are applied.
- R19. Never classify a tool as read from its name or from server-declared annotations alone.

### 2.2 Non-functional requirements (quantified, or TBD-with-owner)

| Area | Requirement | Today | Target |
|---|---|---|---|
| Distribution staleness | Gate keeps last-good pack at most `bundle_max_age` (default **15 min**), then denies (D2) | n/a | enforced + metric `agentid.bundle_age_seconds` |
| Revocation bound | Combined propagation = status max-age (**300 s**) + clock skew (**30 s**) + refresh interval (mtime-gated) → documented bound **330 s** | partial (`status_file` mtime refresh) | documented and tested end-to-end |
| Pack apply | `pack apply` for one harness ≤ **2 s** p95 (local disk) | n/a | measured by benchgate-style harness |
| HSM sign | External sign p95 ≤ **250 ms** (local network HSM), timeout **10 s** hard | command signer shipped | same contract, HSM helper module |
| Classification evidence | Minimum **20** observed calls and **0** mutating observations before a read proposal; lowering always signed | annotations only (opt-in) | enforced in code |
| Import matrix | **10** harness shapes with strict parsers and one fixture each | 4 shapes (Claude settings, MCP JSON, VS Code, Codex TOML) | 10 shapes |
| Multi-region | Fork detection is exact (same region+seq, different hash ⇒ conflict); no silent merge ever | single region | specified here, not implemented |
| Security | Pack, status, approval, attestation all signature-verified before use; no implicit trust | yes for shipped paths | unchanged |
| Compatibility | Pack schema v1 is additive; existing bundles keep loading | yes | yes |
| Cost | Control plane: stateless distribution + one managed DB; evidence in customer-owned object storage | n/a | sized in §6 |

### 2.3 Goals

- Close the six target items with mechanisms, not intentions.
- Preserve the invariants that make the product honest: authority fields from operator config,
  fail-closed defaults, no verification call to our service, no overclaim in labels.

### 2.4 Non-goals

- Replacing the gate's local decision authority with the control plane (it never decides).
- Merging region chains (explicitly deferred by D4; §4.3 designs the alternative without adopting it).
- A second-language PQ verifier, or a certification claim: SOC 2 readiness evidence only, and no certification is claimed.
- Vendor-specific harness changes.

---

## 3. Entities and API

### 3.1 Pack (`agentid-pack/v1`)

```json
{
  "schema_version": 1,
  "mandate": { ... canonical mandate map ... },
  "tools": [ { "name": "...", "action": "...", "system": "...", "stage": "read", "allowed_args": ["..."] } ],
  "profile": { ... validation profile document ... },
  "projections": {
    "claude-code": { "entry": "hook", "settings_fragment": { ... } },
    "mcp-stdio":   { "entry": "wrap" },
    "mcp-http":    { "entry": "mcp-serve", "addr": "127.0.0.1:8090" },
    "generic-http":{ "entry": "hook-serve", "addr": "127.0.0.1:8099" }
  },
  "signature": { "alg": "ES256", "kid": "<fingerprint>", "value": "..." }
}
```

- **Pack digest** = `DigestSHA256(CanonicalJSON(unsigned body))`; recorded today in the applied
  harness descriptor and `PACK-DIGEST`. Recording it in `mcp.json` and in receipt decisions
  (`decision.pack_digest`) is target (open question 1), so evidence ties to a pack version only
  partially today.
- **Projection attenuation check (compile time):** each projection's implied ceiling (tool stages,
  systems, effects) must be ⊆ the pack mandate. A projection that would widen is a compile error.

### 3.2 Control-plane API (interface contract, public; implementation commercial)

```
GET  /v1/packs/{agent_id}/latest           → signed pack + ETag + Cache-Control
GET  /v1/packs/{agent_id}/{version}        → signed pack
GET  /v1/status/{list_uri}                 → signed status list (+ max_age)
POST /v1/approvals                        → create approval request (envelope digest bound)
GET  /v1/approvals/{id}                    → request state
POST /v1/approvals/{id}/review             → signed approval decision (reviewer key)
POST /v1/evidence/manifests               → evidence index entry (object URI + digest only)
```

Auth: OIDC bearer (operator) or mTLS (gate); every response signed. **No endpoint returns
private key material, and no verification path requires the service.**

### 3.3 Region and cross-anchor records (§4.3)

```json
{ "kind": "cross_anchor", "region": "eu-west-1", "head_seq": 41, "head_hash": "...",
  "tsa_gen_time": "...", "anchor_stamp": { ... }, "signatures": [ ... ] }
```

### 3.4 HSM helper contract (`agentid-pkcs11-sign`, optional module)

`agentid-pkcs11-sign --module /usr/lib/softhsm/libsofthsm2.so --token agentid --key-label gate
 --pin-env PKCS11_PIN? ` reads the canonical payload on stdin, prints base64url DER on stdout.
Same contract as any `signer_command` helper (§4.4).

### 3.5 Harness descriptor (§4.5)

```go
type HarnessDescriptor struct {
    Name       string   // "codex", "vscode", ...
    Detect     []string // candidate paths
    Parse      func([]byte) (map[string]MCPServerEntry, error) // strict
    Projection string   // "wrap" | "mcp-serve" | "hook-serve" | "hook"
}
```

### 3.6 Classification record (§4.6)

```json
{ "tool": "search_docs", "system": "srv", "declared_stage": "side_effect",
  "observed": { "calls": 42, "downstream_methods": ["GET"], "mutating_responses": 0 },
  "proposed_stage": "side_effect", "evidence_digest": "...", "approved_stage": null }
```

---

## 4. High-level design

### 4.1 One signed pack distributed across every harness

**Flow.** `agentid pack build` reads a mandate (JSON/YAML subset) + tools registry + profile (and an
optional projections file), validates, checks projections for attenuation, signs the pack, and
writes `pack.json`; `agentid pack verify` checks a pack against an explicitly trusted key. `agentid pack apply --pack pack.json
--harness claude-code --out DIR` verifies the signature against `--trusted-signer`, projects the
pack, writes the harness artifacts, and stamps `pack_digest` into each. `agentid pack verify
--pack pack.json --trusted-signer pub.pem` is the check-only form.

**Why this is not just `compile` with extra files.** The pack is the *distribution unit*: the
same digest appears in every harness artifact and in every receipt, so "which authority was in
force" is answerable across the fleet from evidence alone. Projections are the place where a
harness could accidentally weaken policy, so they are checked at compile time against the
mandate (⊆), not trusted.

**Harness projections ship in the core:** `claude-code` (hook settings fragment),
`mcp-stdio` (wrap), `mcp-http` (mcp-serve), `generic-http` (hook-serve). A harness without a
projection is reported, never guessed.

### 4.2 Central/hosted enforcement

**Role split.** The control plane is *authority distribution*, not *decision* or *verification*:

- Gates (customer-run) decide with the last-good signed pack; they mint receipts with their
  own signer keys.
- The control plane distributes packs, status lists and approval routing, and indexes
  evidence. It holds no gate signer key, so it cannot forge receipts.
- Verification is offline from bundles; the control plane is never in the verify path.

**Staleness contract.** Gates cache `{pack, fetched_at, etag}`; on each call `age = now -
fetched_at`; if `age > bundle_max_age` (default 15 min) the gate denies consequential calls
(D2) with a receipted `policy unavailable` denial. Refresh is background + on-demand with
conditional GET. A failed refresh never discards last-good.

**Status distribution.** Pull by default (`GET /v1/status/{uri}`, signed, max-age 300 s);
push webhook is an optional acceleration. The combined bound (§2.2) is documented and tested.

**Approvals.** Requests carry the envelope digest, delegation id, expiry and obligation.
Channels (Slack, ticket, IdP) deliver; approvals are signed by the reviewer key and bound to
the digest. The existing HTTP receiver (`/v1/approvals`, HMAC, OIDC) stays the gate-side
contract; the control plane is one possible front end that routes to channels.

**Evidence.** Gate spools (fsynced) → uploader → customer object store; the control plane
indexes manifests (URI + digest) only. It never becomes the system of record for receipts.

**Failure of the control plane.** Last-good until TTL, then deny; approvals unavailable means
threshold actions deny; status unavailable means max-age expiry denies. Nothing fails open.

### 4.3 Multi-region evidence chains (spec only; D4 remains in force)

**Invariant:** chains are per region and **never merged**. A bundle carries one chain per
region plus cross-anchors. A verifier reports:

- `valid` for a region when its receipt chain verifies and its head is anchored;
- `cross_valid` when each region's anchor is covered by a cross-anchor signed by the customer's
  anchor keys;
- `conflict` when two records claim the same `region+seq` with different hashes (exact fork
  detection; no fork choice is ever made silently);
- `gap` when a region's sequence jumps relative to its anchors.

**Cross-anchor-of-anchors.** Every N (default 100) regional anchor stamps, each region publishes
its head `(seq, hash, tsa_gen_time)` into a cross-anchor record signed by the customer's anchor
keys. Ordering across regions uses TSA `gen_time`, never local clocks. The record is itself
anchored (TSA or bucket) so cross-anchor history is tamper-evident.

**Why not merge-by-sequence.** Forked `prev_hash` with no fork choice breaks offline proof
(D4). This spec makes D4 supersedable *later*: to supersede, the founder requires (a) this
spec merged, (b) a real second region commissioned, (c) a pilot bundle with `cross_valid` and
an induced-fork test showing `conflict`. Until then D4 stands.

### 4.4 Native HSM custody

**Two tiers, no cgo in the core:**

1. **Core:** `signer_command` (shipped) is the HSM seam. Any HSM CLI plugs in.
2. **Optional module `optional/pkcs11`** (separate `go.mod`, like `optional/spire`): a small
   command `agentid-pkcs11-sign` implementing the helper contract above with a PKCS#11
   binding. Key material never leaves the token; the PIN comes from an env var only; sessions
   are opened, used (CKM_ECDSA with a SHA-256 digest), and closed per invocation, with
   `C_Finalize` in a defer and no PIN in argv.

**Config recipe** (documented, core needs no change):

```json
{ "signer_command": "/usr/local/bin/agentid-pkcs11-sign",
  "signer_command_args": ["--module", "...", "--token", "agentid", "--key-label", "gate"],
  "signer_command_public": "/etc/agentid/gate.pub.pem",
  "signer_command_kid": "hsm-gate-2026" }
```

**Key validation.** The helper's public key is P-256-checked at load (core already enforces
this for command signers). A token/key mismatch surfaces as an invalid signature at mint time,
which fails closed. Rotating an HSM key uses the shipped dual-control ceremony on the public
half; generating the key inside the token is an operator step.

### 4.5 Full per-harness import matrix

**Descriptors (strict parsers, one fixture each):**

| Harness | Shape | Projection |
|---|---|---|
| Claude Code | `.claude/settings.json` hooks (shipped) | hook |
| Claude Desktop / generic | `mcpServers` (shipped) | wrap / mcp-http |
| VS Code | `.vscode/mcp.json` `servers` (shipped) | wrap / mcp-http |
| Codex | `config.toml` `[mcp_servers.*]` (shipped) | wrap |
| Cursor | `.cursor/mcp.json` `mcpServers` | wrap |
| Windsurf | `mcp_config.json` `mcpServers` | wrap |
| Gemini CLI | `settings.json` `mcpServers` | wrap |
| opencode | `opencode.json` `mcp` (local/remote entries) | wrap / mcp-http |
| Continue | `config.json` `mcpServers` | wrap |
| Zed | `settings.json` `context_servers` | generic-http |

**Flow.** `agentid doctor --import-matrix --root DIR --out DIR` walks the known paths, detects
each harness, strictly parses it, and writes one draft per harness plus a conflict report
(same server name, different commands across harnesses). Unknown fields are errors
(`DisallowUnknownFields` on typed structs; the TOML subset already errors outside its grammar).
Each draft is stamped with a source digest and never enables anything: it is a dry run.

**Fixture discipline.** Fixtures are synthetic-but-shape-faithful, each labeled with where the
shape came from; a fixture that cannot be justified from a real client's schema is marked
synthetic in its header. No harness is claimed supported without a fixture and a round-trip
compile test.

### 4.6 Behavior-derived classification

**Evidence, never declarations.** Classification consumes receipts (which already record the
declared stage, the action, downstream status) plus, when available, observed downstream HTTP
methods from the gate's own call path. Tool names and server annotations are *not* evidence.

**Raising only.** `proposed = max(declared, observed_floor)` where `observed_floor` is:

- `read` only when: ≥20 calls, all downstream methods ∈ {GET, HEAD}, zero mutating responses,
  zero 5xx, and the tool is not in the deny list. Even then it is a *proposal*, applied only by
  a signed operator registry update.
- `write`/`side_effect` on any observed POST/PUT/PATCH/DELETE, any mutating response, or fewer
  than 20 samples (default remains side_effect).

Lowering a stage is impossible without a signed tools-registry update, which `rotate`-style
records keep auditable. `agentid classify propose --sink DIR --tools tools.json --out
proposals.json` prints per-tool evidence; `agentid classify apply --proposals ... --signer
key.pem --tools tools.json` requires the signature and refuses any proposal that lowers a
stage without an explicit `--confirm-lower <tool>`.

**Measurement.** Shadow diff: run the wrapper with proposed stages and compare verdicts
against current ones before applying; the promotion gate can require this report. False-read
rate (a tool classified read that later shows a write method) is a tracked metric with target 0.

---

## 5. Deep dives

### 5.1 Projection attenuation (pack)

A projection is a function from pack to harness files. The compile check builds the effective
constraint set for each projection (systems, effects, stage ceilings, stage allowlist, tool
actions, allowed args) and requires `effective ⊆ mandate` using the existing `AttenuationViolation`
machinery where the shapes are delegations, or a set-containment check on tool mappings.
Failure is a compile error naming the harness and the widening field. Test: a projection that
adds a tool or raises a stage fails to compile.

### 5.2 Staleness and revocation math

`age = now - fetched_at` (monotonic clock where available). Bound: a revoked delegation is
honored at most `max_age_status (300s) + skew (30s)` after its status list updates, plus the
gate's refresh interval, which is mtime-gated to the file's change. The design states this
bound in §1.2 and the test drives a fake clock through: fresh token → allowed; expired token →
denied with receipt; malformed refresh → last-good kept; past max-age → denied.

### 5.3 Fork detection

Inputs: per-region chains and cross-anchors. Index `(region, seq) → hash` from chain records and
from anchors. Any key with two distinct hashes yields `conflict` with both witnesses. No
longest-chain, no first-seen, no merge. Induced-fork test: duplicate one region's receipts with
a divergent branch and assert `conflict`, never `valid`.

### 5.3b Clock and ordering

Cross-region ordering uses TSA `gen_time` from verified anchors (pinned roots via `verify-tsa`);
local clocks only affect when an anchor is *requested*, never the recorded order. A region whose
clock is skewed cannot reorder history because its anchors carry external time.

### 5.4 PKCS#11 helper lifecycle

Open module → `C_GetSlotList` (token present) → `C_OpenSession(RW, SERIAL)` → `C_Login(USER,
pin)` → find key by `CKA_LABEL`/`CKA_ID` (must be ECDSA, P-256) → `C_SignInit(CKM_ECDSA)` →
`C_Sign(sha256(payload))` → `C_Logout` → `C_CloseSession` → `C_Finalize`. Every step has a typed
error; the PIN is read from the environment once and never logged. Timeout is the core's 10 s
command timeout, which kills the helper (and the OS closes the token session).

### 5.5 Import-matrix conflict policy

When two harnesses declare the same server name with different commands, the report lists both
and the draft refuses to pick one; the operator resolves it explicitly (`--server <name>
--from <harness>`). When the same harness declares a server twice (duplicate keys), the parser
errors (already implemented for Codex TOML; the same rule applies to JSON via a duplicate-key
decoder).

### 5.6 Classification evidence integrity

The evidence is a receipt set, verified (hash chain) before use; counts are computed from
receipts whose downstream result is present. A tool with no downstream evidence (no calls) is
never proposed as read. The evidence digest recorded in the proposal binds the exact receipt
set (head hash + count) so the operator approves what was measured.

---

## 6. Failure matrix

| Failure | Behavior (fail closed) | Receipt? |
|---|---|---|
| Pack signature invalid / untrusted signer | Refuse to apply; existing config untouched | n/a |
| Pack projection would widen authority | Compile error naming the field | n/a |
| Control plane unreachable (fresh cache) | Serve last-good; retry background | yes (normal decision) |
| Control plane unreachable past max-age | Deny consequential calls (D2) | yes, policy-unavailable denial |
| Status list expired / malformed | Last-good until max-age; then deny | yes |
| Approval channel down | Threshold actions deny with approval request id | yes |
| Region chain fork | `conflict` verdict; no merge, no choice | n/a (verify) |
| Region gap vs anchors | `gap` verdict | n/a (verify) |
| HSM unavailable / PIN wrong / wrong key | No signed receipt ⇒ deny | no (mint impossible) |
| HSM helper hangs | 10 s timeout kills it ⇒ deny | no |
| Harness config unknown field | Import errors, writes nothing | n/a |
| Import conflict across harnesses | Report lists both; no draft applied | n/a |
| Classification with < 20 samples | Default side_effect; no read proposal | n/a |
| Proposal would lower a stage | Refused without explicit signed confirmation | n/a |
| Evidence chain invalid for classification | Refuse to classify | n/a |

---

## 7. Scaling path

1. **Pack** in one harness → all core harnesses → fleet (same digest in receipts).
2. **Control plane** single region, stateless distribution + DB → multi-AZ → second region only
   after D4 is superseded (see §4.3).
3. **Evidence** volume: gate spool is local and fsynced; uploader batches; object store holds
   the record. The control plane indexes manifests only, so its growth is metadata-bound.
4. **Classification** cost: proposals are computed offline from the sink, so no hot-path cost;
   the wrapper's default remains side_effect until an operator applies a signed update.

---

## 8. Security, privacy, observability, cost, compliance

- **Security:** every new artifact is signed and verified against an explicit trust anchor;
  authority fields remain operator-owned; the control plane holds no signer keys; HSM PINs
  never appear in argv or logs; import parsers are strict.
- **Privacy:** packs may contain mandate data (no secrets); evidence stays in customer storage;
  the control plane indexes URIs and digests only.
- **Observability:** `agentid.bundle_age_seconds`, `agentid.pack_digest`, `agentid.hsm_sign_ms`,
  `agentid.classification_proposals{stage}`, `agentid.region_conflicts`; OTel spans already
  emitted per decision.
- **Cost:** control plane is a small stateless service plus one managed DB; evidence storage is
  customer-owned; HSM is the customer's. No per-call vendor cost in the decision path.
- **Compliance:** SOC 2 readiness evidence only (CC7.2/CC8.1 mapping for evidence), and no certification is claimed. Multi-region evidence supports retention/residency requirements without merging chains.

---

## 9. Alternatives considered

- **Pack as tar of the existing bundle** (rejected): no projection attenuation check; the digest
  would not be tied to authority in receipts.
- **Control plane as decision service** (rejected): violates offline verification and creates a
  single point of authority; gates decide locally (D2).
- **Merge-by-sequence multi-region** (rejected in D4): forked `prev_hash` with no fork choice
  breaks offline proof.
- **PKCS#11 in the core module** (rejected): cgo and external dependency violate the root-module
  constraint; the `optional/` module + command seam keeps the core clean.
- **Auto-lowering classification from observed reads** (rejected): a read observed today can
  write tomorrow; lowering must be a signed human decision.
- **Annotation-trusted classification as default** (rejected earlier, review finding): servers
  must not self-classify.

---

## 10. Rollout, success and kill criteria

| Phase | Exit gate |
|---|---|
| P1 Pack | Pack compiles, verifies, applies to 4 core harnesses; attenuation test red-then-green; receipts carry `pack_digest`; existing bundles still load |
| P2 Import matrix | 10 harness fixtures strictly parsed; conflict report tested; drafts compile |
| P3 Classification | Raise-only enforced; <20-sample default; signed lowering refusal; shadow-diff report |
| P4 HSM | `optional/pkcs11` helper signs through `signer_command`; SoftHSM CI; core stays cgo-free; dual-control rotation on an HSM public key |
| P5 Control plane | Distribution + staleness + status + approvals APIs; last-good/TTL deny tested; control plane cannot mint receipts |
| P6 Multi-region | Spec merged; cross-anchor + fork test; **D4 supersede requires a commissioned second region** |

**Success criteria:** each phase's tests pass in CI; the honesty ledger (§9 of the ideal-state
design) rows move from target to today only with code; one real pack digest appears across at
least two harness artifacts and their receipts.

**Kill criteria:** if pack projection cannot be proven ⊆ mandate for a harness, that harness is
dropped from the matrix rather than shipped weakly. If classification false-read rate is not 0
over a pilot period, read proposals are disabled. If cross-anchor verification cannot detect an
induced fork exactly, multi-region stays deferred.

---

## 11. Today vs target (honesty split)

| Item | Today | This design |
|---|---|---|
| One signed pack | `compile` bundle per directory; each harness separate config | `pack build/verify/apply` with projections + attenuation check shipped (2026-12-13); receipt `pack_digest` binding remains target (open question 1) |
| Central enforcement | Local gate; enterprise control plane separate | API contract + staleness/status/approval design; gate-side pack client with max-age contract shipped 2026-12-13 (`ControlPlaneClient`, `pack fetch`); the service remains the commercial layer, live hot-reload target |
| Multi-region | Single region; D4 deferral recorded | Spec only; D4 still in force (decision not taken) |
| Native HSM | `signer_command` seam + KMS signers | `optional/pkcs11` helper shipped 2026-12-13 (separate cgo module; SoftHSM token test in CI); hardware-token validation remains operator-run |
| Per-harness matrix | 4 shapes | 10 descriptors + conflict policy shipped 2026-12-13 (`doctor --import-matrix`); live per-harness smoke tests remain target |
| Behavior classification | Annotation opt-in; default side_effect | Raise-only evidence classifier with signed lowering shipped 2026-12-13 (`classify propose/sign/apply`); shadow diffing and false-read metrics remain target |

---

## 12. Decision records

- **A1 Pack is the distribution unit; projections may only narrow.** Alternative: per-harness
  bundles. Rejected: no single authority digest across the fleet. Two-way door (schema additive).
- **A2 The control plane distributes, never decides or verifies.** Alternative: hosted PDP.
  Rejected: offline verification and customer-held signer keys. One-way door for customer trust.
- **A3 Per-region chains + cross-anchors; fork = conflict.** Alternative: merge-by-sequence.
  Rejected in D4. **This does not supersede D4**; it is the prerequisite spec. Confidence: medium.
- **A4 PKCS#11 lives in `optional/pkcs11` as a `signer_command` helper.** Alternative: cgo in
  core. Rejected by the root-module constraint. Two-way door.
- **A5 Harness imports are strict parsers with per-harness fixtures.** Alternative: lenient
  parsing. Rejected: silent partial import is a fail-open class. Two-way door.
- **A6 Classification raises only; lowering needs a signed operator decision.** Alternative:
  automatic lowering. Rejected: observed behavior today is not authority tomorrow. One-way door
  for evidence trust.

---

## 13. Open questions (owned, with next evidence)

1. Pack digest placement in receipts: new `decision.pack_digest` field vs reuse of profile digest
   composition. Owner: evidence-plane. Evidence: a receipt schema diff + verifier compatibility test.
2. Control-plane auth for gates: mTLS vs OIDC client credentials. Owner: control-plane. Evidence:
   deployment pilot with one gate.
3. Cross-anchor cadence N and storage location (customer bucket vs region-local). Owner:
   architecture. Evidence: a two-region dry run with synthetic chains.
4. HSM vendor coverage for the helper (SoftHSM, YubiHSM, CloudHSM via PKCS#11). Owner: security.
   Evidence: SoftHSM CI plus one hardware token manual run.
5. Classification sample window (20 calls vs time-bounded). Owner: evidence-plane. Evidence:
   shadow-diff over a week of sink traffic.
6. Do we ship a canonical pack registry client in core or only the API contract? Owner:
   control-plane. Evidence: enterprise pilot needs.

## 14. Appendix: vision trace

Every element of the six target rows appears above: pack (R1–R4, §4.1), control plane (R5–R9,
§4.2), regions (R10–R13, §4.3), HSM (R10–R11, §4.4), import matrix (R14–R16, §4.5),
classification (R17–R19, §4.6). Nothing from the six rows is silently dropped; items designed
but not implemented are labeled target in §11.
