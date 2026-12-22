<!-- Ideal-state point P14. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P14. Anyone can verify offline, and re-derive the verdict

**Impact:** core. **Invariants touched:** I6.

### 1. Context and root
Evidence the producer can change is testimony. If verification needs the vendor's service, the vendor is trusted with the answer; if it needs the network, it is unavailable exactly when it matters (incident, airgap, litigation hold). Root: the verifier must be a pure function over artifacts, must re-check every claim it can, must re-derive the verdict from the recorded inputs, and must state what it could not check.
Today [S]/[P]: offline evidence bundles and the CLI/HTTP verifier ship; hardened blockers remain (envelope recompute, approval fields, time policy); the PQ leg reports separately with exit code 3.

### 2. Target behavior
Given a bundle and a verifier (and optionally pinned trusted keys), a third party:
1. re-checks signatures (both legs or reports pending),
2. re-checks the chain,
3. re-checks attenuation across the delegation chain,
4. re-evaluates predicates against the recorded envelope fields,
5. checks status age and reports it,
6. checks the policy digest against the mandate bundle,
7. re-checks the envelope digest,
8. **re-derives the verdict** and compares it to the recorded decision,
9. prints exactly what it checked, what passed, what failed, and what it did **not** check.
No network access, ever. The verifier is open source and is the reference; no console is required.

### 3. Interfaces and data model
```go
type EvidenceBundle struct {
    SchemaVersion string
    Receipts []Receipt; Chains []Chain; Delegations []Delegation
    Profile ValidationProfile; MandateBundle *MandateBundle
    StatusTokens []StatusList; Approvals []Approval
    Anchors []AnchorStamp; SignerKeys []PublicKey
    Manifest BundleManifest // digests of each section
}
type CheckReport struct {
    Checked []CheckResult // id, passed, detail
    NotChecked []NotChecked // id, reason (e.g. "no trusted key supplied")
    Rederived *Verdict; Recorded Verdict
    StatusAgeAtVerification time.Duration
    PQLegs struct{ Complete, Pending int }
    Verdict string // VERIFIED | VERIFIED_PRIMARY_PQ_PENDING | INVALID | UNVERIFIED
}
```
CLI: `agentid evidence export|verify --file B --keys K --require-anchors`; HTTP: `POST /receipts/verify`, `GET /v1/keys`. Exit codes: 0 verified, 1 invalid, 3 pending PQ (so scripts never treat pending as success).

### 4. Invariants
- **V1** No network: verification performs zero external requests (asserted in tests).
- **V2** Complete report: every bound field is either checked or listed `not_checked` with a reason; the verdict never says "valid" when something needed was not checked.
- **V3** Re-derivation: the recomputed verdict equals the recorded one, or the report shows a diff and fails.
- **V4** Untrusted input: the verifier parses the bundle strictly, bounds sizes, and never executes bundle content.
- **V5** Key trust: a bundle's self-supplied keys are not trusted unless the caller pins them (`--keys`) or the verification is explicitly self-consistent-only.
- **V6** Status age is reported, not assumed fresh (conflict C2).

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Missing signer key | `not_checked` → UNVERIFIED (never VERIFIED) |
| Missing anchor under `--require-anchors` | INVALID |
| Status stale | Reported age; policy decides; authority-now claims refused |
| Unknown schema version | Explicit unsupported, not best-effort parse |
| Malformed canonicalization | INVALID with reason |
| Bundle refers to unavailable artifact | `not_checked` with reason |
| Network unavailable | Verification succeeds identically (test runs in a network namespace) |

### 6. Security and privacy
Threats: malicious bundle (parser exploit, zip bomb, path traversal), self-crafted bundle with attacker keys, verifier trusting bundle-declared policy, network exfiltration during "offline" verification. Answers: strict bounded parser, no code execution, pinned keys, digest checks against receipts, no network by construction. Privacy: the verifier can run entirely on the auditor's machine; the bundle is minimized to refs/digests, and can be redacted with tombstones (P15).

### 7. Acceptance tests
Positive: a fresh machine with no network verifies a good bundle, prints the full check report, and re-derives the recorded verdict.
**Negative controls:** a modified envelope digest is rejected; a missing signature does not exit 0; a self-crafted bundle signed with attacker keys is rejected unless self-consistency-only mode is explicitly requested; the verifier run with network available makes zero requests (assert with a local server that records connections); a bundle whose policy digest disagrees with the mandate fails.

### 8. Rollout slices
S1: check-report structure + `not_checked` discipline. S2: predicate re-evaluation from recorded fields. S3: verdict re-derivation for the shipped decision function. S4: status-age reporting + trusted-key pinning. S5: published conformance vectors (P20).

### 9. Today vs target
Today [S]/[P]: offline bundles + verifier + PQ leg report + exit 3; `VerifyEvidenceBundleRequireAnchors` + `--require-anchors` and `VerifyEvidenceBundleTrustedKeys` + `--keys` ship (LIMITATIONS S2-12/S2-13); envelope digest recompute and approval fields are hard blockers; time policy partial.

### 10. Open questions
- What exactly is "re-derive" when the receipt does not carry every input (stateful predicates need the receipt-time snapshot)? *Owner: evidence. Needed before claiming V3.*
- Bundle size and redaction trade-offs for a 7-year retention horizon. *Owner: evidence.*
- How are trusted keys distributed offline without a hosted dependency (release-signed key bundles)? *Owner: trust/distribution.*
- Does the verifier share a sans-IO core with the gate so the decision function is literally the same code (invariants over implementations, CF1)? *Owner: architecture - strongly recommended.*

---
