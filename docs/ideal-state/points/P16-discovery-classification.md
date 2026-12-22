<!-- Ideal-state point P16. Index: ../00-INDEX.md. Source: ../DESIGN.md (2026-12-22 snapshot). Canonical for this point going forward. -->

## P16. Tools are discovered and classified, not hand-mapped

**Impact:** supporting. **Invariants touched:** I7, I2.

### 1. Context and root
Tools come and go by the hundreds; users will not wire each one. If a new tool arrives unclassified, the safe default must be "unknown consequential", not "read". Root: classification is policy data about effects, it must be discovered and signed, and it must never be lowered by the tool's own declarations.
Today [S]/[P]: manual mapping is the baseline; `doctor --discover` (offline and live stdio/HTTP) registers tools; wrap-mode auto-registration is opt-in; `classify propose|sign|apply` derives raise-only proposals from receipts.

### 2. Target behavior
- Tools register once per harness or gateway (MCP `tools/list`), with a schema digest.
- Effects are classified: `read, write, spend, deploy, delete, export, privilege`.
- New tools inherit policy; unknown consequential defaults to approval-required or denial.
- Schema drift is detected and re-opens classification.
- Registrations are signed data with provenance; server-declared annotations are untrusted hints; behavior-derived classification is raise-only (a stage never drops without explicit signed confirmation).
- Removed tools tombstone their registration.

### 3. Interfaces and data model
```go
type ToolRegistration struct {
    HarnessID, Server, ToolName string
    SchemaDigest, ManifestDigest string
    EffectClass string // read|write|spend|deploy|delete|export|privilege
    Source string      // auto | annotation | operator | behavior
    Provenance string  // untrusted (server-declared) | operator-signed
    APIScopes []string
    DiscoveredAt time.Time; TombstonedAt *time.Time
    Signature *Signature
}
```
Classification inputs in priority order: explicit operator mapping > signed registration > behavior-derived proposal > server annotation (untrusted) > default `side_effect`. Drift: a changed schema digest blocks and reclassifies.

### 4. Invariants
- **N1** Unknown effect ⇒ approval-required or deny; never `read`.
- **N2** Explicit mapping wins over auto-discovery; an auto tool cannot collide with an explicit action.
- **N3** A proposal never lowers a stage; lowering requires `--confirm-lower` and a signed report.
- **N4** A schema change re-opens classification and blocks until resolved.
- **N5** Server annotations alone cannot produce a `read` floor.
- **N6** Removed tools are tombstoned, not silently forgotten.

### 5. Failure modes
| Failure | Behavior |
|---|---|
| Discovery unavailable | Mapped tools only; unmapped consequential deny |
| Contradictory/malformed annotations | `side_effect` (fail closed) |
| Malicious server declares `readOnly` | Untrusted provenance; behavior raises over time; a read floor requires >=20 clean calls (shipped rule) |
| Schema drift mid-session | Reclassify; block pending |
| Registration store tampered | Signed registrations; verify before apply |

### 6. Security and privacy
Threats: malicious MCP server lying about effects, annotation spoofing, shadow tools appearing mid-session, supply-chain tool changes. Answers: untrusted provenance, raise-only behavior, signed operator overrides, drift digests. Privacy: tool names/schemas are metadata; schemas may reveal backend shape - customer-confidential.

### 7. Acceptance tests
Positive: a newly discovered tool inherits `side_effect`; an annotated read tool that performs writes is raised by receipt evidence.
**Negative controls:** a server declaring `readOnly` while the receipt shows a mutating method must be proposed as raised, and a test asserting it stays `read` must fail; an auto tool colliding with an explicit action must not override it; a lowered stage without the signed report must be refused.

### 8. Rollout slices
S1: registration store + signed apply. S2: discovery at wrap startup for configured servers. S3: behavior-derived raise-only proposals wired to `classify apply`. S4: drift detection in the envelope (P10 E5).

### 9. Today vs target
Today [S]/[P]: see §1. Effect-class taxonomy exists in the docs; automatic classification at registration is target; behavior classification is shipped raise-only.

### 10. Open questions
- What evidence raises a `read` floor (shipped: >=20 clean calls) and should the number be configurable?
- How is the effect taxonomy kept stable across harnesses (a tool's effect may differ by deployment)?
- Who signs operator overrides - the mandate owner or the security approver (HLD §4.3 floor says dual control for downgrades)?

---
