<!-- Normative spec P13. Index: ../00-INDEX.md. Source: ../SPEC.md (2026-12-22 snapshot). Canonical for this point going forward. -->

# P13. The receipt is the decision record

**Rev 2026-12-26 (P13-A):** shipped: verifier rules (succeeded requires executed=true; schema_version dispatch 0/1/2 supported, unknown unsupported in both verifiers); mint schema_version=1 (body unchanged); bound fields principal_ref (pseudonymous digest), mandate_digest, approval_ref/approval_digest stamped when present; mint-time secret-pattern scan at Ledger.Append (RC-E007); sink spool bound (RC-E004 fail-closed); tamper matrix + gap/reorder falsifiers. Remaining: approval_digest on denial receipts (no approval context), published receipt vectors (R12), result-receipt dual-signing, seq field.

**Rev 2026-12-22:** one bounded receipt-exception list (signer-down denies; reads per policy); `pending_pq` kept as an outcome with R09 covering it; R03 owns the receipt body digest including `issued_at` (adversarial review findings 2, 6, 10, 16).

**Rev 2026-12-22 (round 2):** the read-without-receipt exception is stated once, in R01(b); R10 cross-references it instead of conditioning it separately (re-review N6).

**Rev 2026-12-22 (round 3):** R01 takes precedence over every other receipt requirement and defines `read` for (b); R04 distinguishes a complete dual-signed receipt from the deferred `pending_pq` leg; R09 and §4 state that an outcome transition is a new `prev_hash`-linked receipt, never an in-place rewrite (pass-3 P2-4, P2-5, P2-6, P3-11).

**Impact:** core. **Invariants touched:** I6.

## P13.1 Scope and conformance target

This point governs the receipt: what it binds, how it is identified, signed, chained and versioned, and what it must never contain. It does not govern bundle verification (P14) or retention/erasure (P15).

Conformers: the **PEP/gate** (mints receipts), the **signer**, the **verifier**, and the **sink**.

## P13.2 Normative requirements

| ID | Level | Requirement | Inv | Test | Design |
|---|---|---|---|---|---|
| P13-R01 | MUST | Every consequential verdict, allow and deny, MUST produce exactly one decision record. A decision record is one entry in an append-only receipt chain: the intent receipt plus at most one `prev_hash`-linked result receipt for the same verdict (R09), never two verdicts. The obligation is scoped to consequential verdicts because only those can change state; a non-consequential read is receipted by default and exempt only under (b). The bounded exceptions are stated here and nowhere else, and this list takes precedence over every other receipt requirement in this specification: (a) signer down - no receipt can be minted, so the consequential action MUST be denied and an unsigned decision record MAY be queued and signed on recovery (reads follow (b)); (b) bounded reads without receipts, only when an explicit read policy allows them - this is the single read exception, in every sink state (R10). For (b), `read` means stage `read` with the non-consequential `read` effect class (P16-R02): an `export`, or any other consequential effect class, never qualifies whatever its stage, and a read policy can never reach a consequential effect (P3-R08). Each exception MUST be surfaced, never silent; no consequential effect proceeds without a receipt. | I6 | T-P13-R01 | §E P13 §4 |
| P13-R02 | MUST | The receipt MUST bind actor (agent + attestation digest), principal reference, delegation id and chain head, mandate/policy version digest, envelope digest, approval reference and digest, stage, provenance, downstream outcome, and times. | I6 | T-P13-R02 | §E P13 §2 |
| P13-R03 | MUST | `ID` MUST equal `"rcp_" + Hash(Body without ID)` over a canonical body. The receipt body digest includes `issued_at` (evidentiary time); this deliberately differs from the bundle digest, which excludes it (P1-R06, conflict SC-2). | I6 | T-P13-R03 | §E P13 §4 |
| P13-R04 | MUST | A complete receipt MUST carry dual signatures (ES256 primary + ML-DSA-65). A receipt whose PQ leg is deferred is the `pending_pq` outcome (R09): it MUST verify as `valid_primary_pq_pending`, never plain `valid`, and MUST NOT exit 0. `AttachPQLeg` MAY append the late PQ signature with the receipt id and body digest unchanged. | I6 | T-P13-R04 | §E P13 §4 |
| P13-R05 | MUST | `prev_hash` MUST link each receipt to its predecessor; a gap MUST be detectable. | I6 | T-P13-R05 | §E P13 §4 |
| P13-R06 | MUST | Every bound field MUST be covered by the signature: tampering with any bound field MUST fail verification. | I6 | T-P13-R06 | §E P13 §4 |
| P13-R07 | MUST | The receipt MUST contain no secret and no raw sensitive payload: references and digests only. | I6 | T-P13-R07 | §E P13 §2 |
| P13-R08 | MUST | Schema versions MUST be explicit and the verifier MUST handle each version separately; an unknown version MUST be an explicit unsupported result, never a best-effort parse. | I6 | T-P13-R08 | §E P13 §4 |
| P13-R09 | MUST | Outcome rules: `allowed_pending` before any downstream effect; `succeeded` only if `executed`; `unknown` for reconciliation; `pending_pq` only for an allowed receipt whose PQ leg is deferred, verifying as `valid_primary_pq_pending` (R04), never plain valid and never success; `succeeded` with `executed=false` MUST fail verification. An outcome transition is never an in-place mutation: the intent receipt stays `allowed_pending`, and the result is a new `prev_hash`-linked receipt (R05) carrying the terminal outcome and naming the intent receipt id. | I6 | T-P13-R09 | §E P13 §3 |
| P13-R10 | MUST | If the sink is down, receipts MUST spool locally; if the spool is full, consequential actions MUST fail closed. Reads may continue bounded and without receipts only under R01(b)'s explicit read policy - the single read exception, stated there and not restated here. | I7 | T-P13-R10 | §E P13 §5 |
| P13-R11 | MUST | Append and signing errors MUST be surfaced, never silent; a `failed` result MUST be recorded only if the append succeeds. | I6 | T-P13-R11 | §E P13 §5 |
| P13-R12 | SHOULD | A schema compatibility suite SHOULD exist and the format SHOULD be published with test vectors (P20). | I6 | T-P13-R12 | §E P13 §8 |

## P13.3 Data model

```text
Receipt
  id string            // "rcp_" + Hash(Body without id)
  schema_version int
  body ReceiptBody
  signatures []Signature  // EXCLUDED from body digest

ReceiptBody
  prev_hash | seq | fleet_id
  actor AgentRef | principal_ref
  delegation_id | chain_head
  mandate_digest | policy_digest
  envelope_digest
  approval_ref | approval_digest
  stage | provenance []
  decision | reason_code
  outcome enum   // allowed_pending | succeeded | failed | not_executed | unknown | blocked | pending_pq
  downstream_status | downstream_ref
  executed bool | agentid_mismatch *bool
  issued_at | completed_at?

AnchorStamp { head_hash, head_seq, tsa, gen_time, response }
```

## P13.4 State machines

Receipt outcome, across receipts and never in place: an intent receipt is `allowed_pending`; its result is a new `prev_hash`-linked receipt (R05) with outcome `succeeded | failed | not_executed | unknown`, naming the intent receipt id. `blocked` (deny) is terminal. `pending_pq` is the outcome of an allowed receipt whose PQ leg is deferred - it verifies as `valid_primary_pq_pending` (R04), never as plain valid or success. `unknown` transitions only by reconciliation. `succeeded` requires `executed=true`. Receipts are append-only: no field covered by the body digest of an existing receipt, including `outcome`, is ever rewritten (R03, R05); the only permitted post-hoc addition is the late PQ signature (R04), which is outside the body digest.

## P13.5 Error taxonomy

| Code | Fires when | Mapping |
|---|---|---|
| `RC-E001` | signer down | no receipt can be minted for this decision: consequential actions MUST be denied (reads per explicit policy); an unsigned decision record MAY be queued and signed on recovery (chain gap evident) |
| `RC-E002` | PQ signer down | `pending_pq`; never plain valid |
| `RC-E003` | sink down | spool; alert at bound |
| `RC-E004` | spool full | fail closed consequential |
| `RC-E005` | append error | surfaced; no silent drop |
| `RC-E006` | chain fork | prevented by single-writer per fleet (P12); detected if it occurs |
| `RC-E007` | tampered bound field | verification fails |

No error maps to allow.

## P13.6 Security considerations

Mitigated: agent-written receipts (receipts are minted by the PEP, not the agent), receipt tampering (signature over all bound fields), forged approval linkage (v2 fields), PQ downgrade (`pending_pq` rules), receipt replay (chain + seq).

Not mitigated: a compromised PEP signing key (P19), the signer-down gap (no receipt exists for that decision, but the consequential action is denied - P13-R01), and the impossibility of exactly-once downstream (P12).

## P13.7 Privacy considerations

Personal data references are pseudonymous. Erasure is a tombstone that preserves the chain (P15). The body MUST NOT carry raw tool arguments, secrets, credential-bearing URLs, or free-text agent prose beyond bounded, labeled fields.

## P13.8 Test vectors

| Req | Positive | Negative control | Adversarial |
|---|---|---|---|
| R01 | Allow and deny each mint one receipt. | A deny path without a receipt fails. | A verdict recorded twice (duplicate) fails chain verification. |
| R02 | All bound fields present and verified. | A receipt missing approval digest fails when an approval was required. | A receipt with a mismatched principal reference fails. |
| R03 | `id` recomputes from body. | A body mutated after id assignment fails. | Key reordering does not change the id; retyped value does. |
| R04 | Dual-signed verifies as `valid`; pending verifies as `valid_primary_pq_pending`, exit 3. | A pending receipt presented as `valid` fails. | Attaching the PQ leg keeps id/body digest unchanged and then verifies. |
| R05 | Chain verifies. | A deleted receipt is detected as a gap. | Reordering two receipts fails. |
| R06 | Each bound field flipped one at a time fails. | A field excluded from the signature (e.g. outcome) passes a tamper in a wrong implementation; caught. | `agentid_mismatch` flip also fails. |
| R07 | Body contains only refs/digests. | A secret in the body fails the redaction scan. | Agent prose is bounded and labeled; unbounded text fails. |
| R08 | v1 and v2 verify separately. | Unknown version is unsupported, not parsed. | A v2 receipt claiming v1 fails. |
| R09 | `succeeded` with executed=true verifies. | `succeeded` with executed=false fails. | `allowed_pending` is never rendered as success; an in-place edit of an intent receipt's outcome fails chain/body-digest verification, and the result verifies only as a new `prev_hash`-linked receipt. |
| R10 | Sink down ⇒ spool. | Spool full with a consequential action continues in a wrong implementation; caught. | Reads continue bounded but never mint a false allow receipt. |
| R11 | Append error is surfaced. | A swallowed append error fails the test. | A `failed` result without a successful append is not recorded. |
| R12 | Compatibility suite passes for both versions. | A breaking change to v1 fields fails. | A v1 verifier presented a v2 receipt refuses. |

## P13.9 Conformance profile

`agentid-conformance/P13/v1-core`: P13-R01..R11. `v1-full`: adds R12. Claiming "one receipt per decision" requires R01/R03/R06/R08; claiming "portable" additionally requires P14.

## P13.10 Today vs target

| Requirement | Today | Source / gap |
|---|---|---|
| P13-R01 | `partial` | Receipted denials ship for several paths; not every verdict path mints (receipt-mint failures remain unreceipted by necessity) (LIMITATIONS "Receipted gate denials"). |
| P13-R02 | `partial` | Bound fields stamped: actor+attestation_digest, principal_ref (pseudonymous), delegation_id, chain_head (verdict evidence), policy+mandate digests, envelope_digest, approval_ref+approval_digest (when approval present), stage, provenance, outcomes, times. Remaining: approval fields on denial receipts (no approval context), seq field. |
| P13-R03 | `shipped` | `id == rcp_+Hash(Body-without-id)` is verified by `VerifyChain`+`VerifyHashes` (LIMITATIONS S2-04 closed list). |
| P13-R04 | `partial` | The PQ async pipeline ships and `pending_pq` is never plain valid (exit 3) (LIMITATIONS "PQ pending verdict"); full multi-sig + PQ key trust is not complete ("Multi-sig + PQ full" hard blocker; `DefaultPQSigner` ephemeral). |
| P13-R05 | `shipped` | Hash-chained receipts and `VerifyChain` ship (LIMITATIONS S2-04). |
| P13-R06 | `shipped` | Signature covers the full Body incl. decision/resource/outcome maps; per-field tamper matrix falsified (actor, delegation, digests, stage, system, fleet, issued_at, action, principal_ref). |
| P13-R07 | `partial` | Mint-time secret-pattern scan at Ledger.Append (RC-E007 refusal; falsified); pseudonymous principal refs. Remaining: generic pattern scanner over sink/bundle exports in CI, prose bounds beyond approval reason sanitization. |
| P13-R08 | `shipped` | Mint schema_version=1 (body-stable); both verifiers dispatch 0/1/2 supported, unknown versions fail explicitly (falsified incl. re-signed v99; re-signed v2 verifies). |
| P13-R09 | `shipped` | Outcomes allowed_pending/succeeded/failed/not_executed/unknown/blocked/pending_pq ship; succeeded requires executed=true in VerifyChain + external verifier (falsified re-signed); VerifyHashes (hash-only gate) flags present-and-false executed, tolerating pre-field legacy receipts; transitions are new intent-keyed linked receipts. |
| P13-R10 | `partial` | Sink spool fsynced before memory append; SinkMaxBytes bound fails closed RC-E004 at mint (falsified). Remaining: alerting at bound, read-exception behavior (reads stay receipted — over-compliant), remote-sink spool drain. |
| P13-R11 | `shipped` | Append/signing errors surfaced, not silent; `failed` recorded only if append succeeds (LIMITATIONS S2-03). |
| P13-R12 | `target` | No published format + compatibility suite (Go-only; testdata vectors exist but are internal). |

## P13.11 Open questions

| # | Question | Owner | Evidence that would settle it |
|---|---|---|---|
| 1 | Minimal field set that lets a stranger re-derive a verdict without the mandate bundle? | Evidence/formats | P14 V3 analysis. |
| 2 | Is the receipt body canonicalized with JCS, and does the envelope share it? | Formats | P10 open q1. |
| 3 | Receipt size budget: measured 6.1-6.4 KB dual-signed / 1.6-1.9 KB primary-only (demo bundle, 2026-12-12); headroom for v2 approval fields? | Evidence | v2 prototype measurement. |
| 4 | How is `agentid_mismatch` reconciled with downstream records, and who runs reconciliation? | Evidence | Reconciliation design (P12 open q2). |

---
