# Commercial readiness decisions (T31–T42)

**Status:** decisions and scope cuts, no external action. Price bands and
legal review are hypotheses, not market data or signed agreements.

| Task | Decision | Why |
|---|---|---|
| T31 | T2/T3 artifacts deferred | Enterprise/OEM packaging requires named buyer requirements; public core already enforces boundary (T9). No vague "explicitly marked" modules. |
| T32 | Pricing hypothesis recorded internally | V1 annual per **production environment** = one isolated config + keys + downstream tool paths in one customer-controlled environment. Generous included receipts; overage only above published threshold. $25k–$75k/yr T2 hypothesis; not published, needs paid-pilot evidence (T37 consent-gated). |
| T33 | Funnel telemetry **not implemented** | No download-to-first-receipt telemetry, no PII processing, no analytics endpoint. Product-led funnel exists as signed downloads (T29); telemetry requires privacy review before any collection. Deferred. |
| T35 | Pilot agreement skeleton exists; legal review not done | `docs/PILOT-AGREEMENT-SKELETON.md` is a draft; no legal approval claimed, no pilot signed (T37 consent-gated). |
| T36 | Metering design deferred | V1 per-environment metric chosen; no hidden enforcement, no meter in binary. Gaming risk acknowledged; revisit with named buyer. |
| T38 | SP 800-207 mapping already shipped-state scoped | `standards-conformance.md` maps tenets to shipped behavior only; no new mapping needed. |
| T39 | IETF drafts positioning recorded | `docs/DECISION-*-*.md` and verification log record early-implementer/independent stance; no external send (T40 consent-gated). |
| T41 | OTel semconv proposal deferred | No proposal filed upstream; gap documented in OTel evidence. Requires upstream relationship, not done silently. |
| T42 | BRACE vocabulary adoption deferred | No adopted vocabulary; mapping remains in-repo conformance report. No claim of BRACE conformance. |

## Non-claims

No price published as market data, no paid pilot conducted, no legal
approval, no telemetry collected, no outreach sent, no certification.

## Falsifier

Any row above claimed shipped while still deferred, or telemetry/outreach
detected without consent — `commercial_readiness_test.go`, claims register.
