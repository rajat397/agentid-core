# ISO 27001 / 42001 self-gap (E10)

**Status:** self-assessment, **not certified**, **no certificate**, no
accredited audit. Honest gaps against published control families;
no ISMS or AIMS is claimed.

## Scope

ISO/IEC 27001 Annex A control themes and ISO/IEC 42001 AI-management
themes, self-rated against shipped `agentid-core`. Ratings: shipped /
partial / absent, based on repository artifacts, not auditor testing.

## 27001 Annex A themes (self-gap)

| Theme | Status | Evidence / gap |
|---|---|---|
| Access control | partial | MCP bearer constant-time, dev-key guard; no centralized IAM/SSO (deferred OIDC provider) |
| Cryptography | shipped | ES256 + ML-DSA-65, signed receipts, cosign; no KMS/HSM adapter (commercial/deferred) |
| Physical security | absent | SaaS/self-hosted binary; customer deployment responsibility |
| Operations security | partial | OTel metrics, incident playbook; no 24/7 monitoring SLO |
| Communications security | partial | signed release + digest pinning; no TLS termination (deployment-owned) |
| System acquisition/development | shipped | TDD, adversarial review, boundary CI, reproducible-build experiment |
| Supplier relationships | partial | stdlib-only Go, no external Go modules; vendor process not audited |
| Incident management | partial | runbook present; no tested incident response drill with named on-call |
| Business continuity | absent | single self-hosted binary; customer backup/DR responsibility |
| Compliance | partial | claims register, conformance matrices; no certificate |

## 42001 AI-management themes (self-gap)

| Theme | Status | Evidence / gap |
|---|---|---|
| AI policy | absent | no organization-level AI policy (company process, not product) |
| Roles/responsibilities | partial | delegation chain binds actor/subject; no named AI officer |
| Impact assessment | partial | threat model + standards matrix; no formal AI impact assessment |
| Lifecycle controls | partial | version drift hard-fail, drift denial, offline evidence; no full model lifecycle (model outside product) |
| Data governance | partial | provenance/sensitivity on attributes; no dataset inventory (no training) |
| Monitoring | partial | OTel + alerts; no anomaly detection/kill-switch |

## Non-claims

Not ISO 27001 or ISO 42001 certified, no statement of applicability
audited, no certificate, no accredited body. `intended` ≠ `certified`.

## Falsifier

Doc claims an audited status or omits an Annex A family — `iso_gap_test.go`
pins families and no-cert wording; claims register R2.
