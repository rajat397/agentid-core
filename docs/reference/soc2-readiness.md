# SOC 2 readiness evidence (E9)

**Status:** readiness evidence only. **This is not a SOC 2 report, no certificate, and no audit has been performed.** No auditor engaged.

## Why this exists

Zero-dollar preparation for a post-funding SOC 2 Type II engagement.
It documents controls that already ship and points to evidence an
auditor would later test. It does **not** claim operating effectiveness.

## Control evidence map

| Area | Shipped evidence | Location |
|---|---|---|
| Access control | MCP bearer auth, constant-time compare, `-auth-token-env`, dev-key production guard | `internal/agentid/mcp.go`, `mcp_streamable_http.go`, `key-custody.md` |
| Change management | Git history, mandatory adversarial review, TDD RED→GREEN, release checklist, signed tags | `.github/workflows/ci.yml`, `docs/reference/releases.md` |
| Incident | On-call runbook (deny storm, key compromise, anchor gap, failed upgrade) | `docs/runbooks/incident-playbook.md` |
| Vendor management | Public Apache-2.0 core, stdlib-only Go, no external Go modules, no external send | `go.mod`, `SECURITY.md`, `docs/reference/licensing.md` |
| Release approval | Signed checksums + cosign bundle + container signature, drill, DCO + boundary CI | `.github/workflows/release.yml`, `scripts/upgrade-drill.sh`, `ci.yml` |

## Explicit non-claims

- Not a SOC 2 Type I or Type II report; no CPA, no auditor opinion.
- No observation window, no sampling, no operating-effectiveness assertion.
- No certificate; `securityreviewer` must not claim "SOC 2 compliant".

## Falsifier

A doc claims a SOC 2 audit/certificate/compliance, or a listed control
has no referenced artifact — `soc2_readiness_test.go` pins headings and
no-cert wording; claims register R2 enforces globally.
