# HTTP gate (`hook-serve`)

One decision seam for any agent framework: your code POSTs the intended
tool call to the gate before it runs; the gate answers allow or deny.
The same Go wrapper config (`mint-dev` writes a starter one) drives it.

## Start

```bash
go build -o agentid ./cmd/agentid
./agentid mint-dev --out /tmp/agentid-gate
./agentid hook-serve --config /tmp/agentid-gate/mcp.json --addr 127.0.0.1:8092
# agentid pre-tool decisions on 127.0.0.1:8092/v1/pre-tool
```

`mint-dev` writes dev keys, a delegation, the stock profile, and
`mcp.json` (tools: `lookup_ticket`, `echo_via_child`, `purchase_ads`).

## Ask before the tool runs

```bash
curl -s -X POST http://127.0.0.1:8092/v1/pre-tool \
  -H 'Content-Type: application/json' \
  -d '{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":"1500.00","currency":"USD"}}'
```

Request: a Claude Code hook-shaped event — `tool_name` (string) and
`tool_input` (object). Malformed events fail closed
(`{"allow":false,"reason":"malformed hook input"}`).

Response — allow:

```json
{"allow":true,"receipt_id":"rcp_…"}
```

Response — deny:

```json
{"allow":false,"receipt_id":"rcp_…","reason":"blocked: stage=side_effect requires approval (no approval supplied)"}
```

(`approval_request_id` appears only when an approval workflow is
configured programmatically; the file-configured `hook-serve` path
does not set it today.) A read inside the mandate (`lookup_ticket`)
instead returns the allow shape above with a receipt id — its
downstream must be running, or the gate reports the downstream error.

In shadow mode the response also carries `shadow_verdict`
(`allow`/`deny`) — the would-have-been verdict while enforcement is off.

## Semantics (read before wiring)

- Only tools mapped in the wrapper config are gated. Unmapped or missing
  `tool_name` **denies by default** (mapped-or-deny since the flip); set
  `"allow_unmapped": true` in the wrapper config to restore the legacy
  allow-through instead. `"strict_unmapped": true` remains accepted and
  also forces deny
  (`{"allow":false,"reason":"unmapped tool denied (strict mode): …"}`,
  no receipt — there is no envelope to receipt). Strict deny applies
  even in shadow mode (consistent with unknown-tool/strict-consequential
  shadow blocks); there is no shadow_verdict carve-out for unmapped tools.
- A mapped denial is produced *before* downstream execution, with a
  signed receipt id you can log or surface to the user.
- Treat transport errors and non-allow verdicts as hard stops in your
  callback/handler/middleware. The gate fails closed on malformed
  input; your seam should fail closed on unreachable gates.

## Framework seams

- LangChain/LangGraph: call from middleware before tool execution.
- Google ADK: call from `before_tool_callback`.
- CrewAI: call from a `PRE_TOOL_CALL` hook; abort on deny.
- Semantic Kernel: call from a function-invocation filter; invoke
  `next` only on allow.
- AutoGen Core: call from a runtime intervention handler. (No
  AgentChat-level seam is claimed.)
- OpenAI Agents SDK: call from the `tool_input_guardrail` seam — the
  blocking seam. RunHooks are observational and cannot block.
- n8n: HTTP Request node before the tool node; IF `allow` continue,
  otherwise Stop And Error. The workflow carries no credentials; the
  gate brokers them.

## Approval endpoints (mcp-serve)

When the wrapper runs under `mcp-serve`, approval requests created by
threshold obligations are reviewable over HTTP. Approval authentication is
separate from the MCP client bearer token (an agent that can call tools
cannot approve its own requests):

- `GET /v1/approvals?status=pending` — list requests
- `GET /v1/approvals/{id}` — one request
- `POST /v1/approvals/{id}/review` — `{"decision":"approve"|"reject","notes":"…"}`

Configure the approval credential with `"approval_auth_token_env"` in
`mcp.json` (name of an environment variable holding the bearer token) or
`mcp-serve --approval-auth-token-env <NAME>`. With no approval auth
configured the endpoints return 503 (fail closed); a wrong/missing credential
returns 401. The MCP client token (`--auth-token-env`) is never accepted here.

Approving requires a reviewer signer: set `"approval_reviewer_key"` in
the wrapper config (PEM private key; dev keys only in the shipped
wiring). Without it, approve returns 503 (reject still works).

Besides the approval bearer token, ticket/IdP systems can authenticate with an
HMAC signature: set `"approval_hmac_secret_env"` (env var name holding
the shared secret) and send `X-Agentid-Timestamp` (unix seconds, ±5m)
plus `X-Agentid-Signature` = hex HMAC-SHA256(secret, ts+"."+body). Approvals
are recorded by the (optionally durable, `approval_dir`) workflow and
bind to the envelope digest. Static-token/HMAC reviews are key-identified
(`approver_assertion {source: key, subject: <reviewer kid>}`); use OIDC or
Slack interactive review for a human-bound approver identity.

Paging: set `"approval_webhook_url"` to a Slack incoming webhook and
new requests POST a summary message (request id, action, system,
reason — no action links, no payloads) to it, best-effort: notifier
failure never blocks request creation. With `"approval_slack_buttons":
true` the message carries Approve/Reject buttons; point the Slack app's
Interactivity Request URL at `POST /v1/approvals/slack/interactive`
(signing secret via `"approval_slack_signing_secret_env"`; signatures
and 5-minute freshness verified before any workflow mutation, and the
Slack user id is recorded in the request notes). Native Slack button flows and
ticket/IdP transports remain target; reviewers approve through these
authenticated endpoints.

OIDC operator identity (optional, beside the approval bearer token): set
`"approval_oidc_issuer"`, `"approval_oidc_audience"`, and
`"approval_oidc_jwks_file"` or `"approval_oidc_jwks_url"` (issuer+audience
plus exactly one JWKS source). URL mode refetches on an unknown `kid`
(rate-limited) and keeps the last-good keys if the fetch fails. Reviewers may then send
`Authorization: Bearer <JWT>` signed by a JWKS key (RS256 or ES256),
with `iss`/`aud`/`exp`/`nbf` enforced; the verified `sub` is appended to
the request notes as `[oidc:<sub>]`, becomes the signed approval's
`approver` identity, and is recorded inside the signed approval body as
`approver_assertion {source: oidc, issuer, subject}`. The JWKS file is read at startup.

Broker secret sources (`broker_secret_source`): `env` (default),
`file` (`broker_secret_dir`), `command` (`broker_secret_command`),
`vault` (KVv2; `broker_secret_vault_addr/prefix/field`, token from
`VAULT_TOKEN`), `awssecrets` (Secrets Manager GetSecretValue via stdlib
SigV4; credentials/region from `AWS_*` env, optional
`broker_secret_aws_endpoint`), `gcpsecrets` (Secret Manager `:access`;
`GOOGLE_CLOUD_PROJECT` + `GOOGLE_ACCESS_TOKEN`, optional
`broker_secret_gcp_endpoint`), or `chain` (env → file → command → vault → awssecrets → gcpsecrets; each extra is included only when its config fields are explicitly set, and a chain with no extras refuses at load).
Secret values are resolved at call time and never stored in the wrapper
config file or receipts.

For Claude Code itself, the native hook path is documented in
[claude-code-hook.md](claude-code-hook.md); for MCP servers,
[mcp-transport-adapter.md](mcp-transport-adapter.md).
