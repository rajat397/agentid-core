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

- Only tools mapped in the wrapper config are gated. By default an
  unmapped or missing `tool_name` returns allow (the call proceeds under
  your framework's own permissions) — the gate cannot see what it was
  never told about. Set `"strict_unmapped": true` in the wrapper config
  to deny unmapped/missing tool names instead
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

For Claude Code itself, the native hook path is documented in
[claude-code-hook.md](claude-code-hook.md); for MCP servers,
[mcp-transport-adapter.md](mcp-transport-adapter.md).
