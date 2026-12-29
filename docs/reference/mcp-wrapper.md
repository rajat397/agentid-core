# MCP wrapper — the policy enforcement point that holds credentials

The agent talks JSON-RPC to this wrapper. The wrapper holds the downstream
credential and mints a receipt either way. The agent has no API to obtain
the credential. In enforce (default) the tool is called only on allow; in
shadow mode policy-denied calls still reach downstream (at most once) with `agentid_shadow`
(see Shadow mode).

## Trust boundary

- **Operator config owns authority**: tool → action/system, resource type,
  `stage`, `provenance`, `sensitivity_tier`, `budget_key`, allowed argument names.
- **Agent supplies only allowlisted arguments** (e.g. `amount`, `currency`,
  `account`). Any attempt to pass `stage`, `provenance`, `authority` or other
  authority fields is discarded — the mapping overwrites them.
- Validation uses the signed delegation chain, profile, signer key registry and
  (when present) a status token. A stale or unusable status token does not
  prevent startup: status-dependent consequential calls fail closed (AT-E009)
  until a fresh token is delivered by pull or `/status/push`.
- On allow: downstream HTTP call with `Authorization: Bearer <credential>` from
  an environment variable named in config; no credential in config/log/receipt.
- On deny: JSON-RPC `-32000` with `error.data.receipt_id` and no downstream call.
- Every `tools/call` — allowed or denied — produces a receipt in the wrapper's
  ledger. `tools/list` advertises names only.

## Commands

```
agentid mock-ads --credential-env MOCK_ADS_TOKEN --addr 127.0.0.1:8091
agentid mcp-serve --config mcp.json --addr 127.0.0.1:8090
```

`GET /healthz` answers `{"status":"ok"}` with no authentication. It is a liveness probe only — it proves the process serves HTTP, nothing about policy, credentials or receipts.

Config file fields: `tools[]`, `delegations` (JSONL), `profile` (JSON),
`root_key` (PEM), `signer_key` (PEM), optional `status_token`, `status_keys`,
`approval`, `fleet`. Credentials are referenced by env var name only.

Validate a config before wiring it:

```
agentid config check --file mcp.json
# config ok: 1 tool, mode enforce, fleet ads
```

Both `--file` and `--config` are accepted for the config path (the enterprise
binary documents `--config`; the core command accepts either). The check parses
the file, validates mode, every tool mapping field (including a strict
environment-variable name for `credential_env` and `downstream_url` for
`side_effect` tools), the delegation chain, profile, keys and status-token
pairing, and reports the exact bad tool and field (for example
`tools[0] (buy_ads): system is required`). Every validation failure starts
with `config invalid:`; only usage errors print the usage line instead. It
makes no network calls and writes nothing.

## Shadow mode

In **enforce** (default), only allowed calls reach downstream. In **shadow**,
policy-denied `tools/call` still reaches downstream in shadow (at most once; see below);
unknown tools, malformed calls, and operational errors never do.

`mode: "shadow"` wires the gate without blocking **non-S2-01** production traffic. **S2-01 consequential-approval failures are always blocked, even in shadow.** The
verdict is still computed and receipted, but a denied **non-S2-01** call is forwarded
downstream (stdio proxy) or executed (HTTP handler) instead of blocked; a consequential S2-01-invalid call is blocked before downstream, and
the response carries `agentid_shadow: {"verdict": "allow"|"deny",
"receipt_id": "<id>"}` under `_meta`. In shadow, policy-denied `tools/call`
is **denied→1, not denied→0** for **non-S2-01** (executed once with `agentid_shadow`); S2-01-invalid consequential calls are **denied→0**; in
enforce it is denied→0. Operational errors with no gate verdict
(schema/manifest drift, missing credential, downstream failure, unknown
tool, malformed input, policy unavailable, approval not approved,
`receipt failed`) are **always blocked**, in every mode — `shadow_error`,
never forwarded. Metrics record `shadow_allow` / `shadow_deny` /
`shadow_error` separately from enforce counters. Mappings with a
`downstream_url` are executed once by the gate itself; the proxy never
forwards them again, in any mode, so a tool can never run twice. The hook
surface carries the verdict in `HookDecision.ShadowVerdict`. `agentid
gateway`, `mcp-serve`, and `wrap` inherit `mode` from config; no surface
forces enforce.

Limitations: receipts are minted only for calls that reach the gate; unknown
tools and malformed calls fail closed without a receipt. Non-object downstream
results bypass `_meta` annotation on the stdio path (the ledger receipt row
remains the audit binding). Pending proxy entries expire after 10 minutes, so
a child that never replies cannot grow proxy memory without bound. Switching
modes on a long-lived process is restart-required; in-flight proxy state is
not migrated across a mode flip.

## Falsifier

An unauthorized `tools/call` reaches downstream, a denial has no receipt, an
agent-supplied authority field overrides the mapping, or the credential appears
in a tool result/error/receipt — `mcp_test.go` attacks all four.
