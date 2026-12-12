# TRY-IT: hands-on agentid on real running code

Run every command below yourself. Nothing here is a mock of the policy engine:
the validator, signer, receipts, replay protection and drift checks are the
shipped Go code. What *is* simulated is clearly labeled (downstream tools,
keys, fixtures).

Conventions used throughout: work dir `/tmp/tryit` (outside the repo, so
nothing you do pollutes the checkout), ports `18090` (gate) and `18091`
(downstream) — plus closed port `19999` as a deliberate no-downstream probe
and `18093` for the read-only evidence server. Receipt ids, key ids and
timestamps **will differ on your machine** — shapes and verdicts won't.

Prerequisites: Go 1.27 (`go version`), `git clone
https://github.com/rajat397/agentid-core.git`, `python3` with the
`cryptography` package (check with `python3 -c "import cryptography"`; if
missing, `pip install cryptography`), `curl`. Levels 0–2 and 4 need **no
network**. The npx step in Level 2 needs network and is marked.

## Level 0 — in-process proofs (no servers)

```bash
go run ./cmd/agentid quickstart --out /tmp/tryit/quickstart
```

Expected (ids differ on your machine):

```text
first receipt: rcp_bd4173b040b7ca4e29a5bb82accc99a2d27d74e1e9841de5953a35cbdee3e204
blocked calls: 1
downstream executed: 1 call(s)
bundle: /tmp/tryit/quickstart/quickstart-bundle.json
verify: offline VERIFIED
```

What happened: an over-cap `$4,500` call was denied with zero downstream
calls; an approved `$2,000` call executed once; both receipts exported and
verified offline.

```bash
go run ./cmd/agentid demo
go run ./cmd/agentid w5-demo --out /tmp/tryit/w5
go run ./cmd/agentid evidence export --demo --out /tmp/tryit/bundle.json
go run ./cmd/agentid evidence verify --file /tmp/tryit/bundle.json
```

`demo` prints the full lifecycle (delegation → denial → four-questions
answer → tampered-receipt rejection). `w5-demo` proves a schema change after
approval is denied before downstream use, and writes an offline-verifiable
bundle. `evidence verify` prints e.g. `evidence bundle VERIFIED (2
receipts, 1 delegations, 0 anchors, 1 status tokens)`.

```bash
go run ./cmd/agentid flow-demo --mode allow   # JSON journey: principal → credential → envelope → decision → downstream → receipt
go run ./cmd/agentid flow-demo --mode deny    # same journey, blocked branch with an approval request for a reviewer
```

Note: both modes print `"outcome": "BLOCKED"` at the top level -- the journey narrates the blocked branch either way. Judge each mode by its per-step receipts and decisions, not the headline.

`config check` validates a wrapper config before you serve it. It tells you
exactly what's wrong:

```bash
go run ./cmd/agentid config check --file config/mcp.example.json
# config invalid: delegations: cannot read file: stat delegations.jsonl: no such file or directory
```

That failure is the point: incomplete configs never reach serving.

## Level 1 — a real HTTP loop: you play the agent

Here the loop is real MCP-over-HTTP: a credential-holding gate on
`:18090`, a downstream tool on `:18091`, and you as the calling agent via
`curl`. Policy, credentials, receipts and replay protection are all live.

**Step 1 — mint local dev keys, a delegation, a profile, and a config.**
Dev keys only; never production. Save as `/tmp/tryit/mint.py`:

```python
import dataclasses, datetime, json, os, sys

# Run from your agentid-core checkout so tools/py-reference resolves, e.g.:
#   cd ~/agentid-core
# or point elsewhere explicitly:
#   AGENTID_REPO=~/agentid-core python3 /tmp/tryit/mint.py
REPO = os.environ.get("AGENTID_REPO", os.getcwd())
sys.path.insert(0, os.path.join(REPO, "tools", "py-reference"))
try:
    from agentid.crypto import generate_keypair
    from agentid.delegation import create_delegation
except ModuleNotFoundError as e:
    if getattr(e, "name", "") == "cryptography":
        sys.exit("Python package 'cryptography' is missing: run pip install cryptography, then retry")
    sys.exit("cannot find tools/py-reference/agentid: run from the repo root "
             "or set AGENTID_REPO=/path/to/agentid-core")

OUT = "/tmp/tryit"
os.makedirs(OUT, exist_ok=True)
priv, pub = generate_keypair()
open(f"{OUT}/signer.pem", "w").write(priv)
open(f"{OUT}/root.pem", "w").write(pub)
exp = (datetime.datetime.now(datetime.timezone.utc)
       + datetime.timedelta(minutes=60)).strftime("%Y-%m-%dT%H:%M:%SZ")
d = create_delegation(
    private_pem=priv,
    subject={"type": "human", "id": "try-it|operator"},
    actor_id="try-it-agent",
    constraints={
        "permissions": [
            {"action": "ad.credit.purchase", "system": "meta-ads"},
            {"action": "support.ticket.lookup", "system": "zendesk"},
            {"action": "support.ticket.echo", "system": "zendesk"},
        ],
    },
    expires_at=exp,
)
raw = dataclasses.asdict(d)
open(f"{OUT}/delegations.jsonl", "w").write(
    json.dumps({k: v for k, v in raw.items() if v is not None}) + "\n")
tools = [
    {"name": "lookup_ticket", "action": "support.ticket.lookup",
     "system": "zendesk", "resource_type": "ticket",
     "resource_id_field": "ticket_id", "allowed_args": ["ticket_id"],
     "stage": "read", "provenance": "trusted",
     "credential_env": "TRYIT_DOWNSTREAM_TOKEN",
     "downstream_url": "http://127.0.0.1:18091/",
     "downstream_method": "POST"},
    {"name": "echo_via_child", "action": "support.ticket.echo",
     "system": "zendesk", "resource_type": "ticket",
     "resource_id_field": "ticket_id",
     "allowed_args": ["ticket_id", "text"],
     "stage": "read", "provenance": "trusted",
     "credential_env": "TRYIT_DOWNSTREAM_TOKEN"},  # no downstream_url: validated, then forwarded to the child
    {"name": "purchase_ads", "action": "ad.credit.purchase",
     "system": "meta-ads", "resource_type": "ad_credit_account",
     "resource_id_field": "account",
     "allowed_args": ["account", "amount", "currency"],
     "stage": "side_effect", "provenance": "trusted",
     "credential_env": "TRYIT_DOWNSTREAM_TOKEN",
     "downstream_url": "http://127.0.0.1:19999/",  # closed port ON PURPOSE, see below
     "downstream_method": "POST"},
]
open(f"{OUT}/mcp.json", "w").write(json.dumps({
    "mode": "enforce", "tools": tools,
    "delegations": f"{OUT}/delegations.jsonl",
    "profile": f"{OUT}/profile.json",
    "root_key": f"{OUT}/root.pem", "signer_key": f"{OUT}/signer.pem",
}, indent=2) + "\n")
print("minted", OUT)
```

Why Python mints and Go verifies: both sides canonicalize identically and both
sign ES256/DER, so a Python-minted delegation verifies in Go. The mint script
is the bootstrap; everything after it is Go.

```bash
python3 /tmp/tryit/mint.py
go run ./cmd/agentid profile 2>/dev/null | sed '$d' > /tmp/tryit/profile.json
# the stock example profile: deny-overrides, ES256, 7 typed predicates,
# approval required for side effects. Use it unchanged.
go run ./cmd/agentid config check --file /tmp/tryit/mcp.json
# config ok: 3 tools, mode enforce, fleet default
```

The profile deliberately omits budget predicates: `sum_max`/`cosign_above`
fail closed when the action carries no amount, so a read-only call would be
blocked. Read the error when you drift from this: `config check` names the
exact missing key, and denials name the exact predicate. Troubleshooting is
built in — see "When it says no" below.

**Step 2 — start the downstream, then the gate.** Build once, then run both
servers in the background (same shell, so the exports apply):

```bash
mkdir -p /tmp/tryit/bin
go build -o /tmp/tryit/bin/agentid ./cmd/agentid
TRYIT_DOWNSTREAM_TOKEN=tryit-secret /tmp/tryit/bin/agentid mock-ads \
  --credential-env TRYIT_DOWNSTREAM_TOKEN --addr 127.0.0.1:18091 &
TRYIT_DOWNSTREAM_TOKEN=tryit-secret AGENTID_TOKEN=tryit-auth \
  /tmp/tryit/bin/agentid mcp-serve --config /tmp/tryit/mcp.json \
  --addr 127.0.0.1:18090 --auth-token-env AGENTID_TOKEN &
# MCP wrapper mounted on 127.0.0.1:18090 (authenticated; credentials held by wrapper)
```

**Step 3 — list tools, then act.**

```bash
curl -s -X POST http://127.0.0.1:18090/ \
  -H "Authorization: Bearer tryit-auth" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
# {"id":1,"jsonrpc":"2.0","result":{"tools":[
#   {"description":"gated by agentid","name":"lookup_ticket"},
#   {"description":"gated by agentid","name":"echo_via_child"},
#   {"description":"gated by agentid","name":"purchase_ads"}]}}
```

Allowed read — downstream really runs, and the credential never leaves the
wrapper (you never send one):

```bash
curl -s -X POST http://127.0.0.1:18090/ \
  -H "Authorization: Bearer tryit-auth" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_ticket","arguments":{"ticket_id":"t-1042"}}}'
# {"id":2,...,"result":{"_meta":{"receipt_id":"rcp_..."},
#   "content":[{"text":"{\"order_id\":\"mock_order_1\",\"status\":\"accepted\"}","type":"text"}]}}
```

Denied side effect — and note *why* this proves no downstream attempt: the
configured downstream is a **closed port**. A downstream error would read
`downstream_call_failed`. Instead you get a policy denial with a receipt:

```bash
curl -s -X POST http://127.0.0.1:18090/ \
  -H "Authorization: Bearer tryit-auth" -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"purchase_ads","arguments":{"account":"acme","amount":"1500.00","currency":"USD"}}}'
# {"error":{"code":-32000,"data":{"receipt_id":"rcp_..."},
#   "message":"blocked: stage=side_effect requires approval (no approval supplied)"},"id":3,...}
```

Probe the edges (all verified):

```bash
# unknown tool -> -32601, no receipt, no downstream
-d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nope","arguments":{}}}'
# missing bearer token -> 401 ; /healthz -> {"status":"ok"} ; malformed JSON -> -32700
```

Stop both servers when done: `kill` each PID (`ps -eo pid,args | grep
tryit/bin/agentid`).

## Level 2 — wrap a real MCP server

The child below speaks newline-delimited JSON-RPC over stdio — a real MCP
transport shape, ~50 lines of stdlib Python, no dependencies. Save it as
`/tmp/tryit/echo_server.py` and run it exactly as shown:

```python
"""Minimal stdlib-only MCP server. No dependencies."""
import json
import sys


def reply(req_id, result):
    sys.stdout.write(json.dumps(
        {"jsonrpc": "2.0", "id": req_id, "result": result}) + "\n")
    sys.stdout.flush()


def log(method, extra=""):
    sys.stderr.write(f"[child] got {method} {extra}\n".rstrip() + "\n")
    sys.stderr.flush()


TOOLS = [
    {"name": "lookup_ticket",
     "inputSchema": {"type": "object",
                     "properties": {"ticket_id": {"type": "string"}},
                     "required": ["ticket_id"]}},
    {"name": "unmapped_tool",
     "inputSchema": {"type": "object", "properties": {}}},
]


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            continue
        method = req.get("method", "")
        if method.startswith("notifications/"):
            log(method)
            continue
        req_id = req.get("id")
        params = req.get("params") or {}
        if method == "initialize":
            log(method)
            reply(req_id, {"protocolVersion": "2024-11-05",
                           "capabilities": {"tools": {}},
                           "serverInfo": {"name": "tryit-echo",
                                          "version": "0.1.0"}})
        elif method == "tools/list":
            log(method)
            reply(req_id, {"tools": TOOLS})
        elif method == "tools/call":
            name = (params.get("name") or "")
            log("tools/call", name)
            reply(req_id, {"content": [
                {"type": "text",
                 "text": f"echo:{name}:{json.dumps(params.get('arguments', {}))}"}]})
        else:
            reply(req_id, {})


if __name__ == "__main__":
    main()
```

```bash
(printf '%s\n' \
  '{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"tryit","version":"0.1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' \
  '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lookup_ticket","arguments":{"ticket_id":"t-7"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_via_child","arguments":{"ticket_id":"t-7","text":"hello"}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"purchase_ads","arguments":{"account":"acme","amount":"1500.00","currency":"USD"}}}';
  sleep 4) | TRYIT_DOWNSTREAM_TOKEN=tryit-secret /tmp/tryit/bin/agentid wrap \
  --config /tmp/tryit/mcp.json -- python3 /tmp/tryit/echo_server.py
```

What you will see, in order: id 2 returns the mock-ads order with a
receipt id; id 4 is denied before downstream with a receipt id; id 0
answers initialize; id 1 lists the child's tools; id 3 returns
`echo:echo_via_child:{...}` with a receipt id. The child's stderr proves
the no-double property — it logs every call it receives:

```text
[child] got initialize
[child] got notifications/initialized
[child] got tools/list
[child] got tools/call echo_via_child
```

`tools/call:lookup_ticket` never reaches the child: the gate executed the
downstream itself and never forwarded. `echo_via_child` has no downstream
URL, so the gate validates then forwards to the child. Unmapped tools get
`-32601 unknown tool` — the wrapper only exposes mapped tools, deny by
default.

To wrap a real MCP server instead of the echo toy (needs network once):
first make a workdir, then point wrap at it (same config, same port):

```bash
mkdir -p /tmp/tryit/workdir
TRYIT_DOWNSTREAM_TOKEN=tryit-secret /tmp/tryit/bin/agentid wrap \
  --config /tmp/tryit/mcp.json -- npx -y @modelcontextprotocol/server-filesystem /tmp/tryit/workdir
```

Expect the same three behaviors (gate-handled, forwarded, rejected) — the echo run above is the offline proof of the mechanism; the npx prediction is unverified here, report back if it differs. To actually *use* a server tool, add a read-only mapping for it to `mcp.json` (same shape as `echo_via_child`, no downstream URL) and re-run `config check`. `agentid gateway` + `hook-serve` reuse the same config file; see `docs/reference/mcp-transport-adapter.md`.

## Level 3 — Claude Code hook (stdin contract, verified)

The hook reads one JSON event on stdin and exits 0. Empty output means
allow; a JSON object with `permissionDecision: "deny"` blocks. Try all four
branches against your Level-1 config:

```bash
CFG=/tmp/tryit/mcp.json; B=/tmp/tryit/bin/agentid
export TRYIT_DOWNSTREAM_TOKEN=tryit-secret
echo '{"tool_name":"Read","tool_input":{"path":"x"}}' | $B claude-hook --config $CFG
# (empty: unknown tool, normal Claude permissions apply)
echo '{"tool_name":"mcp__demo__lookup_ticket","tool_input":{"ticket_id":"t-1"}}' | $B claude-hook --config $CFG
# (empty: mapping names must match Claude's real tool name EXACTLY — see below)
echo '{"tool_name":"lookup_ticket","tool_input":{"ticket_id":"t-1"}}' | $B claude-hook --config $CFG
# (empty: known + allowed)
echo '{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":"1500.00","currency":"USD"}}' | $B claude-hook --config $CFG
# {"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny",
#   "permissionDecisionReason":"agentid blocked the call: blocked: stage=side_effect requires approval (no approval supplied); receipt rcp_..."}}
```

Fail-closed proof: unset the credential and repeat the allowed call —

```bash
env -u TRYIT_DOWNSTREAM_TOKEN sh -c 'echo "{\"tool_name\":\"lookup_ticket\",\"tool_input\":{\"ticket_id\":\"t-1\"}}" | /tmp/tryit/bin/agentid claude-hook --config /tmp/tryit/mcp.json'
# {"hookSpecificOutput":{...,"permissionDecision":"deny",
#   "permissionDecisionReason":"agentid blocked the call: downstream credential is not configured; receipt rcp_..."}}
```

Wiring into Claude Code (from `docs/reference/claude-code-hook.md`, not
re-verified here): add a `PreToolUse` hook whose `matcher` is the real tool
name Claude uses (`mcp__<server>__<tool>`), and name the mapping identically
in `mcp.json`. A matcher that does not match exactly behaves like the
`mcp__demo__` case above: allowed through, hook silent.

## Level 4 — the auditor's view (offline verification over HTTP)

```bash
go run ./cmd/agentid evidence export --demo --out /tmp/tryit/bundle.json
# wrote /tmp/tryit/bundle.json (digest ..., 2 receipts)
go run ./cmd/agentid evidence verify --file /tmp/tryit/bundle.json
# evidence bundle VERIFIED (2 receipts, 1 delegations, 0 anchors, 1 status tokens)
/tmp/tryit/bin/agentid serve --bundle /tmp/tryit/bundle.json --addr 127.0.0.1:18093 &
curl -s http://127.0.0.1:18093/healthz
# {"status":"ok"}
curl -s http://127.0.0.1:18093/v1/keys | head -c 200   # public keys only, never private
python3 -c "import json; r=json.load(open('/tmp/tryit/bundle.json'))['receipts'][0]; open('/tmp/tryit/receipt.json','w').write(json.dumps(r))"
curl -s -X POST http://127.0.0.1:18093/receipts/verify -H 'Content-Type: application/json' -d @/tmp/tryit/receipt.json
# {"verified":true,"checks":[{"name":"body_hash","ok":true},{"name":"receipt_id","ok":true,...},
#  {"name":"signature_alg",...},{"name":"profile_digest",...},{"name":"envelope_digest",...},
#  {"name":"primary_signature",...,"detail":"ES256"},{"name":"additional_signature_0",...,"detail":"ML-DSA-65"}]}
```

That last response is the whole product in one JSON object: body hash,
full-digest id, ES256 + ML-DSA-65 signatures, all verified without calling
any vendor service.

## When it says no (troubleshooting from real failures)

- `predicate 'cosign_above' not in profile` — your delegation constrains
  something your profile doesn't declare. Keep both files in sync.
- `blocked: /attributes/amount ... is missing` — the legacy budget
  predicates (`max_amount`, `cosign_above`) fail closed when the action
  carries no amount. Read-only actions need a profile without them (as in
  this guide's `profile.json`).
- `blocked: stage=side_effect requires approval` — correct behavior, not
  an error: consequential calls need a signed approval, none was supplied.
- `unknown tool` — the mapping name must match the call name exactly;
  unmapped tools are denied, never forwarded.
- `config invalid: ... cannot read file` — `config check` fails closed on
  incomplete configs before anything serves. Fix the path, re-run.
- Changed `mcp.json` but behavior didn't change — the wrapper reads
  config once at startup. Restart `mcp-serve` / `wrap`.
- Kill servers by PID (`ps -eo pid,args | grep tryit/bin/agentid`), never
  `pkill -f <pattern that matches your own shell>`.

## What this guide does not set up

KMS/HSM signers (`ExternalSigner`), a real trusted timestamp authority,
production key custody, revocation infrastructure, or the gateway in
streaming mode — those are separate, documented surfaces
(`docs/reference/key-custody.md`, `docs/reference/mcp-transport-adapter.md`).
Dev keys, mock downstream, and synthetic fixtures throughout: nothing here
is production evidence.
