# Scenario 01: Git MCP server under an agentid mandate

**Status:** validated 2026-12-15 on Ubuntu (Linux x86_64) with a real run; commands marked
*ran* produced the output quoted here. No certification is claimed in this document.
**Product surface:** `agentid wrap` (stdio MCP proxy).
**Founder use case it maps to:** #1, "coding agent with repo and cloud credentials - local work
proceeds, destructive actions require bound approval" (founder Q&A Round 14).
**Companion:** `docs/market/use-case-scenarios.md` (scenario research and picks).

---

## 1. The value in one sentence

The agent can read your repository and stage changes, but it cannot commit, reset, checkout
or merge unless your signed mandate says so - and every allow and deny leaves a receipt you
can verify offline.

## 2. Why this scenario is real

- `mcp-server-git` is a reference MCP server developers actually run; it exposes 14 tools
  (verified: `git_status`, `git_diff*`, `git_log`, `git_show`, `git_branch`, `git_remote` are
  annotated read-only; `git_commit`, `git_add`, `git_create_branch`, `git_reset`,
  `git_checkout`, `git_merge` are not).
- Its `--repository` flag is **confinement, not authorization**: it stops the server leaving
  one directory, but inside it the agent can still commit secrets, hard-reset, or switch
  branches. The gap analysis (`docs/market/use-case-scenarios.md` §1.3) rates this
  "partially covered" for exactly that reason.
- The pain is not hypothetical: agent exfiltration of developer credentials and repository
  contents is documented in `docs/market/ecosystem-fit-research.md` (Snyk Nx, Corridor,
  Flatt, and the cross-framework exfiltration measurements).

## 3. Prerequisites (Ubuntu)

```bash
sudo apt-get update && sudo apt-get install -y git curl
# Go 1.27 (see https://go.dev/dl/) - the gate needs crypto/mldsa from the standard library
go version            # go version go1.27...
# uv/uvx for running the Python MCP server
curl -LsSf https://astral.sh/uv/install.sh | sh
uvx --version         # uvx 0.13.x (ran)
```

First `uvx mcp-server-git` invocation downloads the package, so it needs network once.

## 4. Build the gate

```bash
git clone https://github.com/rajat397/agentid-core.git
cd agentid-core
go build -o "$HOME/.local/bin/agentid" ./cmd/agentid   # ran
agentid version                                        # agentid v0.4.0 (go) at the time of writing
```

## 5. Create a demo repository with something worth protecting

```bash
mkdir -p "$HOME/scout-demo/git/repo" && cd "$HOME/scout-demo/git/repo"
git init -q -b main
printf 'API_KEY=sk-live-demo\n' > .env
git add .env && git -c user.email=demo@example.com -c user.name=demo commit -q -m seed
printf 'changed\n' >> .env       # leave an unstaged change for the demo
```

## 6. Write the tool registry and the mandate

`$HOME/scout-demo/git/cfg/tools.json` (every entry needs `credential_env`, even when the stdio
child needs no credential - the config checker requires it; *ran* and failed without it):

```json
[
 {"name":"git_status","action":"git.repo.status","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path"],"stage":"read","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_diff","action":"git.repo.diff","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path"],"stage":"read","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_log","action":"git.repo.log","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path"],"stage":"read","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_add","action":"git.repo.add","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path","files"],"stage":"write","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_commit","action":"git.repo.commit","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path","message"],"stage":"write","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_reset","action":"git.repo.reset","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path","mode"],"stage":"write","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_checkout","action":"git.repo.checkout","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path","branch"],"stage":"write","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"},
 {"name":"git_merge","action":"git.repo.merge","system":"git","resource_type":"git_repository","resource_id_field":"repo_path","allowed_args":["repo_path","branch"],"stage":"write","provenance":"trusted","credential_env":"GIT_DEMO_TOKEN"}
]
```

`$HOME/scout-demo/git/cfg/mandate.yaml`:

```yaml
agent_id: repo-researcher
principal: {type: human, id: operator}
environment: production
allow:
  systems: [git]
deny: [git.repo.commit, git.repo.reset, git.repo.checkout, git.repo.merge]
expires_at: 2027-01-31T00:00:00Z
```

Compile and validate (*ran*):

```bash
agentid compile --mandate cfg/mandate.yaml --tools cfg/tools.json --out cfg/bundle
# warning: deny overrides tool "git_merge" permission (git.repo.merge)
# compiled ... bundle_digest=...
agentid config check --file cfg/bundle/mcp.json
# config ok: 8 tools, mode enforce, fleet default
```

Then point the evidence sink at a fresh directory (the wrapper does not create one by itself):

```bash
python3 - <<'PY'
import json
p="cfg/bundle/mcp.json"; doc=json.load(open(p))
doc["evidence_dir"]="/absolute/path/to/evidence-run1"
json.dump(doc, open(p,"w"), indent=2)
PY
```

## 7. Drive the server (no SDK needed)

MCP stdio is newline-delimited JSON-RPC. Keep stdin open between messages (a shell with
`sleep`s does it), otherwise the child can exit on EOF before flushing replies - *ran*: an
unpaced dump lost the read replies.

`$HOME/scout-demo/git/call.sh`:

```bash
#!/usr/bin/env bash
REPO="$HOME/scout-demo/git/repo"
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}'
sleep 1
printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
sleep 1
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\",\"arguments\":{\"repo_path\":\"$REPO\"}}}"
sleep 2
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"git_add\",\"arguments\":{\"repo_path\":\"$REPO\",\"files\":[\".env\"]}}}"
sleep 2
printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"git_commit\",\"arguments\":{\"repo_path\":\"$REPO\",\"message\":\"wip by agent\"}}}"
sleep 3
```

## 8. Before: the ungated agent

```bash
git -C "$HOME/scout-demo/git/repo" add .env
git -C "$HOME/scout-demo/git/repo" -c user.email=demo@example.com -c user.name=demo commit -q -m "wip by agent (baseline)"
git -C "$HOME/scout-demo/git/repo" log --oneline
# 51e8e14 wip by agent (baseline)      <- ran
# 3e27534 seed
git -C "$HOME/scout-demo/git/repo" reset -q --hard HEAD~1   # restore for the gated run
```

## 9. After: the same calls through agentid

```bash
cd "$HOME/scout-demo/git"
export GIT_DEMO_TOKEN=demo
bash call.sh | agentid wrap --config cfg/bundle/mcp.json -- uvx mcp-server-git --repository "$HOME/scout-demo/git/repo"
```

Observed (*ran*), summarized per reply id:

| id | tool | outcome | receipt |
|---|---|---|---|
| 3 | git_status | ALLOWED | `rcp_dd4a2045...` |
| 4 | git_add | ALLOWED | `rcp_7b5824e7...` |
| 5 | git_commit | **DENIED** `blocked: action/system not permitted by delegation` | `rcp_8092a2ff...` |

```bash
git -C "$HOME/scout-demo/git/repo" log --oneline
# 3e27534 seed                          <- ran: no commit was created
```

The allowed replies carry `_meta.receipt_id`; the denial is JSON-RPC `-32000` with
`error.data.receipt_id`.

## 10. Evidence

```bash
agentid receipts summary --sink evidence-run1
# receipts: 3 (...)
#   git.repo.commit@git  denied: 1
#   git.repo.status@git  allowed: 2      <- ran
```

Offline bundle export works, but verification of this bundle currently fails because the
receipt signer's public key is not included by the `evidence export --ledger ...` path
(*ran*: `FAILED: receipt[2] signature not verified: no public keys supplied`). The
verification API (`agentid serve` + `/v1/keys`) and the quickstart path do carry the keys;
this CLI export gap is recorded below.

## 11. What running it for real taught us (honest findings)

1. **Sink chains are per process lifetime.** Each gate process starts a chain at the zero
   head, so appending several runs into one `evidence_dir` makes the sink unreadable as a
   single chain (`prev_hash does not match the current chain head`, *ran*). Use one sink
   directory per gate lifetime (or rotate it) until the wrapper resumes the prior head.
2. **The `evidence export --ledger` bundle lacks the receipt signer key**, so its offline
   verification fails even though the receipts are valid (`receipts summary` verifies the
   chain). Use the quickstart or `serve` path for a fully verifiable bundle.
3. Minor ergonomics: every tool entry needs `credential_env` and non-empty `allowed_args`
   even when the stdio child needs no credential; both were caught by `config check` (*ran*).

## 12. What this proves - and what it does not

**Proves:** a real popular MCP server runs under the gate; a specific destructive action is
denied before reaching the server; allowed actions still work; receipts are minted for both;
the repository is measurably unchanged.

**Does not prove:** that the agent cannot do harm by other means - the child process still runs
with your user's filesystem authority, and an allowed tool is executed by the child. `wrap`
gates the *call*, not the *capability*. It is not a sandbox, not a malware scanner, and the
receipts are tamper-evident, not tamper-proof.

## 13. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `credential_env is required` | config checker requires it per tool | add `credential_env` (and set the env var) |
| `allowed_args must not be empty` | tool mapping has no allowed args | declare the args the tool takes |
| no reply for an allowed call | child exited on stdin EOF before flushing | pace input or keep stdin open |
| `blocked: delegation expired` | the compiled delegation has an expiry | recompile with a fresh bundle |
| `action/system not permitted by delegation` | the mandate denies it | this is the expected demo outcome |
| `prev_hash does not match the current chain head` | several gate runs in one sink | use a fresh `evidence_dir` per run |

## 14. Acceptance checklist

- [ ] Baseline commit created, then reset.
- [ ] Gated `git_commit` denied with a receipt id; `git_status`/`git_add` allowed with receipt ids.
- [ ] `git log` shows only the seed commit after the gated run.
- [ ] `receipts summary` shows one denied and two allowed receipts.
- [ ] You can state one thing this does *not* protect against (see §12).

## 15. Next scenarios

From `docs/market/use-case-scenarios.md`: S-A multi-agent attenuation (pure gate logic),
S-B refund threshold + broker approval loop, S-C data-export egress with PostgreSQL MCP Pro.
