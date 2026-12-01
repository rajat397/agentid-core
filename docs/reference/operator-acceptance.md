# Operator acceptance runbook

This runbook lets a stranger prove a fresh clone of `agentid-core` is
operator-ready without our help. Developer success is `go test ./...`
passing. Operator success is stricter: build from clean tree, enforce a real
gate, hold receipts, verify them offline, and reject a broken config — using
only the steps below.

## Prerequisites

- Go 1.27 or later (`go version`).
- Network access to fetch Go module dependencies on first build.
- No keys, no credentials, no prior checkout.

## Automated gates

```bash
git clone --depth 1 https://github.com/rajat397/agentid-core.git
cd agentid-core
./scripts/operator-acceptance.sh
```

Module and build cache reuse is allowed; the cold run cited in
[cold-clone-acceptance.md](cold-clone-acceptance.md) additionally used empty
caches to prove from-zero fetch.

Expected tail output:

```text
ALL OPERATOR GATES PASSED
```

What each gate proves:

1. Builds the shipped binaries (`./cmd/agentid`, `./tools/crosstest`) — the
   tree builds with your toolchain.
2. `agentid version` — the binary identifies itself.
3. `agentid quickstart` — a real allow and a real deny execute against a
   local downstream; receipts are minted and verify offline
   (`verify: offline VERIFIED`).
4. `agentid evidence verify` — the exported bundle verifies with the
   standalone command, not just in-process.
5. `agentid verify-signed` on a crosstest artifact — ES256 + ML-DSA-65
   signatures verify in Go. (`verify-signed` reads crosstest artifacts, not
   evidence bundles; feeding it a bundle fails closed with a redirect to
   `evidence verify`.)
6. `agentid config check` on a broken config — exits 2 with
   `config invalid: ...` on stderr (the script captures `2>&1`), proving the
   validator fails closed before any gate runs.

## Manual deployment steps (against your environment)

The script proves the software. These steps prove your deployment:

1. Write your operator `mcp.json` (tools, delegations, profile, keys) and
   run `agentid config check --file mcp.json`. Expect
   `config ok: N tool(s), mode <mode>, fleet <fleet>` and exit 0.
2. Start your surface (`agentid mcp-serve` / `wrap` / hook) and probe
   `GET /healthz`. Expect 200 `{"status":"ok"}`.
3. Send one over-cap call and one approved call; confirm the downstream saw
   only the approved one and both receipts verify offline.

## Falsifier

Operator acceptance fails if any automated gate prints `FAIL`, if
`quickstart` does not print `verify: offline VERIFIED`, if `config check`
accepts the broken config, or if the health probe answers anything but 200
`{"status":"ok"}`. Do not deploy on a partial pass.

## Limitations

- The script covers the open-core path only; operator execution commands
  (`config`, `health`, `key` lifecycles) live in the private enterprise
  module per [licensing.md](licensing.md).
- `quickstart` uses a development signer; production needs `ExternalSigner`
  with KMS/HSM.
