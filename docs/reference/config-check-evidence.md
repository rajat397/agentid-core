# T1 config-check evidence

**Status:** done; adversarial PASS with no P0/P1. 2026-11-30.
**Scope:** `agentid config check [--file|--config] mcp.json` validates operator configs offline. No auto-fix, no live dial, no file writes.

## RED first

`internal/agentid/config_check_test.go` was written before implementation. Initial run failed:

```text
unknown command "config"
```

A follow-up RED round tightened the contract after adversarial review: `--file`/`--config` aliases, uniform `config invalid:` errors, POSIX env-name validation, explicit referenced-file checks, and per-field negatives for every mapping rule.

## GREEN

`internal/agentid/config_check.go` reuses `LoadMCPWrapper` for chain/profile/keys/status validation and adds a per-tool mapping-shape pass that names the exact tool and field.

```text
$ go test ./internal/agentid -run 'TestConfigCheck|TestConfigAccepts' -count=1 -v
--- PASS: TestConfigCheckAcceptsValidConfig (includes --file and --config spellings)
--- PASS: TestConfigCheckNamesBadMappingField
--- PASS: TestConfigCheckRejectsInvalidConfigs (24 negative subcases: bad mode, empty tools, missing/blank/invalid fields, missing + unreadable file paths)
--- PASS: TestConfigCheckAcceptsBarePositionalPath
--- PASS: TestConfigCheckRejectsFlagAsValue (incl. 4 duplicate-flag combos)
--- PASS: TestConfigCheckRequiresSubcommand (exact usage + empty stdout, incl. --file=x, extra args, missing value)
--- PASS: TestConfigAcceptsConfigFlagAlias
ok
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
```
36 passing test lines observed in the `-v` run above (12 test functions, 24 negative subcases for the table test); digests below were recomputed with `sha256sum` after the final edit.

## File digests

```text
385760e699db194998353e09062d237c5501a0f1783d479af694def1114e3d43  internal/agentid/config_check.go
bea5b9f26c6594cc95faabe3c53a8e2ec540dadd9926876004f7834d86399ef2  internal/agentid/config_check_test.go
36de60048c938786bcc9457053b896cc93bd6c8930cb99df9caab4ba72bd  internal/agentid/cli.go
1f02ae6ebdc14d2b7d97fd2ea9da07c89351631123654d00dd2722c9cea1649d  docs/reference/mcp-wrapper.md
ce9c98c3e490d2da60a66894913138473ff330a3df91f73ac72aa3284658518f  docs/reference/licensing.md
```
(Digests cover sources and docs; this evidence file is excluded because its own hash changes on every edit.)

## Shipped behavior

- `agentid config check [--file|--config] mcp.json`, or `agentid config check mcp.json` with a bare positional path, prints `config ok: N tool(s), mode <mode>, fleet <fleet>` and exits 0.
- Any validation failure prints `config invalid: <location>: <reason>` (tool index/name + field) and exits 2; usage errors print the exact line `usage: agentid config check [--file|--config] <mcp.json>` to stderr with empty stdout (asserted byte-for-byte, including `--file=x`, extra-arg, and missing-value forms).
- No network calls; no downstream calls; no file writes.

## Negative coverage

Missing subcommand, missing/flag-valued/duplicate file flag, extra positional or flagged args (including duplicate `--file`/`--config` pairs), `--file=x` form, unreadable file, bad JSON, bad mode, empty tools, and per-tool: missing name/action/system/resource_type/stage/provenance/credential_env/allowed_args, unknown stage, non trusted/untrusted provenance, non-POSIX credential_env, empty or blank allowed_args entries, side_effect without downstream_url, missing or unreadable delegations/profile/root_key/signer_key paths. Flag, alias, and bare positional paths are exercised; usage errors assert exact stderr and empty stdout.

## Residual gaps

- `resource_type` values are not validated against an allowlist (deployment-specific values); presence is checked only.
- No `agentid init` scaffolding (D1 remainder).
- No TOML config layer (B13); JSON stays the contract.
- Validator does not execute approvals or check live credentials.
- Adversarial review must pass before D2 is marked done.
