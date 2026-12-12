# T30 team-bundle evidence

`scripts/team-bundle.sh` assembles one installable T1 unit — binary,
multi-tool config template, reference adapters, version-stamped runbook,
checksum manifest — and `TestTeamBundleInstallsAndVerifies` builds it from
the local tree (no external module dependencies; offline in the tested
environment) and proves it installs and verifies.

## Run

```text
$ ./scripts/team-bundle.sh --binary <local-agentid> <out>
PASS: binary installed (version dev)
PASS: config, adapters and referenced docs staged
PASS: runbook written
PASS: manifest verifies
TEAM BUNDLE READY: <out>
```

The Go test then proves the bundle: `bin/agentid version` reports,
`sha256sum -c SHA256SUMS` passes, and `agentid config check` on the
unfilled template fails closed with exit 2
(`config invalid: delegations: cannot read file...`) — the validator is
live in the bundle before any operator keys exist.

## RED

- `TestTeamBundleInstallsAndVerifies` failed while the script was missing,
  and pins the bundle contents (binary, config template, adapter manifest,
  runbook, manifest) plus install-and-verify behavior.

## GREEN

(abbreviated transcript — package-level results only)

```text
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
$ ./scripts/check-claims.sh
ALL CLAIMS GATES PASSED
```

## File digests

```text
fd79cbb00b3b540623894389b14964aa02623c8d00b2502a3874e2744396471f  scripts/team-bundle.sh
358a3c6168930e2d5f9b2681a24c7d9c3117ac1ba9c98da145b12d323d8ee7da  config/mcp.example.json
ff1bfd21ea584d91ca8df5b09eca2088380dda04ac0c92f93ea1cd01942ef7c6  internal/agentid/team_bundle_test.go
8d0859168435f82484cf1e6d6f857611cc5b40fe2992060bc29983e2e99baf20  docs/reference/licensing.md
```

## Shipped behavior

- Bundle layout: `bin/agentid`, `config/mcp.example.json` (two tools:
  ad-credit purchase + ticket resolve), `adapters/manifest.example.json`,
  `docs/RUNBOOK.md` (verify → fill config → `config check` → shadow wrap
  → rotate → observe), `SHA256SUMS` self-verifying.
- `--binary` path is offline and CI-safe; without it the script fetches the
  signed release via `install.sh` (cosign-verified).
- Runbook key-ceremony step points at the enterprise boundary per
  `licensing.md` — the bundle ships no keys; `mint-dev` writes local dev keys only.

## Review fixes

Adversarial review found two P1s, three P2s and three P3s; all fixed:

- P1: the runbook's `wrap --mode shadow` flag does not exist (silently
  ignored → enforce). Runbook now sets `"mode": "shadow"` in the config,
  drops the flag, and `licensing.md` was corrected; the test asserts the
  string is gone.
- P1: the earlier claims-gate PASS did not scan untracked T30 files.
  Staged with `git add -N` and re-ran the gate.
- P2: six docs referenced by the runbook are now staged into the bundle
  and covered by SHA256SUMS; test asserts their presence.
- P2: rotation wording now states the mechanism only, explicitly not a
  shipped command (local key lifecycle/rotation automation are licensed
  enterprise capability); test asserts the false claim is gone.
- P2: runbook version stamp derived from the bundled binary's `version`
  output; test asserts it matches.
- P3: fresh staging directory, refusal to bundle into an existing OUT,
  `find -print0 | xargs -0` for the manifest.
- P3: hermetic wording scoped ("no external module dependencies; offline
  in the tested environment"); transcript marked abbreviated.
- P3: quoted heredoc (`<<'RUNBOOK'`) so backticks stay literal; a second
  review caught that the rewritten runbook was otherwise mangled by shell
  command substitution. Presence assertions on the generated runbook now
  cover every literal span and staged doc path.

## Residual gaps

- Key rotation automation is T4; the bundle documents the mechanism
  (`key-chain.md`) and the runbook step, not the automation.
- The observability pack is T5; the runbook points at existing
  `/healthz` + OTel/metrics surfaces.
- Adversarial review must pass before T30 is marked done.
