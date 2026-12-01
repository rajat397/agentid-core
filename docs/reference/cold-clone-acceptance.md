# T15 cold-clone acceptance evidence

A stranger with only Go installed proves operator readiness from a fresh
clone: build, enforce, receipt, verify offline, reject bad config. Developer
success is `go test ./...` passing; operator success is
`scripts/operator-acceptance.sh` printing `ALL OPERATOR GATES PASSED`.

## Cold run

Fresh `git clone` into `/tmp/opencode/coldclone` at commit `4ac0d6c`, empty
module cache (`GOMODCACHE=/tmp/opencode/coldmod`), empty `GOPATH` and `HOME`
(isolated, no credentials carried over), ambient Go toolchain:

```text
$ ./scripts/operator-acceptance.sh
PASS: tree builds
agentid dev (go)
PASS: version reports
first receipt: rcp_999915b539276b85
blocked calls: 1
downstream executed: 1 call(s)
bundle: /tmp/tmp.LqAcrSlzGd/quickstart/quickstart-bundle.json
verify: offline VERIFIED
elapsed: 11ms
PASS: quickstart enforces and verifies offline
evidence bundle VERIFIED (2 receipts, 1 delegations, 0 anchors, 0 status tokens)
PASS: evidence bundle verifies
cross-test artifacts emitted
FULLY VERIFIED: [ES256 ES256 ML-DSA-65 ML-DSA-65]
PASS: crosstest signatures verify
PASS: config validator fails closed
ALL OPERATOR GATES PASSED
```

## Bugs the gate caught before close

1. `evidence verify` on an exported bundle failed with `bundle manifest
   digest mismatch`. Root cause: `LoadEvidenceBundle` (`evidence.go`) rebuilt
   slices with `append` onto nil, converting an empty-but-present `[]` (e.g.
   `status_tokens`) into `null`, which changes the canonical body the
   manifest covers. Fixed by preserving empty-array presence in
   `evidenceBundleFromMap`; locked by
   `TestQuickstartBundleVerifiesThroughFileRoundTrip` (RED before the fix).
2. `verify-signed` on an evidence bundle failed with `delegation signature
   invalid`. Root cause was usage, not crypto: `verify-signed` reads
   crosstest artifacts, and `quickstart.md` wrongly told operators to feed it
   a bundle. Fixed: the gate emits a real crosstest artifact and verifies it;
   `VerifySignedArtifact` now fails closed with a redirect to
   `evidence verify` on bundle-shaped input (locked by
   `TestVerifySignedRejectsEvidenceBundleShape`); `quickstart.md` corrected.
3. `go run` masks the callee's exit code (always 1 with `exit status N`
   noise), which broke the fail-closed exit-code gate. The script builds the
   binary once and runs it for every gate.

## RED

- `TestOperatorAcceptanceScriptMatchesCLI` failed while the script and
  runbook were missing, and pins every `agentid <verb>` in the script to a
  registered CLI verb so the runbook cannot drift from the shipped CLI.
- `TestQuickstartBundleVerifiesThroughFileRoundTrip` failed with the exact
  production error (`bundle manifest digest mismatch`) before the loader fix.
- `TestVerifySignedRejectsEvidenceBundleShape` failed (bare signature error,
  no redirect) before the shape check.
- `TestVerifySignedAcceptsArtifactWithStrayReceiptsKey` failed with a false
  bundle redirect before the check became a receipts+manifest conjunction.
- The strengthened `TestOperatorAcceptanceScriptMatchesCLI` (expected verbs
  + six PASS markers) was shown to fail on a gate-deleted script copy before
  the script was restored byte-identical; the committed tree passes.

## GREEN

```text
$ go test ./... -count=1
ok  	github.com/rajat397/agentid-core/api
ok  	github.com/rajat397/agentid-core/integration
ok  	github.com/rajat397/agentid-core/internal/agentid
$ go vet ./... && go build ./... && git diff --check
(no output — all passed)
```

## File digests

```text
18c39677c73cc926385e37937c9c178dfe165aff440c472efa1a5f2543f60674  scripts/operator-acceptance.sh
979976b0a4c0622b6e274403cc2099b6e039f370050ba9a5f766269d17288c99  docs/reference/operator-acceptance.md
0933e9818914734b865de055c9814342443575b5387d3c235de5e666bdbb55cc  docs/reference/quickstart.md
c7693558fbde2e6340e47ed2bcc45d72eaaea98eeffaa6999e4681d7afe8953f  internal/agentid/operator_acceptance_test.go
5318304dedde7e57f40db10d5cbc250466b8e5b7c1ddf3787222148b5fa90c5b  internal/agentid/evidence.go
26f83aa64867371e466773573dca7cf3b7c2de381df5d822910124cde1fc4e34  internal/agentid/quickstart_test.go
56f77944ecd6b8bd5c5a8313bad56cdf2676741915e84e6b077e5919f5d9011e  internal/agentid/verify_cli.go
af6f13aeb8c970788bfd42e48e1a54f48978563ea99bab83233dc7c3754f81c5  internal/agentid/verify_cli_test.go
```
(The evidence file itself is untracked and excluded from its own digest
block, like every other evidence doc; the clone above predates it.)

## Shipped behavior

- `scripts/operator-acceptance.sh` (executable): 6 gates, first failure
  aborts nonzero; hermetic temp dirs; no keys required.
- `docs/reference/operator-acceptance.md`: stranger runbook with expected
  output, manual deployment steps (config check positive, `/healthz` probe,
  wrap smoke), and falsifier.
- `evidence verify` round-trips bundles with empty arrays.
- `verify-signed` rejects bundle-shaped input with a redirect.

## Residual gaps

- The runbook's manual deployment steps (real operator keys, live health
  probe, wrap smoke) are documented but not executed here; they need an
  operator environment.
- `quickstart` uses a development signer; production needs `ExternalSigner`
  with KMS/HSM.
- Adversarial review must pass before T15 is marked done.
