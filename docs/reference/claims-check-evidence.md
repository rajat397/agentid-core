# T24 claims-check evidence

`scripts/check-claims.sh` enforces the seven rules in
`docs/reference/claims-register.md` against every tracked text file
(generated `playground/dist` excluded), wired into the CI `test` job. A hit
outside the documented honest contexts and file allowlists fails the build.

## Run

```text
$ ./scripts/check-claims.sh
PASS: R1 clean (allowlisted contexts only)
PASS: R2 clean (allowlisted contexts only)
PASS: R3 clean (allowlisted contexts only)
PASS: R4 clean (allowlisted contexts only)
PASS: R5 clean (allowlisted contexts only)
PASS: R6 clean (allowlisted contexts only)
PASS: R7 clean
ALL CLAIMS GATES PASSED
```

> Historical transcripts below predate the PASS caveat line; gate PASS
> means vocabulary compliance only, not honesty proof (P21-R06).

## What the first run caught (all triaged)

- `licensing.md` "certified channels" → reworded to "partner channels".
  The register forbids the word rather than carrying an allowlist for it.
- `threat-model.md` SOC 2 control mappings → kept under a documented file
  allowlist: the table is labeled target-design, with SOC 2 controls called
  out as design targets or customer deployment responsibilities.
- `PRODUCT.md`, `README.md`, `standards-matrix.md`, `overview.md`,
  `threat-model.md`, playground limits band → all `tamper-proof` hits are
  explicit negations (`Not claimed`, `not tamper-proof`, `never overclaim`)
  or NIST-source quotations; encoded as honest-context patterns, not file
  allowlists, so new violations in those files still fail.
- `PRODUCT.md` "testimonials" hits → both inside `Not claimed` / `must not
  be fabricated` lists; encoded as honest contexts.

## RED

- `TestClaimsRegisterMatchesEnforcement` failed while the register and
  script were missing, and pins rule-ID parity (plus rule-count parity)
  between the register table and the script plus the `licensing.md` reword.
- The script itself failed on first run (`CLAIMS CHECK FAILED`) until every
  hit above was fixed or documented — the register was built by triage, not
  asserted clean.

## Review hardening (second pass)

The adversarial review found the honest-context filters overbroad. Fixed
one at a time with negative controls (violating lines appended to
`README.md`, script re-run, reverted via `git checkout`):

- R2 `readiness` and `not .*cover` removed (nothing relied on them);
  `customer deployment` narrowed to `customer deployment responsibilities`
  after `SOC 2 readiness achieved for all customer deployments` slipped
  through. Both now FAIL as required.
- R3 `without`, `pending`, `only if`, `revisit` removed (nothing relied on
  them); `FedRAMP pending approval coming soon` now FAILs as required.
- R1 extended to verb forms (`certify`, `certifies`); `We certify every
  release` now FAILs as required.
- R5 `trusted by` made case-insensitive; `trusted by acme` now FAILs.
- R4 `Source:.*NIST` narrowed to `NIST p.5` citations; `Source: NIST
  certified tamper-proof X` now FAILs. R6 extended to `guaranteeing`.
- Rule-call count parity added to the Go test; script header records the
  `git ls-files` / `xargs` assumptions.

## Self-trigger fix (third pass)

The re-review caught the evidence file tripping its own gates: quoted
triage examples contain literal triggers. Fixed by extending the documented
`SELF` apparatus allowlist to `claims-check-evidence.md` with a recorded
rationale (enforcement files necessarily name what they forbid; they change
only under adversarial review), rather than by obfuscating the examples.
Canonical title aligned to `# T24 claims-check evidence` to match the
filename and mirror. Re-verified: script green on the tree, exit 1 on an
injected `We certify SOC 2 readiness with FedRAMP pending` line.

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
4eb65c2ddc7ca47bce5f85c188d3335f6099e0326f174e6ce545a76b5ae6a832  scripts/check-claims.sh
3a23ae954a17c1b0a13843aff2212d2278dedd56c06715851a76293f396dd146  docs/reference/claims-register.md
3769fcff756e6536c7702bf3f7a2d0239bbde36dc70ab84f2ca9d0e141b0fc9c  docs/reference/licensing.md
4018c3d782eb11f0ee938566c09d2822c3b4d352df05add737682b19352f62ea  internal/agentid/claims_check_test.go
4e47cfa363797c9bbf447f8bd00c5648e15b235ec300ca1976da703061711fd5  .github/workflows/ci.yml
```

## Shipped behavior

- Seven rules (R1 product certification, R2 framework scope, R3 regulated
  markets, R4 absolutes, R5 social proof, R6 guarantees, R7 SLSA levels)
  with documented honest contexts and file allowlists carrying rationales.
- CI `test` job runs the check before the CLI smoke tests.
- `licensing.md` borderline phrase removed rather than allowlisted.

## Residual gaps

- Pitch materials in `agent-identity/docs/pitch/` are out of this repo's
  scope; the same rules apply by policy when they are sent, enforced by
  review rather than script.
- The check is lexical, not semantic: novel misleading phrasings outside
  the patterns still need reviewer judgment.
- Adversarial review must pass before T24 is marked done.
