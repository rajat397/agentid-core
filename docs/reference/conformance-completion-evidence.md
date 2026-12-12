# T20/T21 conformance completion evidence

OWASP AISVS 1.0 row-level matrix (`docs/reference/aisvs-1.0-conformance.md`,
191 rows) and NIST ten-tenet mapping (`docs/reference/standards-conformance.md`)
completed: every `partial` now cites implemented code plus its explicit gap,
four over-claimed partials demoted to `absent` with cause, out-of-scope
chapters scoped by rationale, and every tenet row pinned to shipped files.
Locked by `TestConformanceMatricesAreComplete`.

## What changed

- 35 `partial` rows rewritten from boilerplate to
  `Implemented: <code> / Gap: <gap>` form, each citing
  `internal/agentid/` (or `scripts/`) paths.
- 4 demotions on evidence review (previously `partial`, now `absent` with
  cause): C9.3.2 (no output validation — content passes through annotated
  but unchecked), C12.2.1/C12.2.3 (no injection/jailbreak detector ships),
  C12.4.3 (no kill-switch/override surface exists to log).
- Scope preamble: chapters 1–8 (training data, model registry,
  accelerators, edge, model safety, supply-chain AI BOM, RAG, adversarial
  robustness, extraction) are `absent` as a class — an identity/PEP layer
  neither trains nor hosts models.
- All 10 NIST tenets now cite shipped files; no tenet claims certification or NCCoE endorsement.

## RED

- `TestConformanceMatricesAreComplete` failed on 39 boilerplate partials
  (no code reference) before the rewrite, and passes only when every
  partial cites code plus an explicit gap marker.

## GREEN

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
72f40ac5dfb58be1fc541aa35cb62a1193458d8d9c544c64dd69ae31139fcd61  docs/reference/aisvs-1.0-conformance.md
3861bdd83b2f4d441dc2635bc437ca44b469f841146114cfac4da8d014eaf679  docs/reference/standards-conformance.md
6fc403f8495337dc34821f75d4e88a26dcc8ef6cb6810214ffb3486dd90568e0  internal/agentid/conformance_check_test.go
047adc8262c851936036e98ff57731de8f166d7694376003f98d12f1c13c2a61  internal/agentid/validator.go
51c9b554606e19ac6dde6b79d607e8de9656ca274e425fbf258850fff91d9f0d  internal/agentid/approval_signature_test.go
6ea98abbadcb922ea61bdbcb222dd53c5d6ab730eb07dde2fd28f71db892bcb7  internal/agentid/provenance_test.go
5341d7013acf518b7561edf1a69a1917d3393e431b7e5fc7a8eaa4280d5aed92  internal/agentid/quickstart.go
cbdcf9c986bae1fc14d357b252b44efaeda25ef406a9bebb33aea73ad826e375  tools/py-reference/agentid/validator.py
338a13bd19522cfaba24dda60084d8f03c23bfc1d478ed472c45efde8f773388  tools/py-reference/generate_vectors.py
fb09a2e4e7fd1ce1e4eca6fcdd1742e9a9d7081d7be81ce3648ff07e79d0a94f  testdata/vectors.json
1868990fbfa986bc57eddc6489c96337663911e67ddc230aca03e92e21524094  tools/py-reference/tests/test_universal_actions.py
```

## Validator hardening (fail-closed expiry, both languages)

Historical note (2026-12-12): the Python oracle referenced in this section
was removed; the hashes above record the pre-removal state.

The review found `expires_at` missing-or-unparseable approvals were accepted
(Go) and the same leniency in the Python oracle. Fixed as a cross-language
contract change, test-first on both sides:

- Go `TestApprovalWithoutExpiryRejected` (RED) → new
  `checkApprovalExpiry` helper wired into `checkApproval` (both the
  envelope-bound and legacy paths) and `checkUntrustedApproval`
  (`internal/agentid/validator.go`): missing expiry, unparseable expiry, or
  past expiry all fail closed.
- Python `test_approval_without_expiry_rejected` (RED) → identical
  fail-closed rule in `tools/py-reference/agentid/validator.py` with the
  same reason strings on the approval paths Python implements, so the
  frozen oracle cannot diverge there. Scoped honesty: Python has no
  untrusted-provenance path (Go `checkUntrustedApproval` only) and
  performs no approval-signature verification (pre-existing); those legs
  are Go-only by design.
- Fixture fallout fixed deliberately, never weakened: `approval_signature`
  and `provenance` fixtures plus `quickstart`'s `apr_quickstart` now carry
  `expires_at`; Python m1/m2 scenario approvals likewise; the generator
  emits `expires_at` on all six approval vectors plus a new
  `approval_no_expiry → invalid` vector; `testdata/vectors.json`
  regenerated (24 decisions); both suites green (Go full suite, Python 57
  passed).
- 9.6.2 evidence updated to state the hardened contract.
- Re-review notes closed: parity sentence scoped (Python has no
  untrusted-provenance path and no approval-signature verification —
  pre-existing, Go-only by design); expiry legs covered for
  missing/unparseable/past on both sides; tenet gate rejects `scripts/`
  citations.

## Residual gaps

- 156 rows remain `absent`, each an explicit out-of-scope or missing
  capability; none claim implementation.
- Model-lifecycle chapters are out of scope by layer definition, not by
  verification — a buyer needing model safety evidence needs a different
  report.
- Adversarial review must pass before T20/T21 are marked done.
