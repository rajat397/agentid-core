# T29 download-funnel evidence

`scripts/funnel-check.sh` verifies every funnel component that can run
without publishing a release: artifact build, checksum manifest, Homebrew
formula, and the installer — including its tamper-evident and fail-closed
paths. The live tagged release and clean-machine install remain
consent-gated (publishing) and are recorded below as the explicit residual.

## Run

From the repo root with Go and python3 available:

```text
$ ./scripts/funnel-check.sh
PASS: release artifacts build
PASS: checksum manifest verifies
PASS: homebrew formula generates
PASS: installer completes against local release
PASS: installer rejects tampered artifact
PASS: installer fails closed on bad input
ALL LOCAL FUNNEL GATES PASSED (live tagged release still residual)
```

## RED

- `TestFunnelScriptsHonorContract` failed while `funnel-check.sh` was
  missing, and pins the installer hooks (`AGENTID_VERSION`,
  `AGENTID_RELEASE_BASE`, `INSTALL_DIR`, `cosign verify-blob`,
  `sha256sum --check`) plus the invariant that the release workflow only
  invokes scripts that exist.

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
13d394e78d6ebd1c5fafc118098ffafcb22ae4f8417c6e31350530768c7723f5  scripts/funnel-check.sh
ea89b200e77a2b1f04f835042d1fc80243759db00416c553076fdab42d2ff740  scripts/install.sh
ee1f22a4d67b1812efeba3c39d3aebbba5ae71557a2838ccd1d34bde06646ef5  scripts/build-release.sh
d9b8a20a7ac4e1fd5308906c8dec07ff2db2a5b0ae1d2da528546e9d22f292ff  scripts/generate-homebrew-formula.sh
7cb2174c4344cb3b30a1f9da7ec60bee25c27433c441492d79cceea6223c837d  .github/workflows/release.yml
26e3b47fd959de0953f84e6d86d528cb7c237cb15f39f7fa65cfbed40de04f8e  internal/agentid/funnel_check_test.go
```

## Shipped behavior

- `build-release.sh` produces all five platform binaries plus `SHA256SUMS`;
  the manifest self-verifies.
- `generate-homebrew-formula.sh` renders the formula from the manifest.
- `install.sh` completes against a self-consistent local release (fake
  cosign shim: exercises installer plumbing, not Sigstore trust), aborts on
  a tampered artifact without installing anything, and exits 2 on missing
  version or unsupported OS without touching the network.

## Residual gaps

- The live funnel — tagged release execution (cosign signing, asset
  upload), then the installer against `releases/download` from a clean
  machine — has never run. Tag `v0.1.0` exists but publishes no assets
  (`SHA256SUMS` returns 404). Executing a release publishes publicly and
  needs explicit operator consent.
- Real Sigstore verification is exercised only by the release workflow and
  the live run, not by the local check (shimmed cosign).
- Installer requires `cosign`, `curl`, `sha256sum` on the target machine;
  absence fails closed with exit 2.
- Adversarial review must pass before T29 is marked done.
