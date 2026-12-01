# T29 download-funnel evidence

`scripts/funnel-check.sh` verifies every funnel component that can run
without publishing a release: artifact build, checksum manifest, Homebrew
formula, and the installer — including its tamper-evident and fail-closed
paths. The live tagged release and clean-machine install ran
operator-authorized; the transcript is below.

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

## Live execution (2026-12-02, operator-authorized)

Tag `v0.2.0` was cut at `96d3af5` and force-moved once to `a4977d0` to
include a one-line Dockerfile fix (`COPY registry` referenced a removed
directory and broke the container leg; first workflow run `46728574935`
failed on it, nothing else failed). Tag `v0.1.0` was left untouched (old
commit, no assets). Release workflow run `46730155758` succeeded; release
`v0.2.0` publishes 8 assets (5 binaries, `SHA256SUMS`,
`SHA256SUMS.sigstore.json`, `agentid.rb`).

Tag-move disclosure: the broken tag was public for ~8 minutes (first push
2026-12-01T19:38Z, force-move 2026-12-01T19:46Z). No release existed in
that window (the first run failed; assets published 19:51:05Z after the
move), so release consumers were unaffected; only source consumers fetching
tags inside the window could pin the broken Dockerfile commit. Rule going
forward: never force-move a pushed tag — cut a new version instead.
(`git show a4977d0 --stat` confirms the fix commit is Dockerfile-only, one
deletion; `gh run rerun` on the failed run was refused because the workflow
definition at the run's head SHA no longer matches main — standard GitHub
behavior, not a hidden workflow change.)

All five binaries verify against the cosign-verified manifest, and the
formula SHAs match the manifest:

```text
$ sha256sum -c SHA256SUMS
agentid_v0.2.0_darwin_amd64: OK
agentid_v0.2.0_darwin_arm64: OK
agentid_v0.2.0_linux_amd64: OK
agentid_v0.2.0_linux_arm64: OK
agentid_v0.2.0_windows_amd64.exe: OK
$ cosign verify-blob --bundle SHA256SUMS.sigstore.json \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/v0.2.0$" \
    SHA256SUMS
Verified OK
$ # agentid.rb sha256 lines == SHA256SUMS entries for all 4 formula binaries
RB-IN-SYNC
```

Clean-machine install (fresh `HOME`, real cosign 2.4.1, `INSTALL_DIR`
outside `HOME`):

```text
$ AGENTID_VERSION=v0.2.0 INSTALL_DIR=/tmp/opencode/realbin bash scripts/install.sh
Verified OK
agentid_v0.2.0_linux_amd64: OK
installed /tmp/opencode/realbin/agentid
agentid v0.2.0 (go)
```

`Verified OK` is cosign verifying the manifest bundle against the CI
identity; the checksum line is `sha256sum --check`. The installed release
binary then proved enforcement on the clean `HOME`:

```text
$ agentid quickstart --out .../qq
blocked calls: 1
downstream executed: 1 call(s)
verify: offline VERIFIED
$ agentid evidence verify --file .../quickstart-bundle.json
evidence bundle VERIFIED (2 receipts, 1 delegations, 0 anchors, 0 status tokens)
$ agentid config check --file broken.json
config invalid: tools: at least one tool required   # exit 2
```

Container leg: `docker pull ghcr.io/rajat397/agentid-core:v0.2.0` runs
`agentid v0.2.0 (go)`; `cosign verify` passes with
`Subject: .../release.yml@refs/tags/v0.2.0`,
`Digest: sha256:393d7c38a00d066d750c9dd2aeb137c7338560684b781338689171f77cf192e6`,
Rekor entry verified offline. Homebrew formula downloads (HTTP 200);
`brew install` itself is untested (no macOS/brew host here).

## Residual gaps

- `brew install <formula-url>` on a real Mac is the one live path not yet
  executed here.
- Installer requires `cosign`, `curl`, `sha256sum` on the target machine;
  absence fails closed with exit 2 (local check now covers the cosign-absent
  path).
- Real Sigstore verification is exercised only by the release workflow and
  the live run, not by the local check (shimmed cosign).
- The cosign binary used for the live verification was `go install`ed
  (module-proxy trust); future verifications should pin a cosign release
  binary + checksum.
- Adversarial review must pass before T29 is marked done.
