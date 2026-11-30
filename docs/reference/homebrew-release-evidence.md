# Homebrew release surface evidence

**Status:** package-manager phase 4 shipped, 2026-11-30.
**Scope:** release-time Homebrew formula generation from signed release checksums; apt/rpm and external tap updates remain deferred.

## Observed baseline

- `scripts/build-release.sh:11-34` builds five binaries and writes `SHA256SUMS`.
- `.github/workflows/release.yml:22-26` signs `SHA256SUMS` with cosign.
- The same workflow builds/signs multi-arch container images and publishes release assets.

## RED first

`internal/agentid/homebrew_test.go` was written before implementation. Initial run failed with:

```text
bash: ../../scripts/generate-homebrew-formula.sh: No such file or directory
release workflow missing "Generate Homebrew formula"
install docs missing "Homebrew formula"
```

## GREEN

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./... -count=1
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go vet ./...
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go build ./...
bash -n scripts/generate-homebrew-formula.sh
git diff --check
```

All passed.

## Shipped behavior

- `scripts/generate-homebrew-formula.sh` validates `vMAJOR.MINOR.PATCH` with optional prerelease suffix, reads four required platform digests from `SHA256SUMS`, rejects missing/invalid/duplicate digests, and emits `agentid.rb`.
- The generated formula uses valid Homebrew DSL (`on_macos`, `on_linux`, `on_intel`, `on_arm`), real digests for darwin/amd64, darwin/arm64, linux/amd64 and linux/arm64, and no placeholders.
- `.github/workflows/release.yml` generates `agentid.rb` after checksum signing and includes it in release assets.
- `docs/reference/install.md` documents release-asset Homebrew installation and keeps apt/rpm/Helm/tap updates as planned, not shipped.

## Negative tests

Coverage includes invalid/incomplete version, missing digest, invalid digest, duplicate digest, valid Homebrew DSL structure, invalid DSL rejection, exact platform/digest pairing, prerelease tags, plus workflow and install-doc contract checks.

## File digests

Digests are of `agentid-core` files at the paths shown.

```text
d9b8a20a7ac4e1fd5308906c8dec07ff2db2a5b0ae1d2da528546e9d22f292ff  scripts/generate-homebrew-formula.sh
7cb2174c4344cb3b30a1f9da7ec60bee25c27433c441492d79cceea6223c837d  .github/workflows/release.yml
98f0e684d847f5ee191a9a0f2b772be591a7369264ee8e95f363bd32642f5a35  docs/reference/install.md
8cb655da29195bf71650597a4f3a8be106d1dc559aaac79a8e66d01e6dbdebb5  internal/agentid/homebrew_test.go
```

## Residual gaps

- No checked-in formula with fake digests.
- No apt/rpm repositories, Helm chart or external tap update.
- Adversarial review passed with no P0/P1.
