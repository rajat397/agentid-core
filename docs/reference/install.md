# Install

## Canonical install surfaces

| Surface | Command | Status |
|---|---|---|
| Homebrew tap | `brew install rajat397/tap/agentid` | Tap published (rajat397/homebrew-tap) with the v0.3.0 formula; not tested on a brew host here |
| Release installer | `AGENTID_VERSION=v0.3.0 bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/v0.3.0/install.sh")` | Verified end-to-end (cosign-verified manifest) |
| Go toolchain | `go install github.com/rajat397/agentid-core/cmd/agentid@v0.3.0` | Developer path |
| npm launcher | `npx @agentid/cli` | Prepared in `packages/npm/agentid/`; needs an npm account to publish |
| Container | `docker run ghcr.io/rajat397/agentid-core:v0.3.0` | Image published and signed; the GHCR package must be set public once |
| Owned domain | `https://<domain>/install/install.sh` | Assets in `site/install/`; live once a domain points at them |
 and verify

Supported release artifact: a versioned binary plus a checksum manifest and Sigstore signature bundle.

## Verify the checksum manifest

Set the release tag you want:

```bash
VERSION=v1.2.3
BASE="https://github.com/rajat397/agentid-core/releases/download/${VERSION}"
curl -fsSLO "${BASE}/SHA256SUMS"
curl -fsSLO "${BASE}/SHA256SUMS.sigstore.json"
```

Verify that the manifest itself was signed by the release workflow:

```bash
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/${VERSION}$" \
  SHA256SUMS
```

## Download and verify a binary

```bash
OS=linux
ARCH=amd64
NAME="agentid_${VERSION}_${OS}_${ARCH}"
curl -fsSLO "${BASE}/${NAME}"
sha256sum --check --ignore-missing SHA256SUMS
chmod +x "${NAME}"
./"${NAME}" version
```

Supported initial targets: `linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`, `windows/amd64`.

## Container image

Container images are published to `ghcr.io/rajat397/agentid-core` on each release tag. Verify by digest, not by mutable tag:

```bash
VERSION=v1.2.3
IMAGE="ghcr.io/rajat397/agentid-core:${VERSION}"
docker pull "${IMAGE}"
DIGEST="$(docker image inspect --format '{{index .RepoDigests 0}}' "${IMAGE}")"

cosign verify "${DIGEST}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/${VERSION}$"

docker run --rm "${DIGEST}" version
```

Deploy the digest you verified. Tags are convenience only.

## Convenience installer

With `cosign` installed, the installer verifies the signed checksum manifest before installing the binary:

```bash
AGENTID_VERSION=v1.2.3 INSTALL_DIR="$HOME/.agentid/bin" bash scripts/install.sh
# The installer ships as a release asset, so the one-liner form works from a published release:
AGENTID_VERSION=v1.2.3 bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/${AGENTID_VERSION}/install.sh")
# Developer path (Go 1.27):
go install github.com/rajat397/agentid-core/cmd/agentid@latest
```

Set `AGENTID_OS` and `AGENTID_ARCH` to override detection. Set `AGENTID_RELEASE_BASE` only for mirrors or local testing; the default is the GitHub release for the chosen tag.

## Build locally

```bash
GO=/path/to/go1.27/bin/go bash scripts/build-release.sh dev dist/release
cd dist/release && sha256sum -c SHA256SUMS
```

The build sets `agentid.BuildVersion` through linker flags, so `agentid version` reports the release tag.

## Homebrew formula (generated)

Each release publishes `agentid.rb`, generated from that release's `SHA256SUMS` by `scripts/generate-homebrew-formula.sh`. The formula contains real digests for darwin/amd64, darwin/arm64, linux/amd64 and linux/arm64; it is a release asset, not an external tap update.

```bash
VERSION=v1.2.3
brew install "https://github.com/rajat397/agentid-core/releases/download/${VERSION}/agentid.rb"
```

Homebrew verifies the formula's SHA-256 before installing. Verify the release checksum manifest with cosign as above if you are installing outside Homebrew.

## Planned surfaces

Release binaries are the canonical artifact. The convenience installer, signed container images, generated Homebrew formula, upgrade matrix and release verification are derived from these artifacts. Signed apt/rpm repositories, Helm chart and external tap updates remain planned and are tracked in `agent-identity/docs/INSTALL-ARTIFACT-STRATEGY.md`. Do not treat a planned surface as shipped.
