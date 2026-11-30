# Releases

**Status:** release process for signed binaries and container images.

## Semantic versioning

Releases use `MAJOR.MINOR.PATCH` with a leading `v` tag.

- `MAJOR`: incompatible config schema, receipt format or deployment contract.
- `MINOR`: backward-compatible product capability; may add config fields with defaults.
- `PATCH`: fixes and security updates that do not change the contract.

Config schema `v1` is the current operator contract. Legacy configs without `version` or `mode` normalize to `v1` and `enforce`.

## Release checklist

The release checklist below is mandatory before tagging.

1. Update release notes and `UPGRADING.md` if the contract changed.
2. Run `bash scripts/release-check.sh`.
3. Tag `vX.Y.Z` and push the tag.
4. Confirm the release workflow builds binaries, checksums, signature bundle and container image.
5. Confirm the container signature verifies by digest.
6. Publish release notes with the verified artifact list.

## SBOM and provenance

Container images are built with `sbom: true` and `provenance: mode=max`, then signed by digest. SBOM and provenance therefore ride on the image build path; the workflow does not publish them as standalone downloadable release files. Verify them with the image digest:

```bash
cosign verify-attestation \
  --type slsaprovenance \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/v.*" \
  "${IMAGE}@${DIGEST}"
```

Verify the SBOM attestation on the same digest. The predicate type must match what the image build pipeline emitted; this command template has not been executed against a real release in this session:

```bash
cosign verify-attestation \
  --type spdx \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/rajat397/agentid-core/.github/workflows/release.yml@refs/tags/v.*" \
  "${IMAGE}@${DIGEST}"
```

SBOM and provenance attach to image builds only if a release tag ran the release workflow; a tag alone is not evidence that it did. Standalone downloadable SBOM/provenance files are not published as release assets by this workflow.

## Security release

A security release must name the affected versions, the fixed version and the exposure window. Security release notes must instruct operators to upgrade and redeploy by digest; rebuilding from a mutable tag is not evidence.

## Redeploy

Binary users replace the verified binary and restart the gate. Container users pull the new image, verify the digest and redeploy that digest. Key rotation is an operator capability in the private `agentid-enterprise` module.
