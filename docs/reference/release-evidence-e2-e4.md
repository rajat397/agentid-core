# Release-evidence reconciliation (E2/E3/E4)

**Status:** retagged after verification, 2026-11-30.
**Scope:** what the release path provably configures and documents. No tagged-release execution is claimed as observed. In this table, Done means workflow-configured and documented here, not execution-observed; SBOM rides the image build path with no standalone SBOM release file.

## RED first

`internal/agentid/release_evidence_test.go` was added before the docs change. Initial run failed:

```text
releases.md missing "SBOM"
```

`docs/reference/releases.md` documented signing and digests but had no SBOM/provenance verification section. After adding it, the targeted test passes.

## What the repo shows

- `scripts/build-release.sh:11-34` builds five platform binaries and writes `SHA256SUMS`.
- `.github/workflows/release.yml:22-26` signs `SHA256SUMS` into `SHA256SUMS.sigstore.json`.
- `.github/workflows/release.yml:38-46` configures `sbom: true` and `provenance: mode=max` on the multi-arch image build.
- `.github/workflows/release.yml:47-50` signs the container by digest.
- `.github/workflows/release.yml:57-59` uploads binaries, checksums, signature bundle and `agentid.rb` on tag releases.
- `scripts/install.sh:33-52` verifies the signed manifest, then the digest, before install.
- `docs/reference/install.md:8-57` documents manifest, binary and digest-pinned container verification.

## Retag summary

- E2 Done: tagged releases publish digests, signed manifest and formula; execution not claimed as observed.
- E3 Done: provenance/SBOM generation configured on the image build path; consumer checks documented.
- E4 Partial: SBOM rides the image build path; no standalone SBOM file is shown as a release asset.

## Checks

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
fd1aaa0d3a7f213805040bff99e7e421d4c7cf5de348dc362bed48923ab178ee  internal/agentid/release_evidence_test.go
ca05b0735125a182ff5761de762186ef3dec8c139de8eff9e27c5151df22c90f  docs/reference/releases.md
5b5e2cb975113d99636b9aaf2f23018fd4d8baf75edb07ea47d7fffb990c0c2a  docs/reference/release-evidence-e2-e4.md
```

## Residual gaps

- No independently observed tagged-release execution in this session.
- The SBOM `--type spdx` verification template in `releases.md` was not executed in this session.
- No SLSA level wording beyond "provenance mode"; do not claim L2/L3.
