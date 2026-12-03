# E5 reproducible-build experiment

**Status:** experiment recorded. Honest scope — bit-identical for
linux/amd64 Go core in the tested environment; not claimed for all
targets or across toolchain versions.

## Environment

- Go version: `go version go1.27.0 linux/amd64` (captured by script).
- Tool: `scripts/reproducible-build.sh`, reuses `scripts/build-release.sh`
  flags (`CGO_ENABLED=0`, `-trimpath`, `-ldflags -s -w ...`).
- Inputs: two sequential builds of `v0.0.0-repro` in fresh temp dirs.

## Result

```text
build A: 9fca62749d402f08309e1dcfff739416af9694633b8cf0f8c13bdf91b0212e0c
build B: 9fca62749d402f08309e1dcfff739416af9694633b8cf0f8c13bdf91b0212e0c
RESULT: PASS (bit-identical rebuild, linux/amd64)
```

## Honest scope

- Covers **linux/amd64 only** — the script compares one target.
- "Reproducible" here means identical bytes with the *same Go toolchain
  and flags* on this machine, not cross-machine/cross-version proof.
- Container images include SBOM/provenance attestations with timestamps;
  image digests are **not** claimed reproducible by this experiment.
- If a future run is **not bit-identical**, script exits 3 and the record
  must be updated to PARTIAL with both digests — no silent pass.

## Falsifier

Two clean rebuilds differ while script reports PASS, or record claims
all-target/cross-version reproducibility — `reproducible_build_test.go`
pins script presence and honest wording, `scripts/reproducible-build.sh`
compares real digests.
