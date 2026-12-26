#!/usr/bin/env bash
set -euo pipefail

version="${1:-dev}"
out="${2:-dist/release}"
go_bin="${GO:-go}"

mkdir -p "$out"
rm -f "$out"/SHA256SUMS "$out"/agentid_*

targets=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
  "windows amd64"
)

for target in "${targets[@]}"; do
  read -r os arch <<< "$target"
  ext=""
  if [ "$os" = "windows" ]; then ext=".exe"; fi
  name="agentid_${version}_${os}_${arch}${ext}"
  echo "building $name"
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" "$go_bin" build \
    -trimpath \
    -ldflags "-s -w -X github.com/rajat397/agentid-core/internal/agentid.BuildVersion=${version}" \
    -o "$out/$name" ./cmd/agentid
done

# SBOM from the linux binary's embedded build info (P19-R04); covered by
# the signed SHA256SUMS manifest below.
"$out/agentid_${version}_linux_amd64" sbom > "$out/sbom.json"

# The convenience installer is published with the release so the
# documented one-liner works. Like any bootstrap installer it is trust on
# first use; the signed binaries + cosign-verified SHA256SUMS are the
# authoritative path.
cp scripts/install.sh "$out/install.sh"

(
  cd "$out"
  sha256sum agentid_* sbom.json > SHA256SUMS
)

echo "wrote $out/SHA256SUMS"
