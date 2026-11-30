#!/usr/bin/env bash
set -euo pipefail

version="${1:-}"
sums="${2:-}"
out="${3:-}"

if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "invalid version: $version" >&2
  exit 2
fi
if [[ ! -f "$sums" ]]; then
  echo "SHA256SUMS not found: $sums" >&2
  exit 2
fi
if [[ -z "$out" ]]; then
  echo "output path required" >&2
  exit 2
fi

declare -A digests
while read -r digest file _; do
  [[ -z "$digest" || -z "$file" ]] && continue
  case "$file" in
    "agentid_${version}_darwin_amd64"|"agentid_${version}_darwin_arm64"|"agentid_${version}_linux_amd64"|"agentid_${version}_linux_arm64") ;;
    *) continue ;;
  esac
  if [[ ! "$digest" =~ ^[0-9a-f]{64}$ ]]; then
    echo "invalid digest for $file" >&2
    exit 2
  fi
  if [[ -n "${digests[$file]:-}" ]]; then
    echo "duplicate digest for $file" >&2
    exit 2
  fi
  digests[$file]="$digest"
done < "$sums"

files=(
  "agentid_${version}_darwin_amd64"
  "agentid_${version}_darwin_arm64"
  "agentid_${version}_linux_amd64"
  "agentid_${version}_linux_arm64"
)
for file in "${files[@]}"; do
  if [[ -z "${digests[$file]:-}" ]]; then
    echo "missing digest for $file" >&2
    exit 2
  fi
done

base="https://github.com/rajat397/agentid-core/releases/download/${version}"
out_dir="$(dirname "$out")"
mkdir -p "$out_dir"

cat > "$out" <<RUBY
class Agentid < Formula
  desc "Portable proof for consequential agent tool calls"
  homepage "https://github.com/rajat397/agentid-core"
  version "${version}"

  on_macos do
    on_intel do
      url "${base}/agentid_${version}_darwin_amd64"
      sha256 "${digests[agentid_${version}_darwin_amd64]}"
    end
    on_arm do
      url "${base}/agentid_${version}_darwin_arm64"
      sha256 "${digests[agentid_${version}_darwin_arm64]}"
    end
  end

  on_linux do
    on_intel do
      url "${base}/agentid_${version}_linux_amd64"
      sha256 "${digests[agentid_${version}_linux_amd64]}"
    end
    on_arm do
      url "${base}/agentid_${version}_linux_arm64"
      sha256 "${digests[agentid_${version}_linux_arm64]}"
    end
  end

  def install
    binary = Dir["agentid_#{version}_*"].first
    raise "release binary not found" if binary.nil?
    bin.install binary => "agentid"
  end
end
RUBY

echo "wrote $out"
