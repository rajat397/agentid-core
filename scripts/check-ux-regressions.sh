#!/usr/bin/env bash
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
CSS="$REPO/playground/src/style.css"

require() {
  if ! grep -Fq -- "$1" "$CSS"; then
    echo "missing CSS regression guard: $1" >&2
    exit 1
  fi
}

require '.map-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr));'
require '.map-card {'
require '.path-card {'
require '.artifact {'
require 'a:focus-visible, button:focus-visible, input:focus-visible { outline: 2px solid var(--accent);'
require 'white-space: pre-wrap; overflow-wrap: anywhere; overflow-x: hidden;'
require '.hero-meta { display: grid; grid-template-columns: 1fr 1fr; gap: .5rem 1rem; }'
require '.footer-grid { display: grid; grid-template-columns: 1.4fr repeat(2, 1fr);'
require '--bg: #121A1F;'
require 'linear-gradient(rgba(83, 107, 118, 0.10) 1px, transparent 1px)'

if grep -Fq -- '[data-world=' "$CSS"; then
  echo "variant harness must not ship in the canonical stylesheet" >&2
  exit 1
fi

if grep -Fq -- '.hero-diagram { order: -1; }' "$CSS"; then
  echo "mobile hero diagram must not precede the copy" >&2
  exit 1
fi

echo "CSS regression guards passed"
