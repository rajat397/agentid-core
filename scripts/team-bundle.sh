#!/usr/bin/env bash
# T1 team bundle assembler for agentid-core.
#
# Builds one installable unit: binary + multi-tool config template +
# reference adapters + runbook + checksum manifest. The binary comes from
# --binary (offline/test path) or from a signed release via install.sh
# (which verifies the Sigstore bundle before installing anything).
# Fails closed: any missing input or failed verification aborts nonzero.
set -euo pipefail

cd "$(dirname "$0")/.."

BINARY=""
VERSION="${AGENTID_VERSION:-v0.2.0}"
OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    -h|--help) echo "usage: team-bundle.sh [--binary PATH] [--version TAG] OUT_DIR"; exit 0 ;;
    *) OUT="$1"; shift ;;
  esac
done
[ -n "$OUT" ] || { echo "OUT_DIR is required" >&2; exit 2; }

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

# P3 hermeticity: refuse a non-empty OUT so stale files never enter the
# manifest; assemble in a fresh temp tree, then move it into place.
[ ! -e "$OUT" ] || fail "OUT_DIR already exists (refusing to bundle into a non-empty directory)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
STAGE="${WORK}/bundle"
mkdir -p "$STAGE/bin" "$STAGE/config" "$STAGE/adapters" "$STAGE/docs/reference"

# Gate 1: binary.
if [ -n "$BINARY" ]; then
  [ -x "$BINARY" ] || fail "binary $BINARY missing or not executable"
  cp "$BINARY" "$STAGE/bin/agentid"
else
  command -v cosign >/dev/null || fail "cosign is required to fetch a signed release binary"
  AGENTID_VERSION="$VERSION" INSTALL_DIR="$STAGE/bin" bash scripts/install.sh >/dev/null || fail "installer"
fi
DETECTED_VERSION="$("$STAGE/bin/agentid" version | awk '{print $2}')"
[ -n "$DETECTED_VERSION" ] || fail "bundled binary does not report a version"
if [ -n "${AGENTID_VERSION:-}" ]; then
  [ "$VERSION" = "$DETECTED_VERSION" ] || fail "requested version $VERSION differs from binary $DETECTED_VERSION"
fi
VERSION="$DETECTED_VERSION"
pass "binary installed (version $VERSION)"

# Gate 2: config template + adapters.
cp config/mcp.example.json "$STAGE/config/mcp.example.json" || fail "config template"
cp adapters/manifest.example.json "$STAGE/adapters/manifest.example.json" || fail "adapter manifest"
for doc in licensing mcp-wrapper operator-acceptance key-chain otel-evidence health-check-evidence; do
  cp "docs/reference/${doc}.md" "$STAGE/docs/reference/${doc}.md" || fail "missing referenced doc ${doc}"
done
pass "config, adapters and referenced docs staged"

# Gate 3: runbook (version-stamped). Quoted heredoc keeps all backticks
# literal; the only substitution is the @VERSION@ placeholder below.
cat > "$STAGE/docs/RUNBOOK.md" <<'RUNBOOK'
# agentid T1 team bundle (@VERSION@)

One installable unit: binary, multi-tool config template, reference
adapters, this runbook. Verify first, then wire your tools.

## 1. Verify the bundle

```bash
cd <bundle>
sha256sum -c SHA256SUMS
./bin/agentid version
```

## 2. Fill in the operator config

Copy `config/mcp.example.json` to `config/mcp.json` and fill in:

- `delegations`, `profile`, `root_key`, `signer_key` — from your key
  ceremony (local key lifecycle lives in the private enterprise module;
  see `docs/reference/licensing.md` for the boundary).
- `downstream_url` and `credential_env` per tool — your real tool hosts
  and the environment variables holding their bearer credentials, which
  never leave the wrapper process.

Then validate offline (no network, no writes):

```bash
./bin/agentid config check --file config/mcp.json
# expect: config ok: N tool(s), mode enforce, fleet team
```

Any other output means stop: fix the config before wiring traffic.

## 3. Wrap one tool path (shadow first)

Set `"mode": "shadow"` in your `config/mcp.json` before wrapping — the mode
comes from the config file; the CLI has no `--mode` flag.

```bash
./bin/agentid wrap --config config/mcp.json -- <your-mcp-server> [args...]
```

Trials execute downstream exactly once, annotated with the would-have-been
verdict; nothing is ever blocked silently. Switch `"mode"` back to
`"enforce"` only after reviewing the trial receipts (restart the wrap
process when changing modes). See `docs/reference/mcp-wrapper.md` and
`docs/reference/operator-acceptance.md`, both staged in this bundle.

## 4. Rotate keys (mechanism only)

Rotation is reissuance: mint the parent grant with the new actor key and
retire the old chain (see the staged `docs/reference/key-chain.md`). The
public bundle ships no keys; the binary's `mint-dev` writes local dev
keys only (not a production key ceremony) — local key lifecycle and
rotation automation are a separate licensed capability and are not
included here. This step describes the mechanism, not an executable
command.

## 5. Observe

The gate exposes `GET /healthz` (liveness) and Prometheus metrics
(decisions, latency, verification failures) for your dashboards; see the
staged `docs/reference/otel-evidence.md` and
`docs/reference/health-check-evidence.md`.
RUNBOOK
sed -i "s|@VERSION@|${VERSION}|" "$STAGE/docs/RUNBOOK.md" || fail "runbook stamping"
pass "runbook written"

# Gate 4: manifest over everything shipped.
(cd "$STAGE" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS) || fail "manifest"
(cd "$STAGE" && sha256sum -c SHA256SUMS) >/dev/null || fail "manifest self-check"
pass "manifest verifies"

mv "$STAGE" "$OUT"
echo "TEAM BUNDLE READY: $OUT"
