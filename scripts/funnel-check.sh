#!/usr/bin/env bash
# Download-funnel check for agentid-core.
#
# Verifies every funnel component that can run without publishing a release:
# artifact build, checksum manifest, Homebrew formula, and the installer —
# including its tamper-evident and fail-closed paths. The live tagged release
# + clean-machine install is consent-gated and recorded separately.
# First failure aborts nonzero.
set -euo pipefail

cd "$(dirname "$0")/.."

GO_BIN="${GO_BIN:-go}"
WORK="$(mktemp -d)"
trap 'if [ -n "${SERVER_PID:-}" ]; then kill "${SERVER_PID}" 2>/dev/null || true; fi; rm -rf "${WORK}"' EXIT

pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1" >&2; exit 1; }

free_port() {
  "${WORK}/staticserve" --find-port
}

# Start a loopback file server on a fresh port and wait until it answers.
# Polling (not sleep) so slow machines cannot race the server; a fresh port
# per gate so a lingering socket can never collide with the next bind.
serve_dir() {
  local dir="$1"
  PORT="$(free_port)"
  "${WORK}/staticserve" --addr "127.0.0.1:${PORT}" --dir "${dir}" >/dev/null 2>&1 &
  SERVER_PID=$!
  local i
  for i in $(seq 1 50); do
    if curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/SHA256SUMS" 2>/dev/null; then
      return 0
    fi
    sleep 0.2
  done
  fail "file server for ${dir} never became ready"
}

stop_server() {
  kill "${SERVER_PID}" 2>/dev/null || true
  wait "${SERVER_PID}" 2>/dev/null || true
  SERVER_PID=""
}

# Gate 1: release artifacts build for all targets.
"${GO_BIN}" version >/dev/null || fail "go toolchain"
command -v "$GO_BIN" >/dev/null || fail "go required (loopback file server)"
command -v curl >/dev/null || fail "curl required"
command -v sha256sum >/dev/null || fail "sha256sum required"
"${GO_BIN}" build -o "${WORK}/staticserve" ./tools/staticserve || fail "build staticserve"
bash scripts/build-release.sh v0.0.0-funnel "${WORK}/rel" >/dev/null || fail "build-release"
for artifact in \
  "agentid_v0.0.0-funnel_linux_amd64" \
  "agentid_v0.0.0-funnel_linux_arm64" \
  "agentid_v0.0.0-funnel_darwin_amd64" \
  "agentid_v0.0.0-funnel_darwin_arm64" \
  "agentid_v0.0.0-funnel_windows_amd64.exe"; do
  [ -f "${WORK}/rel/${artifact}" ] || fail "missing artifact ${artifact}"
done
[ -f "${WORK}/rel/SHA256SUMS" ] || fail "missing SHA256SUMS"
pass "release artifacts build"

# Gate 2: the checksum manifest verifies.
(cd "${WORK}/rel" && sha256sum -c SHA256SUMS) >/dev/null || fail "SHA256SUMS self-check"
pass "checksum manifest verifies"

# Gate 3: the Homebrew formula generates from the manifest.
bash scripts/generate-homebrew-formula.sh v0.0.0-funnel \
  "${WORK}/rel/SHA256SUMS" "${WORK}/agentid.rb" >/dev/null || fail "formula generation"
grep -q "v0.0.0-funnel" "${WORK}/agentid.rb" || fail "formula version"
pass "homebrew formula generates"

# Gate 4: the installer succeeds against a self-consistent local release.
# (Fake cosign shim: this exercises installer plumbing, not Sigstore trust.
# Real signature verification happens in the release workflow and on the
# live funnel run.)
mkdir -p "${WORK}/shim" "${WORK}/fake" "${WORK}/bin"
printf '#!/usr/bin/env bash\nexit 0\n' > "${WORK}/shim/cosign"
chmod +x "${WORK}/shim/cosign"
cp "${WORK}/rel/agentid_v0.0.0-funnel_linux_amd64" "${WORK}/fake/agentid_v9.9.9-funnel_linux_amd64"
(cd "${WORK}/fake" && sha256sum "agentid_v9.9.9-funnel_linux_amd64" > SHA256SUMS)
echo '{}' > "${WORK}/fake/SHA256SUMS.sigstore.json"
serve_dir "${WORK}/fake"
PATH="${WORK}/shim:${PATH}" \
  AGENTID_VERSION=v9.9.9-funnel \
  AGENTID_RELEASE_BASE="http://127.0.0.1:${PORT}" \
  INSTALL_DIR="${WORK}/bin" \
  bash scripts/install.sh >/dev/null || fail "installer positive path"
[ -x "${WORK}/bin/agentid" ] || fail "installed binary missing"
"${WORK}/bin/agentid" version >/dev/null || fail "installed binary runs"
pass "installer completes against local release"

# Gate 5: the installer aborts on a tampered artifact and installs nothing.
mkdir -p "${WORK}/tampered" "${WORK}/bin2"
cp "${WORK}/fake/agentid_v9.9.9-funnel_linux_amd64" "${WORK}/tampered/agentid_v9.9.9-funnel_linux_amd64"
cp "${WORK}/fake/SHA256SUMS" "${WORK}/tampered/SHA256SUMS"
cp "${WORK}/fake/SHA256SUMS.sigstore.json" "${WORK}/tampered/SHA256SUMS.sigstore.json"
echo "tampered" >> "${WORK}/tampered/agentid_v9.9.9-funnel_linux_amd64"
stop_server
serve_dir "${WORK}/tampered"
set +e
PATH="${WORK}/shim:${PATH}" \
  AGENTID_VERSION=v9.9.9-funnel \
  AGENTID_RELEASE_BASE="http://127.0.0.1:${PORT}" \
  INSTALL_DIR="${WORK}/bin2" \
  bash scripts/install.sh >/dev/null 2>&1
TAMPER_CODE=$?
set -e
[ "${TAMPER_CODE}" -ne 0 ] || fail "installer accepted tampered artifact"
[ ! -e "${WORK}/bin2/agentid" ] || fail "tampered artifact was installed"
pass "installer rejects tampered artifact"

# Gate 6: the installer fails closed on bad input (no network touched).
set +e
AGENTID_VERSION= bash scripts/install.sh >/dev/null 2>&1
[ "$?" -eq 2 ] || fail "missing version exit code"
AGENTID_VERSION=x AGENTID_OS=plan9 bash scripts/install.sh >/dev/null 2>&1
[ "$?" -eq 2 ] || fail "unsupported OS exit code"
# Cosign-absent path: a PATH with every tool the installer needs except any
# directory containing cosign, so the absence check is exercised even on
# machines that have cosign installed.
CLEAN_PATH=""
for tool in bash curl sha256sum install mkdir mktemp rm grep; do
  tdir="$(dirname "$(command -v "$tool")")"
  case ":${CLEAN_PATH}:" in *":${tdir}:"*) ;; *) CLEAN_PATH="${CLEAN_PATH:+${CLEAN_PATH}:}${tdir}";; esac
done
FILTERED_PATH=""
oldIFS="$IFS"; IFS=:
for d in $CLEAN_PATH; do IFS="$oldIFS"
  [ -x "$d/cosign" ] || FILTERED_PATH="${FILTERED_PATH:+${FILTERED_PATH}:}$d"
  IFS=:
done
IFS="$oldIFS"
NOCOSIGN_OUT="$(env PATH="$FILTERED_PATH" AGENTID_VERSION=x AGENTID_RELEASE_BASE=http://127.0.0.1:9 INSTALL_DIR="$WORK/bin3" bash scripts/install.sh 2>&1)"
[ "$?" -eq 2 ] || fail "missing cosign exit code"
echo "$NOCOSIGN_OUT" | grep -q "cosign is required" || fail "missing cosign message"
set -e
pass "installer fails closed on bad input"

echo "ALL LOCAL FUNNEL GATES PASSED (live tagged release still residual)"
