#!/bin/sh
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
private_paths="
registry/registry.go
internal/agentid/scim.go
internal/agentid/scim_test.go
internal/agentid/controlplane.go
internal/agentid/controlplane_test.go
internal/agentid/retention.go
internal/agentid/retention_test.go
internal/agentid/cli_enterprise_stub.go
internal/agentid/cli_enterprise_absence_test.go
integration/offboarding_test.go
optional/sqlite
"

for path in $private_paths; do
  if [ -e "$repo_root/$path" ]; then
    echo "private implementation remains in public core: $path" >&2
    exit 1
  fi
done

if grep -R "RegisterEnterpriseCommand\|ClearEnterpriseCommands" "$repo_root/internal/agentid" --include='*.go' >/dev/null 2>&1; then
  : # public registration hook is allowed
fi

if grep -R "cli_enterprise_stub\|cli_enterprise_absence_test" "$repo_root" --exclude-dir=.git --exclude=check-commercial-boundary.sh >/dev/null 2>&1; then
  echo "obsolete enterprise build-tag shim references remain" >&2
  exit 1
fi
