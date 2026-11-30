# Gateway proof/export artifact evidence

**Status:** internal draft for partner review, not published. No partnership implied.

## Basis

- `PRODUCT-THESIS-OPTIONS.md:55,66`: gateway partnership is one channel, not primary GTM.
- `BUSINESS-MODEL-OPTIONS.md:56,77`: OEM through gateways is one channel; product-led local download remains primary.
- `agent-identity/docs/INTEGRATION-NETWORK-DESIGN.md:31-117`: adapter package layout, manifest contract and eight required scenarios.
- Public proof surfaces: `docs/reference/evidence-bundle.md`, `verification-api.md`, `mcp-wrapper.md`, W5 tests.

## RED first

`internal/agentid/gateway_artifact_test.go` was written before the artifact. Initial run failed with:

```text
open ../../docs/partner/gateway-proof-export.md: no such file or directory
```

After the first draft it failed on the exact phrase `no certification`. The test was then tightened to assert the positive clause `This artifact claims no certification, no hosted SaaS, no trusted third party`; that assertion failed until the disclaimer was rewritten. It then passed.

## GREEN

```bash
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go test ./... -count=1
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go vet ./...
GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath \
  /home/rajat/sdk/go1.27.0/bin/go build ./...
git diff --check
```

All passed.

## Artifact contents

- Boundary: gateway owns UX/control plane; `agentid` exports portable evidence and offline verification.
- Public surfaces: MCP wrapper, adapter manifest, `agentid-evidence/v1`, `agentid evidence export`, `agentid evidence verify`, `/v1/keys`, `/receipts/verify`, schema-drift denial.
- Eight required scenarios from the integration network contract.
- No credential values; authority fields come from operator config.
- Claims we do not make and a falsifier.
- Explicit no external sharing, no partnership implied.

## File digests

Digests are of `agentid-core` files at the paths shown.

```text
5fcfdf475a20952095f79e0275ab5cf6dc6a3e4ab2d081b5b959530b6ddcaa75  docs/partner/gateway-proof-export.md
7901782a3c16af5343e7f48276f9ee2e78205d5d08ceb4394a40c46f0d17eabe  internal/agentid/gateway_artifact_test.go
```

## Residual gaps

- No named partner, OEM terms, pricing or external publication.
- No claim that gateways cannot absorb receipts; falsifier records that risk.
- Adversarial review must pass before this task is marked done.
