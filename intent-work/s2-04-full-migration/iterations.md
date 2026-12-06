# Iterations

## Pass 1 — research and feasibility
- Read current `Receipt`, ledger, signing, envelope, HTTP verification, SQLite, S2-03/S2-04 docs, roadmap, and fixtures.
- Checked current git state; preserved pre-existing uncommitted `internal/agentid/flow.go` duplicate `SignatureAlg` line.
- Baseline: `GOMODCACHE=/tmp/opencode/gomod GOPATH=/tmp/opencode/gopath /home/rajat/sdk/go1.27.0/bin/go test ./... -count=1` → GREEN.
- Result: **cannot complete full migration today**; current v1 baseline green because full signed schema was reverted; need versioned v2 + fixture regeneration + explicit compatibility + verification + retained envelope data.
- No production code changed; no signed fixture re-signed; no claims updated.

## Phase 5 sandbox
No separate sandbox production build was created because no implementation was requested and no schema scope was confirmed. Existing `agentid-core` tree used for read-only source verification plus baseline `go test`. Research artifacts stored in `intent-work/s2-04-full-migration/`. If implementing, use TDD RED first in repo/sandbox, then smallest v2 change; do not mutate signed v1 fixtures in place.

## Phase 6 iteration
Acceptance criteria in `direction.md` are not met in current tree. Single biggest bottleneck: **schema/compatibility decision + safe sign order + fixture regeneration**. Cannot iterate implementation without user choosing full F11 vs smaller slice and strict can't-break-tests semantics. Baseline independent check was actual `go test`, not repo self-claims; no cache claim; no circular ground truth. No migration dry-run was run because no schema version was supplied.

## Not checked
- Full v2 migration implementation; TDD RED/GREEN; coverage; race/vet/build/claims checks on changed code; production key custody; real historical data migration; hardware/power-loss durability; external downstream exactly-once; network research (not needed for local code question).

## Adversarial review status
- Required `adversarial-reviewer` could not be fired: no `task` tool in this session.
- Fallback `opencode run --agent adversarial-reviewer ...` reported `agent "adversarial-reviewer" is a subagent, not a primary agent. Falling back to default agent`, then `UnknownError: Unexpected server error`, ref `err_b638e396`.
- No finding report returned; no P0/P1 cleared; user confirmation still required. `go vet ./...` → no output; `git diff --check` → no output.
