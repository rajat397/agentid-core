# Ideal-state runbook — fast loop, same proof bar

Fixes for the four delivery bottlenecks, derived from first principles.
Quality invariants never drop: RED test first, full suite at every commit,
`-race` on concurrency/lifecycle changes, adversarial review with P0/P1/P2
closure before a point is declared done.

## Bottleneck 1 — repeated full verification (18s–206s variance)
Root cause: every iteration paid the full matrix. Fix: tiered verification.

| Tier | When | Command |
|---|---|---|
| 1 targeted | every edit | `scripts/fast-check.sh 'TestP6'` (gofmt gate on changed files incl. staged/untracked, vet of changed packages, `-run` tests; fails if zero tests match) |
| 2 package | before review packet | `go test ./internal/agentid -count=1` |
| 3 full | commit boundary | `scripts/commit-check.sh` (gofmt gate on changed files + `go vet ./...` + `go test ./... -count=1` + optional/spire build + limitations) |
| 4 race | concurrency/lifecycle/status/reload changes | `go test -race ./internal/agentid -run 'TestP4|TestP5|TestP6' -count=1` |

Never claim tier-1 evidence as tier-3 proof; never skip tier 3 at a commit.

## Bottleneck 2 — review round-trips (reviewer cannot execute Go)
Root cause: underspecified packets and unbounded finding rounds.
Fix: every review request carries the commit chain, changed files, task
statement, proposed correctness/completeness definitions, and verbatim
command outputs. Severity gate: block on P0/P1/P2; batch all P3s into one
fix commit; re-review only the delta. Reviewer returns findings only — the
parent applies fixes after presenting them.

## Bottleneck 3 — crash/context loss in long turns
Root cause: state lived only in the chat.
Fix: commit each completed slice; the tracker slice log and
`docs/PROGRAM-STATE.md` checkpoint are the durable memory. Resume = read
both, run tier-1, continue. Keep commands' output trimmed (`tail`, `-run`).

## Bottleneck 4 — tool mis-detection (`run-tests` resolves npm at /home/rajat)
Root cause: generic tooling guessed the stack from the wrong directory.
Fix: always run Go commands directly in `/home/rajat/agentid-core` with
explicit `-run`/`-timeout`; never rely on auto-detection.

## Per-point loop
1. Read `specs/P0N-*.md` + tracker row; state the slice and acceptance criteria.
2. RED tests first; confirm the exact failure.
3. Smallest complete implementation (Ponytail); tier-1 after each edit.
4. Tier-3 at the commit boundary; tier-4 if concurrency touched.
5. Adversarial review packet; fix batch; confirmation review for P0/P1/P2.
6. Docs (spec Today rows, IMPLEMENTATION log, LIMITATIONS, PROGRAM-STATE) in the same commit.
