# Session rules (durable, survive compaction/crash)

Declared by the founder 2026-12-15. These apply to every scenario run in this repository
until explicitly revoked. They are written here (and mirrored in the program state doc)
precisely so a compacted or restarted session can recover them by reading this file.

## Rule 1 - Every scenario workflow gets visual media

For each scenario we set up and run:

- Capture **screenshots** of the visible artifacts (terminal output, gate reports, pages).
- Prefer a **screen-recorded video** (or animated GIF) of the workflow over static shots.
- The recording is produced by a reusable capture pipeline, not ad hoc commands, so the
  same tooling shoots every scenario repeatedly.
- Media is saved under `intent-work/scenario-media/<scenario-name>/` with a `README.md`
  naming the commands that produced it.
- It is acceptable to use the scout crew to research free/open-source capture tools and to
  build a small purpose-built helper agent/tool for this job.

Honesty: a recording is evidence of what was shown in one run, not of general correctness.
No certification is claimed, and no guarantee is made.

## Rule 2 - Every scenario issue is customer-grade feedback, fixed by TDD

During each scenario we keep an issue log (`docs/market/scenarios/ISSUES.md`):

- Every problem encountered is recorded with: scenario, exact command, verbatim error or
  unexpected output, expected vs actual, severity, and whether it blocks the demo.
- Each open issue is **reproduced as a failing test first** (RED), then fixed (GREEN), then
  the issue entry is updated with the fix commit and the test name.
- Issues that are environment-only (missing package, expired dev delegation) are marked as
  such and are not "fixed" in product code.
- Nothing is marked resolved without a passing test or an explicit, recorded reason.

## Recovery

If a session is compacted or crashes: read this file, `docs/market/scenarios/ISSUES.md`,
and `intent-work/scenario-media/` to restore both the rules and their progress.
