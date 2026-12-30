# Cage implementation — direction + acceptance criteria

Intent: implement cage-design §12 slices S1–S7 exhaustively, TDD-first,
Ponytail smallest-complete-change. Decisions by long-term correctness
(operator rule R-2); design is sovereign where it speaks, first
principles where it is silent or measured-host facts contradict it
(deviations recorded as errata, never silent).

Architecture decision (S1, first-principles): one binary, three entry
modes — supervisor (library `RunCage`), `__cage-bootstrap`, `__cage-shim`
re-exec subcommands. Separate gate binary arrives at S3 when a second
process exists; splitting earlier buys nothing.

Acceptance per slice = design §12 falsifiers, each RED→GREEN with
quoted command output, commit-check exit 0 per commit, adversarial
review per slice before declaring done.

S1 criteria:
- TestCageScrubEnvDeniesSecrets (unit)
- TestCageSmokeMetadataUnreachable (netns deny-all)
- TestCageSmokeEnvScrubbed (deny-wins env)
- TestCagePid1ReapsGrandchildren (shim pid1 reaping)
- TestCageMountTableMatchesOracle (bwrap subset oracle, documented)
- Startup failures refuse with CG-E codes (101/102/103/104/105/108 as applicable), agent never execs on failure
