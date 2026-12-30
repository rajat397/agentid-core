# Cage implementation — research plan (intent-driven-build, proportional)

Research already done before this run (not repeated): design doc
`docs/architecture/cage-design.md` (scout lanes S1/S2 + 8 adversarial
rounds, frozen PARTIAL), S0 spike report (host facts measured).
This plan tracks only implementation unknowns.

| ID | Question | Keywords | Status |
|---|---|---|---|
| Q1 | Go MT process: unshare(NEWUSER) EINVAL — cloneflags spawn pattern? | cloneflags SysprocAttr, bubblewrap Go pattern | SOLVED S0 (cloneflags) |
| Q2 | pidns: fork shim as pid1 — exec with Cloneflags=NEWPID from bootstrap? | CLONE_NEWPID exec, pid1 shim | OPEN → S1 falsifier TestCagePid1ReapsGrandchildren |
| Q3 | Recursive ro bind of / incl. submounts; tmpfs overmounts after ro | MS_BIND MS_REC remount ro, tmpfs overmount | OPEN → S1 mount oracle test |
| Q4 | Seccomp deny clone3 vs Go runtime thread creation | Go runtime clone vs clone3, §10 breaker risk | OPEN → smoke agent is Go binary; falsifier decides; deviation recorded if runtime breaks |
| Q5 | cgroup join before ro-bind (actor order step 2) on refused host | delegated cgroup mkdir EACCES, §8 ladder | MEASURED S0 refused → degrade/refuse per spec |
| Q6 | Landlock rule AtoM: READ_DIR etc bits at ABI4 | LANDLOCK_ACCESS_FS bits | OPEN → S1 restrict in shim; failure = CG-E102 loud |

Limiting factor: Q2/Q3 mount+pidns mechanics in Go without cgo.
Mitigation: bootstrap/shim re-exec subcommands of one binary;
cloneflags at exec boundaries only (never unshare from runtime).
