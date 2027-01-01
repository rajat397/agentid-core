# Research plan — /customers fix batch (2027-01-02)

Literal: re-record scenario-01 on current binary; amend reason/ids/seed/date on /customers; P2 frame alts; P3 (a)-(e); verify.
Real intent: published proof must be reproducible on the binary a reader builds today; no stale v0.4.0 reason text over current video.
Derived: agentid-mandate/v1 compile format, denied_no_matching_permission reason code, scenariocapture PTY replay, frame timestamps, sync both OUTs.

| ID | Question | Status |
|---|---|---|
| R1 | Does current binary compile the demo env as-is? | answered: NO — `schema_version is required (agentid-mandate/v1); legacy mandates are import-only (P1-R14)` |
| R2 | What v1 mandate shape allows status+add, denies commit? | in progress: permissions triples + deny clause per compile.go |
| R3 | What exact denial string does current wrap emit in session.log? | pending recording (expect `blocked: denied_no_matching_permission`, use verbatim whatever appears) |
| R4 | Which mp4 timestamp shows session/log text for frame-first? | pending: extract + read PNG |
| R5 | Exact P3 source quotes for S5-VERIFICATION append? | pending: fetch Apiiro + arXiv primaries |
