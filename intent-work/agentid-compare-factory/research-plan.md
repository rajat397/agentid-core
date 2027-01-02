# Research plan — compare factory pages 2–4

Literal: three new /compare/<slug>/ pages from /home/rajat/intent-work/agentid-compare-factory/SPECS.md, pilot DOM frozen, Vite MPA + tests + sibling footer links + DESIGN/LIMITATIONS, no commit.
Intent: expand compare factory without new claims; generic category columns, AgentID routed-only, verbatim spec copy.
Derived: MPA env overrides, meta length extraction in tests, R1 claims scan on tracked files, sync OUTs, build dist entries, serve 200s, screenshots 1440/390, impeccable detect.

| ID | Question | Keywords | Status |
|---|---|---|---|
| R1 | Exact pilot DOM/classes/head/footer to mirror? | pilot index.html classes | DONE pilot read |
| R2 | Where-it-fits ids + section order for pages without other-options copy? | where-*-fits, matrix, does-not-prove | DONE spec template: Other-options if any; no copy supplied => omit |
| R3 | Vite env scheme consistent with pilot PLAYGROUND_COMPARE? | PLAYGROUND_COMPARE_* | DONE plan: PLAYGROUND_COMPARE_POLICY/_DIY/_VAULTS, inputs comparePolicy/compareDiy/compareVaults |
| R4 | Sibling link labels/depth? | ../<slug>/ | DONE plan: labels AgentID vs IAM/policy engines/DIY hooks/vaults in footer Product col |
| R5 | Claims R1 tokens in new copy/docs/tests? | certif tokens | TODO verify; avoid token in new docs/tests (split-string only if needed) |

Limiting factor: verbatim-copy fidelity vs pilot DOM — any invented section/label breaks spec; resolved by omitting Other-options and using spec headings only.
