# Vision documents — versioning rule

This folder is the durable record of the product's ideal-state
vision and the decisions that shaped it. It grows by accretion:

1. **Never overwrite or delete a versioned file** (`vN-*.md`) once
   committed. Corrections and refinements go in a new version.
2. **One file per vision revision.** Name: `vN-<slug>.md` with N
   strictly increasing. Each file states what it supersedes.
3. **This README is the only mutable index.** Update its table on
   every new version; do not edit older version files to fix
   history — annotate supersession in the new file instead.
4. **Claims discipline:** public claims may cite only the current
   version's shipped-vs-vision split. A feature described in a
   vision file is *vision* until a LIMITATIONS/build record says
   it shipped; vision text never upgrades a claim by itself.
5. **Decision amendments** (operator choices on open questions)
   are recorded at the top of the *next* version file, or in the
   current version only in the same commit that creates it.

## Index

| Version | File | Status | Supersedes |
|---|---|---|---|
| v1 | `v1-ideal-state-scope.md` | superseded scope (shipped-product record) | — |
| v2 | `v2-cage-confinement.md` | **current** | v1 scope claims re: protection boundary |

v1 remains the accurate record of what shipped first (MCP-boundary
enforcement + real-world gaps R1–R10 code-feasible slices). v2
redefines the protection boundary (confinement by construction)
without rewriting that history.
