# Direction - P1-c

Chosen path: commit the widening verdict inside the signed bundle policy; at the gate, verify the bundle signature set satisfies the dual-sign rule when (and only when) the signed verdict is widening; let `compile --bundle-signer` supply the bundle signers, requiring two distinct ones for a widening. Record the projection lineage (`mandate_version`, `mandate_digest`, `provenance_index`) in `mcp.json` and require it, compare it to the signed bundle and apply the floor to the signed mandate at load.

Rejected:
- Gate-side re-derivation of the delta: the predecessor mandate is not deployed, so it would mean shipping the predecessor or guessing.
- Auto-generating a second bundle key inside compile: two keys born in the same process are not separation of duty; it would satisfy the shape and not the control.
- Reading `harness.json` from the gate: no deployed config names it; adding the lineage to `mcp.json` is the file the gate actually opens.

Acceptance criteria:
- [x] Widening verdict is inside the signed policy body; a bundle that widens with one signature is refused (MD-E006), and two signatures from one key are refused (MD-E007).
- [x] Non-widening bundles keep the single-signature path and their previous digest.
- [x] A widening compile refuses fewer than two distinct bundle signers.
- [x] `mcp.json` carries the lineage; missing or stale lineage refuses to load; floor is applied to the signed mandate.
- [x] `go test ./...` green, `go vet ./internal/agentid` clean, `gofmt -l` empty on changed files.
- [x] LIMITATIONS entry staged for the pre-commit hook.
