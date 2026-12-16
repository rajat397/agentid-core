# Scenario issues (customer-grade feedback log)

Living log per `SESSION-RULES.md` rule 2. Severity: S1 blocks the demo, S2 wrong behavior,
S3 friction. Status: OPEN / IN PROGRESS / FIXED (test) / ENVIRONMENT.

| # | Scenario | Issue | Sev | Status |
|---|---|---|---|---|
| 1 | 01-git-mcp | Evidence sink chains are per gate process: a second run appends a new chain at the zero head into the same `evidence_dir`, so `receipts summary`/`LoadLedgerFromSinkDir` fail with `prev_hash does not match the current chain head`. Expected: the gate resumes the prior chain head (or the sink is clearly per-run). | S1 | OPEN |
| 2 | 01-git-mcp | `evidence export --ledger ... --delegations ... --profile ...` writes a bundle without the receipt signer public key, so `evidence verify` fails with `receipt[2] signature not verified: no public keys supplied`. Expected: an exported bundle verifies offline. | S1 | OPEN |
| 8 | live-terminal | The operator confirms the Chrome/tmux terminal is visible and updating on the physical desktop, but x11grab captures of that window region (and of the full :0 screen) read as blank in OCR ('K' only) and produce identical frames. Expected: the recorded pixels show the terminal content. Earlier YMAX brightness checks did not prove content - corrected. | S2 | OPEN |
| 7 | 05-install-walkthrough | In the one-take typed walkthrough `agentid mcp-serve ... &` exited 127 inside the session (command not found at that moment), so the three `gate` curl calls had no server and no receipt responses appear in the video. The install/version/compile/config-check steps did run. Expected: the gate starts and the calls return allow/deny with receipts. | S1 | OPEN |
| 6 | 05-install-walkthrough | The desktop image has no `git` binary (`git: command not found` in the demo repo init), so the walkthrough's repository setup fails visibly. Expected: the image ships git (or the script doesn't need it). | S3 | OPEN |
| 5 | 05-install-walkthrough | ~~Recorded segment freezes after the first call~~ FALSE ALARM: re-reading the OCR transcript shows the later calls (commit denial with receipt id). The check had searched for a literal `DENIED` word that raw JSON output never prints. Corrected 2026-12-16: not an issue (perception marker was wrong). | - | CLOSED (not a bug) |
| 4 | 04-desktop-vnc | Inside the desktop container the read-only `echo_via_child` call is denied with a downstream reason (`downstream call failed` / earlier `downstream credential is not configured`) while the identical call succeeds on the host against `mcp-serve`; the in-container gate log shows only the mount line. Expected: the read tool is allowed (no downstream). | S2 | OPEN |
| 3 | 01-git-mcp | `config check` requires `credential_env` and non-empty `allowed_args` even for stdio tools with no downstream URL and no credential need. Expected: a stdio-only tool may omit `credential_env`. | S3 | OPEN |

## Issue details

### Issue 1 - sink chain does not continue across gate processes

- **Scenario:** 01-git-mcp
- **Command:** two consecutive `agentid wrap --config cfg/bundle/mcp.json -- uvx mcp-server-git ...` runs with the same `evidence_dir`, then `agentid receipts summary --sink evidence`.
- **Actual:** `prev_hash does not match the current chain head` (repeated), no summary.
- **Expected:** the second run continues the chain (or the tool refuses to append and says so).
- **Root cause (hypothesis):** the wrapper builds an empty in-memory ledger at startup and never loads the existing sink; each process starts at the zero head.
- **Repro target:** a test that runs two wrapper instances over one sink dir and then loads the sink successfully.
- **Fix:** TBD (TDD).

### Issue 2 - exported bundle lacks the receipt signer key

- **Scenario:** 01-git-mcp
- **Command:** `agentid evidence export --ledger evidence-run2/receipts.jsonl --delegations cfg/bundle/delegations.jsonl --profile cfg/bundle/profile.json --out evidence-run2/bundle.json && agentid evidence verify --file evidence-run2/bundle.json`
- **Actual:** `FAILED: receipt[2] signature not verified: no public keys supplied` and `FAILED: receipt[2] additional signature[0] not verified: key unknown` (the chain itself is valid per `receipts summary`).
- **Expected:** the exported bundle carries the keys needed to verify its receipts offline, or export requires a key source and says so.
- **Repro target:** export from a real sink and verify, expecting success.
- **Fix:** TBD (TDD).

### Issue 4 - in-container read call denied with a downstream reason

- **Scenario:** 04-desktop-vnc
- **Command:** `xterm` running `curl` (and the Chromium page) against `agentid mcp-serve --config dev/mcp.json --addr 127.0.0.1:8090` inside the container; the same call on the host succeeds with a result + receipt.
- **Actual:** `DENIED downstream call failed` (first run: `downstream credential is not configured`), with a receipt id.
- **Expected:** allowed with a receipt (tool has no downstream).
- **Evidence:** `/work/dev/mcp.json` shows `echo_via_child` with an empty downstream; the in-container gate log has no error lines; host repro returns `{"result":{"_meta":{"receipt_id":"rcp_0c31..."}}}`.
- **Repro target:** a test that starts the gate with the mint-dev config and calls `echo_via_child`, asserting allow (host), then reproduce the container difference (env, cwd, session, or binary mismatch) and fix.
- **Fix:** TBD (TDD).

### Issue 3 - config check requires credential_env for stdio-only tools

- **Scenario:** 01-git-mcp
- **Command:** `agentid config check --file cfg/bundle/mcp.json` with tools that have no `downstream_url`.
- **Actual:** `config invalid: tools[0] (git_status): credential_env is required`.
- **Expected:** no credential is needed when there is no downstream URL and no connector; requiring one forces a dummy secret into a least-privilege setup.
- **Repro target:** a config-check test with a stdio-only tool and no credential_env expecting a pass (and a side-effect-with-downstream tool still failing without one).
- **Fix:** TBD (TDD).
