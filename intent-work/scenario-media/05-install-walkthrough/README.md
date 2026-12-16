# 05-install-walkthrough - install -> setup -> gate, step by step

The narrative a human follows in one full-screen terminal:
1. install agentid from the signed v0.4.0 release (cosign-verified),
2. read the mandate and compile the bundle (`compile`, `config check`),
3. start the gate (`mcp-serve`),
4. run a task: a read (allowed), an over-mandate commit (denied), an unknown
   tool (denied),
5. closing note that every call minted a receipt.

`install-walkthrough.mp4` concatenates a labeled 15x time-lapse of the install
(the download/verify takes ~140 s in this container) with the real-time
workflow segment.

- `walkthrough.sh` / `walk2.sh` - the scripted session
- `entry.sh` / `entry2.sh` - container entry points that record the segments
- `cfg/` - mandate and tools

Latest take (`driver.sh` + `entry3.sh`): one continuous recording of a
human typing every command into a real tmux/xterm session. The install,
`agentid version`, `compile` and `config check` steps are shown typed and
executed. Known issue (ISSUES.md #7): `agentd mcp-serve` exited 127 in that
take, so the gated calls have no server responses yet. An earlier
non-typed segment did show a denial with its receipt id (the OCR marker
mismatch that hid it is corrected in ISSUES.md #5). No certification is
claimed.
