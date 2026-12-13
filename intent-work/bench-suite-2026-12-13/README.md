# benchgate suite run (2026-12-13)

Command (from the repo root; hook-serve bounded and killed after the run):

    go build -o /tmp/opencode/bench-run/benchgate ./tools/benchgate
    agentid mint-dev --out /tmp/opencode/bench-run/cfg
    TRYIT_DOWNSTREAM_TOKEN=bench-token agentid hook-serve --config /tmp/opencode/bench-run/cfg/mcp.json --addr 127.0.0.1:18130 &
    benchgate -suite -base http://127.0.0.1:18130 -n 50 -warmup 5 -out suite.json

Environment: AMD Ryzen 3 3250U laptop, sequential loopback client, one process.
Result: all three scenarios matched 50/50 (deny over cap, approval band, allow
read tool), false positives 0. Per-scenario p50/p95 are in suite.json.

This supports local single-client latency and false-positive counting on the
hook surface only. It is not a concurrent-load, MCP-surface, approval-HTTP, or
production-signer measurement, and no production-wide denominator is claimed.

## Concurrent run (same day)

    benchgate -suite -base http://127.0.0.1:18134 -n 100 -warmup 5 -concurrency 8 -out suite-concurrent.json

(against a freshly minted config; a stale dev delegation expires and denies
everything, which is what an early run showed before re-minting.)

Result: concurrency 8, all three scenarios matched 100/100, false positives 0.
Per-scenario p50 ~13-16 ms / p95 ~20-26 ms on the same single laptop: contention
on one core, reported as measured, not as a production denominator. The harness
verifies decisions under parallel load; it does not verify sink chain integrity
after load.

## MCP-surface run (same day)

    MCP_TOKEN=bench-token TRYIT_DOWNSTREAM_TOKEN=bench-token agentid mcp-serve --config cfg/mcp.json --addr 127.0.0.1:18140 --auth-token-env MCP_TOKEN &
    benchgate -suite -mcp -base http://127.0.0.1:18140/ -token bench-token -n 50 -warmup 5 -concurrency 4 -out suite-mcp.json

Result: concurrency 4, all three scenarios matched 50/50 (read-tool allow, side-effect deny,
unknown-tool deny), false positives 0; p50 0.8-9.5 ms / p95 2.5-18.6 ms (the unknown-tool
deny is the cheapest path). Still a single laptop; approval-HTTP and production-signer
numbers are not measured here.
