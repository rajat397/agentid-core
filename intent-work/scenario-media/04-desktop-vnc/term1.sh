#!/usr/bin/env bash
# Real terminal (xterm) executing the agentid HTTP workflow.
cd /work
export TOKEN=demo-token
echo "== agentid live gate (mcp-serve) =="
echo
./agentid mint-dev --out dev 2>/dev/null
./agentid mcp-serve --config dev/mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN &
sleep 1
call() {
  echo "\$ agent: $1"
  curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}" \
    http://127.0.0.1:8090/ | cut -c1-150
  echo
  sleep 2
}
call "read a ticket (in mandate)" echo_via_child '{"ticket_id":"T-1","text":"hello"}'
call "buy \$5000 ads (over cap)" purchase_ads '{"account":"acme","amount":"5000.00","currency":"USD"}'
call "unknown tool" not_a_tool '{}'
echo "== done =="
sleep 8
