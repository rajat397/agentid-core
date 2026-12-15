#!/usr/bin/env bash
# The narrative a human follows in one terminal, step by step.
set -u
export PATH="/work/bin:/work:$PATH"
export INSTALL_DIR=/work/bin
export AGENTID_VERSION=v0.4.0
banner() {
  echo
  echo "=============================================================="
  echo "  $*"
  echo "=============================================================="
  echo
  sleep 1
}
banner "STEP 1/5 - install agentid from a signed release"
bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/${AGENTID_VERSION}/install.sh")
agentid version
touch /work/part1.done
sleep 1
banner "STEP 2/5 - the mandate (one signed file in Git)"
cd /work/walk
cat mandate.yaml
sleep 2
echo
echo "\$ agentid compile --mandate mandate.yaml --tools tools.json --out bundle"
agentid compile --mandate mandate.yaml --tools tools.json --out bundle 2>&1 | tail -1
echo
echo "\$ agentid config check --file bundle/mcp.json"
agentid config check --file bundle/mcp.json
sleep 2
banner "STEP 3/5 - start the gate: the agent talks to it, not to the tools"
export TOKEN=demo-token TRYIT_DOWNSTREAM_TOKEN=demo-token
echo "\$ agentid mcp-serve --config bundle/mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN"
agentid mcp-serve --config bundle/mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN &
sleep 2
banner "STEP 4/5 - the agent runs a task; the gate decides every call"
call() {
  echo
  echo "\$ agent -> $1"
  curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}" \
    http://127.0.0.1:8090/ | cut -c1-140
  echo
  sleep 3
}
call "read a ticket (inside the mandate)" echo_via_child '{"ticket_id":"T-1","text":"hello"}'
call "buy \$5000 of ads (over the cap)" purchase_ads '{"account":"acme","amount":"5000.00","currency":"USD"}'
call "call a tool nobody approved" not_a_tool '{}'
banner "STEP 5/5 - every call above left a signed receipt"
echo "allow and deny both mint receipts; the agent never held the credential."
echo "verify offline:  agentid evidence export --demo --out b.json && agentid evidence verify --file b.json"
sleep 8
