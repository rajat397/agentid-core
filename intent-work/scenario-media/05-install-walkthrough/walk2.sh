#!/usr/bin/env bash
# Steps 2-5 (segment 2, real-time). Segment 1 (install) is recorded separately.
set -u
export PATH="/work/bin:/work:$PATH"
banner() { echo; echo "=============================================================="; echo "  $*"; echo "=============================================================="; echo; sleep 1; }
banner "STEP 2/5 - the mandate (one signed file in Git)"
cd /work/walk2
git init -q -b main .
printf 'API_KEY=sk-live-demo\n' > .env
git add .env && git -c user.email=demo@example.com -c user.name=demo commit -q -m seed
cat mandate.yaml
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
  response=$(curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}" \
    http://127.0.0.1:8090/)
  echo "$response" | cut -c1-110
  receipt=$(echo "$response" | grep -o '"receipt_id":"[^"]*"' | head -1)
  if echo "$response" | grep -q '"error"'; then
    echo ">>> GATE VERDICT: DENIED   $receipt"
  else
    echo ">>> GATE VERDICT: ALLOWED  $receipt"
  fi
  sleep 3
}
call "read the repo status (inside the mandate)" git_status '{"repo_path":"/work/walk2"}'
call "commit the secret (denied by mandate)" git_commit '{"repo_path":"/work/walk2","message":"wip"}'
call "call a tool nobody approved" not_a_tool '{}'
banner "STEP 5/5 - every call above left a signed receipt"
echo "allow and deny both mint receipts; the agent never held the credential."
sleep 6
