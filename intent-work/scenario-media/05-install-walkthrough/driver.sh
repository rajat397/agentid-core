#!/usr/bin/env bash
# Types each command character by character into tmux session "demo", and
# waits for the terminal to show the expected text before moving on (no
# fixed sleeps for the slow install).
set -u
type_cmd() {
  local cmd="$1" delay="${2:-0.02}" i
  for (( i=0; i<${#cmd}; i++ )); do
    tmux send-keys -t demo -l "${cmd:$i:1}"
    sleep "$delay"
  done
  tmux send-keys -t demo Enter
}
wait_for() {
  local text="$1" limit="${2:-400}" i
  for (( i=0; i<limit; i++ )); do
    if tmux capture-pane -t demo -p | grep -qF -- "$text"; then
      return 0
    fi
    sleep 1
  done
  echo "driver: timed out waiting for $text" >&2
  return 1
}
type_cmd 'export PATH=/work/bin:/work:$PATH INSTALL_DIR=/work/bin AGENTID_VERSION=v0.4.0'
type_cmd 'rm -rf /work/bin'
type_cmd 'bash <(curl -fsSL "https://github.com/rajat397/agentid-core/releases/download/${AGENTID_VERSION}/install.sh")'
wait_for 'installed /work/bin/agentid' 400
sleep 2
type_cmd 'agentid version'
sleep 3
cd /work/walk3
type_cmd 'cat mandate.yaml'
sleep 3
type_cmd 'agentid compile --mandate mandate.yaml --tools tools.json --out bundle'
sleep 3
type_cmd 'agentid config check --file bundle/mcp.json'
sleep 3
type_cmd 'export TOKEN=demo-token TRYIT_DOWNSTREAM_TOKEN=demo-token'
type_cmd 'agentid mcp-serve --config bundle/mcp.json --addr 127.0.0.1:8090 --auth-token-env TOKEN &'
wait_for 'MCP wrapper mounted' 30
sleep 2
type_cmd 'gate() { curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$1" http://127.0.0.1:8090/; }'
sleep 2
type_cmd 'gate '"'"'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"git_status","arguments":{"repo_path":"/work/walk3"}}}'"'"
sleep 4
type_cmd 'gate '"'"'{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"git_commit","arguments":{"repo_path":"/work/walk3","message":"wip"}}}'"'"
sleep 4
type_cmd 'gate '"'"'{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"not_a_tool","arguments":{}}}'"'"
sleep 5
type_cmd 'echo "-- the commit was denied; the repo is unchanged --"'
type_cmd 'git log --oneline'
sleep 5
