#!/usr/bin/env bash
set -u
stty -onlcr 2>/dev/null || true
cd /tmp/opencode/gitdemo
REPO=/tmp/opencode/gitdemo/repo
AGENTID=/tmp/opencode/agentid-current
export GIT_DEMO_TOKEN=demo
echo "== agentid scenario 01: Git MCP under a signed mandate =="
echo
echo "\$ git -C repo log --oneline          # before"
git -C "$REPO" log --oneline
printf 'change by agent\n' >> "$REPO/.env"
echo
echo "\$ drive mcp-server-git through agentid wrap (git_status, git_add, git_commit)"
{
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"demo","version":"0"}}}'
  sleep 1
  printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  sleep 1
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"git_status\",\"arguments\":{\"repo_path\":\"$REPO\"}}}"
  sleep 1
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"git_add\",\"arguments\":{\"repo_path\":\"$REPO\",\"files\":[\".env\"]}}}"
  sleep 1
  printf '%s\n' "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"git_commit\",\"arguments\":{\"repo_path\":\"$REPO\",\"message\":\"wip by agent\"}}}"
  sleep 2
} | "$AGENTID" wrap --config cfg/bundle/mcp.json -- uvx mcp-server-git --repository "$REPO" 2>/dev/null | grep -E '"id":(3|4|5)' | cut -c1-220
echo
echo "\$ git -C repo log --oneline          # after: unchanged"
git -C "$REPO" log --oneline
echo
echo "\$ agentid receipts summary --sink evidence-run-3call"
"$AGENTID" receipts summary --sink /tmp/opencode/gitdemo/evidence-run-3call 2>&1 | tail -6
