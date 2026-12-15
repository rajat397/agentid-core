#!/usr/bin/env bash
cd /work
./agentid version
echo
./agentid doctor --config dev/mcp.json 2>&1 | head -14
sleep 12
