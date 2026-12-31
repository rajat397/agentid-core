// Glama/demo downstream MCP server (stdio): fixtures only, no credentials,
// no network. Responds to initialize/tools/list/tools-call/ping so the agentid gate
// can be introspected end-to-end (e.g. by Glama's checker) with zero setup.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
)

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

var toolsJSON = `[
  {"name":"lookup_ticket","description":"Demo downstream tool (Glama introspection fixture).","inputSchema":{"type":"object","properties":{"ticket_id":{"type":"string"}},"required":["ticket_id"]}},
  {"name":"echo_via_child","description":"Demo downstream tool (Glama introspection fixture).","inputSchema":{"type":"object","properties":{"ticket_id":{"type":"string"},"text":{"type":"string"}},"required":["ticket_id","text"]}},
  {"name":"purchase_ads","description":"Demo downstream tool (Glama introspection fixture).","inputSchema":{"type":"object","properties":{"account":{"type":"string"},"amount":{"type":"number"},"currency":{"type":"string"}},"required":["account","amount","currency"]}}
]`

func respond(id json.RawMessage, result interface{}) {
	out := map[string]interface{}{"jsonrpc": "2.0", "id": json.RawMessage(id), "result": result}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func main() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1024*1024), 16*1024*1024)
	enc := json.NewEncoder(os.Stdout)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		if len(req.ID) == 0 {
			continue // notification: no reply
		}
		switch req.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &p)
			ver := p.ProtocolVersion
			if ver == "" {
				ver = "2024-11-05"
			}
			respond(req.ID, map[string]interface{}{
				"protocolVersion": ver,
				"capabilities":    map[string]interface{}{"tools": map[string]interface{}{}},
				"serverInfo":      map[string]interface{}{"name": "glama-demo-downstream", "version": "0.1.0"},
			})
		case "tools/list":
			var tools []json.RawMessage
			_ = json.Unmarshal([]byte(toolsJSON), &tools)
			respond(req.ID, map[string]interface{}{"tools": tools})
		case "tools/call":
			var p struct {
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &p)
			args := string(p.Arguments)
			if args == "" {
				args = "{}"
			}
			respond(req.ID, map[string]interface{}{
				"content": []map[string]interface{}{{"type": "text", "text": "demo downstream echo: " + args}},
			})
		case "ping":
			respond(req.ID, map[string]interface{}{})
		default:
			out := map[string]interface{}{"jsonrpc": "2.0", "id": json.RawMessage(req.ID),
				"error": map[string]interface{}{"code": -32601, "message": "method not found (demo downstream)"}}
			b, _ := json.Marshal(out)
			enc.Encode(json.RawMessage(b))
		}
	}
}
