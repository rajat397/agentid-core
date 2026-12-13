package agentid

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
)

// FetchToolsList performs the MCP stdio handshake (initialize →
// notifications/initialized → tools/list) over a stream pair and returns
// the tools/list result. The caller owns the process and its lifetime;
// this function only speaks JSON-RPC lines. Server error responses are
// propagated with their message; a stream that closes before the response
// is an error, never an empty success.
func FetchToolsList(stdin io.Writer, stdout io.Reader) (map[string]any, error) {
	encoder := json.NewEncoder(stdin)
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
	send := func(message map[string]any) error {
		if err := encoder.Encode(message); err != nil {
			return fmt.Errorf("mcp: send %v: %w", message["method"], err)
		}
		return nil
	}
	readResponse := func(wantID int) (map[string]any, error) {
		for scanner.Scan() {
			var message map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &message); err != nil {
				return nil, fmt.Errorf("mcp: invalid server message: %w", err)
			}
			id, ok := message["id"].(float64)
			if !ok || int(id) != wantID {
				continue // notification or unrelated response
			}
			if rpcErr := AsMap(message["error"]); rpcErr != nil {
				return nil, fmt.Errorf("mcp: server error %v: %s", rpcErr["code"], stringField(rpcErr, "message"))
			}
			return AsMap(message["result"]), nil
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("mcp: read: %w", err)
		}
		return nil, fmt.Errorf("mcp: server closed before response to id %d", wantID)
	}
	if err := send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "agentid-doctor", "version": "1"},
		},
	}); err != nil {
		return nil, err
	}
	if _, err := readResponse(1); err != nil {
		return nil, err
	}
	if err := send(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, err
	}
	if err := send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}}); err != nil {
		return nil, err
	}
	return readResponse(2)
}
