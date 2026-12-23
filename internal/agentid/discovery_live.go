package agentid

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// rpcID reads a JSON-RPC id from a strictly decoded message. Ids arrive as
// exact json.Number (never float64); a fractional spelling is not an id.
func rpcID(value any) (int, bool) {
	switch n := value.(type) {
	case jsonNumber:
		i, err := strconv.Atoi(n.String())
		return i, err == nil
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	default:
		return 0, false
	}
}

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
			decoded, err := DecodeJSON(scanner.Bytes())
			if err != nil {
				return nil, fmt.Errorf("mcp: invalid server message: %w", err)
			}
			message := AsMap(decoded)
			if message == nil {
				return nil, fmt.Errorf("mcp: invalid server message: not an object")
			}
			id, ok := rpcID(message["id"])
			if method := stringField(message, "method"); method != "" && ok {
				// Server-initiated request (e.g. ping): answer so the
				// server is never left waiting on us.
				reply := map[string]any{"jsonrpc": "2.0", "id": message["id"]}
				if method == "ping" {
					reply["result"] = map[string]any{}
				} else {
					reply["error"] = map[string]any{"code": -32601, "message": "client does not support " + method}
				}
				if err := encoder.Encode(reply); err != nil {
					return nil, fmt.Errorf("mcp: reply to server %s: %w", method, err)
				}
				continue
			}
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

// FetchToolsListHTTP performs the MCP streamable-HTTP handshake
// (initialize → notifications/initialized → tools/list). Responses may be
// plain JSON or an SSE stream (text/event-stream), both parsed. The
// Mcp-Session-Id returned by initialize is echoed on later requests, and
// the negotiated protocol version is sent as MCP-Protocol-Version.
func FetchToolsListHTTP(endpoint string, client *http.Client) (map[string]any, error) {
	if endpoint == "" {
		return nil, fmt.Errorf("mcp http: endpoint is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	sessionID := ""
	protocolVersion := ""
	post := func(message map[string]any) (map[string]any, error) {
		body, err := json.Marshal(message)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		if protocolVersion != "" {
			req.Header.Set("MCP-Protocol-Version", protocolVersion)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("mcp http %v: %w", message["method"], err)
		}
		defer resp.Body.Close()
		id := message["id"]
		if id == nil {
			// Notification: 202 expected, body ignored.
			if resp.StatusCode >= 300 {
				return nil, fmt.Errorf("mcp http %v: HTTP %d", message["method"], resp.StatusCode)
			}
			return nil, nil
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("mcp http %v: HTTP %d", message["method"], resp.StatusCode)
		}
		if header := resp.Header.Get("Mcp-Session-Id"); header != "" {
			sessionID = header
		}
		wantID, _ := strconv.Atoi(fmt.Sprint(id))
		handle := func(raw []byte) (map[string]any, bool, error) {
			decoded, err := DecodeJSON(raw)
			if err != nil {
				return nil, false, fmt.Errorf("mcp http: invalid server message: %w", err)
			}
			reply := AsMap(decoded)
			if reply == nil {
				return nil, false, fmt.Errorf("mcp http: invalid server message: not an object")
			}
			replyID, ok := rpcID(reply["id"])
			if !ok || int(replyID) != wantID {
				return nil, false, nil
			}
			if rpcErr := AsMap(reply["error"]); rpcErr != nil {
				return nil, false, fmt.Errorf("mcp http: server error %v: %s", rpcErr["code"], stringField(rpcErr, "message"))
			}
			if version := stringField(AsMap(reply["result"]), "protocolVersion"); version != "" {
				protocolVersion = version
			}
			return AsMap(reply["result"]), true, nil
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			scanner := bufio.NewScanner(resp.Body)
			scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
			var dataLines []string
			dispatch := func() (map[string]any, bool, error) {
				if len(dataLines) == 0 {
					return nil, false, nil
				}
				payload := strings.Join(dataLines, "\n")
				dataLines = dataLines[:0]
				return handle([]byte(payload))
			}
			for scanner.Scan() {
				line := scanner.Text()
				switch {
				case line == "":
					// End of one SSE event: dispatch the joined data field.
					result, done, err := dispatch()
					if err != nil {
						return nil, err
					}
					if done {
						return result, nil
					}
				case strings.HasPrefix(line, "data:"):
					dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
				}
			}
			if err := scanner.Err(); err != nil {
				return nil, err
			}
			if result, done, err := dispatch(); err != nil {
				return nil, err
			} else if done {
				return result, nil
			}
			return nil, fmt.Errorf("mcp http: event stream closed before response to id %d", wantID)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		if err != nil {
			return nil, err
		}
		result, done, err := handle(raw)
		if err != nil {
			return nil, err
		}
		if !done {
			return nil, fmt.Errorf("mcp http: no response with id %d", wantID)
		}
		return result, nil
	}
	if _, err := post(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "agentid-doctor", "version": "1"},
		},
	}); err != nil {
		return nil, err
	}
	if _, err := post(map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		return nil, err
	}
	return post(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]any{}})
}
