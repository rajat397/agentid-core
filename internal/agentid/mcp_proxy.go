package agentid

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// MCPProxy sits between an MCP client and a server. It forwards every message
// transparently except consequential tools/call requests, which are validated
// before the server sees them. Allowed calls are annotated with a receipt id
// on the way back.
type MCPProxy struct {
	wrapper        *MCPWrapper
	mu             sync.Mutex
	pending        map[string]string
	pendingAt      map[string]time.Time
	pendingTTL     time.Duration
	shadowVerdicts map[string]string
}

// NewMCPProxy creates a stdio/Streamable-HTTP transport proxy.
func NewMCPProxy(wrapper *MCPWrapper) *MCPProxy {
	return &MCPProxy{
		wrapper:        wrapper,
		pending:        map[string]string{},
		pendingAt:      map[string]time.Time{},
		pendingTTL:     10 * time.Minute,
		shadowVerdicts: map[string]string{},
	}
}

// evictStale drops pending entries (and their shadow verdicts) older than
// the TTL, so a child that never replies cannot grow the maps without bound.
// Callers must hold p.mu.
func (p *MCPProxy) evictStale(now time.Time) {
	for key, at := range p.pendingAt {
		if now.Sub(at) > p.pendingTTL {
			delete(p.pending, key)
			delete(p.pendingAt, key)
			delete(p.shadowVerdicts, key)
		}
	}
}

// ProcessClient handles a client line. forward=true means write it to the
// server unchanged; a non-nil response is the reply to send to the client.
func (p *MCPProxy) ProcessClient(ctx context.Context, line []byte) (bool, []byte) {
	value, err := DecodeJSON(line)
	if err != nil {
		return false, mustJSON(rpcError(nil, -32700, "parse error", ""))
	}
	request := AsMap(value)
	if stringField(request, "method") != "tools/call" {
		return true, nil
	}
	response := p.wrapper.HandleRPC(ctx, request)
	receiptID := receiptIDFromRPC(response)
	key := requestIDKey(request["id"])
	if mapping, ok := p.wrapper.tool(stringField(AsMap(request["params"]), "name")); ok && mapping.DownstreamURL != "" {
		// HandleRPC already executed the HTTP downstream (or failed trying).
		// Forwarding the same call to the child would execute the tool a
		// second time, so the gate response goes back to the client directly.
		return false, mustJSON(response)
	}
	if p.wrapper.config.Mode == OperatorModeShadow {
		verdict, ok := shadowVerdictOf(response)
		if !ok {
			// Fail closed: drift, credential, downstream-fail and other
			// errors without a gate verdict never reach the child.
			return false, mustJSON(response)
		}
		p.mu.Lock()
		p.evictStale(time.Now())
		p.pending[key] = receiptID
		p.pendingAt[key] = time.Now()
		p.shadowVerdicts[key] = verdict
		p.mu.Unlock()
		return true, nil
	}
	if AsMap(response["error"]) != nil {
		return false, mustJSON(response)
	}
	if receiptID != "" {
		p.mu.Lock()
		p.evictStale(time.Now())
		p.pending[key] = receiptID
		p.pendingAt[key] = time.Now()
		p.mu.Unlock()
	}
	return true, nil
}

func receiptIDFromRPC(response map[string]any) string {
	if errObj := AsMap(response["error"]); errObj != nil {
		return stringField(AsMap(errObj["data"]), "receipt_id")
	}
	return stringField(AsMap(AsMap(response["result"])["_meta"]), "receipt_id")
}

// shadowVerdictOf reads the verdict annotation that HandleRPC attaches to
// shadow-mode responses, so the stdio proxy annotates the real downstream
// reply with the gate's actual verdict instead of inferring it.
func shadowVerdictOf(response map[string]any) (string, bool) {
	verdict := stringField(AsMap(AsMap(AsMap(response["result"])["_meta"])["agentid_shadow"]), "verdict")
	if verdict == "" {
		return "", false
	}
	return verdict, true
}

// ProcessServerResponse annotates a server reply for an allowed call.
func (p *MCPProxy) ProcessServerResponse(line []byte) ([]byte, error) {
	value, err := DecodeJSON(line)
	if err != nil {
		return line, nil
	}
	object := AsMap(value)
	key := requestIDKey(object["id"])
	p.mu.Lock()
	p.evictStale(time.Now())
	receiptID, ok := p.pending[key]
	shadowVerdict, shadowed := p.shadowVerdicts[key]
	if ok {
		delete(p.pending, key)
		delete(p.pendingAt, key)
	}
	if shadowed {
		delete(p.shadowVerdicts, key)
	}
	p.mu.Unlock()
	if !ok {
		return line, nil
	}
	result := AsMap(object["result"])
	if result == nil {
		return line, nil
	}
	meta := AsMap(result["_meta"])
	if meta == nil {
		meta = map[string]any{}
	}
	meta["receipt_id"] = receiptID
	if shadowed {
		meta["agentid_shadow"] = map[string]any{
			"receipt_id": receiptID,
			"verdict":    shadowVerdict,
		}
	}
	result["_meta"] = meta
	object["result"] = result
	return mustJSON(object), nil
}

func requestIDKey(id any) string { return fmt.Sprint(id) }

func mustJSON(value any) []byte {
	data, err := CanonicalJSON(value)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal error"}}`)
	}
	return data
}
