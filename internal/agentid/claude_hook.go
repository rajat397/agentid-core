package agentid

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type HookDecision struct {
	Allow             bool   `json:"allow"`
	ReceiptID         string `json:"receipt_id,omitempty"`
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
	Reason            string `json:"reason,omitempty"`
	// ShadowVerdict carries the gate's would-have-been verdict when the
	// wrapper runs in shadow mode ("allow" or "deny"); empty otherwise.
	ShadowVerdict string `json:"shadow_verdict,omitempty"`
}

// ClaudeHookAdapter maps tool events into the same PEP used by MCP.
type ClaudeHookAdapter struct {
	wrapper *MCPWrapper
}

func NewClaudeHookAdapter(wrapper *MCPWrapper) *ClaudeHookAdapter {
	return &ClaudeHookAdapter{wrapper: wrapper}
}

func parseClaudeHookEvent(raw []byte) (map[string]any, error) {
	if !json.Valid(raw) {
		return nil, fmt.Errorf("invalid JSON")
	}
	// The event carries envelope attributes, so its numbers are decoded with
	// UseNumber: a float64 would round a large integer or a decimal before the
	// typed evaluator ever sees it.
	value, err := DecodeJSON(raw)
	if err != nil {
		return nil, err
	}
	event, ok := value.(map[string]any)
	if !ok || event == nil {
		return nil, fmt.Errorf("event must be object")
	}
	if name, exists := event["tool_name"]; exists {
		if _, ok := name.(string); !ok {
			return nil, fmt.Errorf("tool_name must be string")
		}
	}
	if input, exists := event["tool_input"]; exists {
		if _, ok := input.(map[string]any); !ok {
			return nil, fmt.Errorf("tool_input must be object")
		}
	}
	return event, nil
}

// Decide is the framework-neutral pre-tool decision. Denial fails closed.
// It holds the reload read lock across its config reads and the gate
// decision, and calls the unlocked handleRPC (see MCPProxy.ProcessClient).
func (a *ClaudeHookAdapter) Decide(ctx context.Context, input []byte) HookDecision {
	a.wrapper.reloadMu.RLock()
	defer a.wrapper.reloadMu.RUnlock()
	event, err := parseClaudeHookEvent(input)
	if err != nil {
		return HookDecision{Reason: "malformed hook input"}
	}
	toolName := stringField(event, "tool_name")
	if toolName == "" || !a.wrapper.HasTool(toolName) {
		// Default deny (mapped-or-deny): unmapped tools deny unless the
		// legacy allow_unmapped opt-in is set without strict_unmapped.
		if a.wrapper.config.StrictUnmapped || !a.wrapper.config.AllowUnmapped {
			reason := "unmapped tool denied (strict mode): " + toolName
			actionName, system := toolName, ""
			if mapping, ok := a.wrapper.tool(toolName); ok && toolName != "" {
				actionName, system = mapping.Action, mapping.System
			}
			if toolName == "" {
				reason = "missing tool_name denied (strict mode)"
				actionName = ""
			}
			receiptID := a.wrapper.appendDenialReceipt(actionName, system, reason)
			return HookDecision{Reason: reason, ReceiptID: receiptID}
		}
		return HookDecision{Allow: true}
	}
	request := map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": toolName, "arguments": AsMap(event["tool_input"]),
		},
	}
	response := a.wrapper.handleRPC(ctx, request)
	if AsMap(response["error"]) == nil {
		meta := AsMap(AsMap(response["result"])["_meta"])
		decision := HookDecision{Allow: true, ReceiptID: stringField(meta, "receipt_id")}
		if verdict, ok := shadowVerdictOf(response); ok {
			decision.ShadowVerdict = verdict
			if verdict != "allow" {
				decision.Reason = "shadow verdict: " + verdict + " (would block in enforce mode)"
			}
		}
		return decision
	}
	errorObject := AsMap(response["error"])
	data := AsMap(errorObject["data"])
	return HookDecision{
		ReceiptID:         stringField(data, "receipt_id"),
		ApprovalRequestID: stringField(data, "approval_request_id"),
		Reason:            stringField(errorObject, "message"),
	}
}

func (a *ClaudeHookAdapter) ProcessHook(ctx context.Context, input []byte) ([]byte, error) {
	decision := a.Decide(ctx, input)
	if decision.Allow {
		return nil, nil
	}
	details := []string{decision.Reason}
	if decision.ReceiptID != "" {
		details = append(details, "receipt "+decision.ReceiptID)
	}
	if decision.ApprovalRequestID != "" {
		details = append(details, "approval request "+decision.ApprovalRequestID)
	}
	value := map[string]any{
		"hookSpecificOutput": map[string]any{
			"hookEventName":            "PreToolUse",
			"permissionDecision":       "deny",
			"permissionDecisionReason": fmt.Sprintf("agentid blocked the call: %s", strings.Join(details, "; ")),
		},
	}
	data, _ := CanonicalJSON(value)
	return data, nil
}

// HTTPHookHandler exposes the framework-neutral decision over localhost.
func HTTPHookHandler(adapter *ClaudeHookAdapter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", HealthCheckHandler())
	mux.HandleFunc("/v1/pre-tool", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if err != nil {
			http.Error(w, "read error", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, adapter.Decide(r.Context(), body))
	})
	return mux
}
