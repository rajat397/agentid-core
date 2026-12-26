package agentid

import (
	"context"
	"fmt"
	"sort"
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
	// pendingLists tracks outstanding tools/list ids; JSON-RPC requires
	// unique ids while outstanding, duplicate use is undefined.
	pendingLists map[string]bool
	// wireSchemas caches inputSchema digests from the last successful
	// tools/list wire response. Empty means no fresh state (never fetched
	// or invalidated). Liveness starts after the first successful list;
	// initial calls before any list are allowed by design.
	wireSchemas map[string]string
	wireStale   bool
	wireSeen    bool
	// registrations is the P16 registration inventory (drift/tombstone
	// states shared with the auto-registration path below).
	registrations *RegistrationStore
	// autoRegistered tracks proxy-registered tool names so a changed list
	// prunes tools the server no longer exposes.
	autoRegistered map[string]bool
}

// NewMCPProxy creates a stdio/Streamable-HTTP transport proxy.
func NewMCPProxy(wrapper *MCPWrapper) *MCPProxy {
	return &MCPProxy{
		registrations:  NewRegistrationStore(wrapper.config.RegistrationDir),
		wrapper:        wrapper,
		pending:        map[string]string{},
		pendingAt:      map[string]time.Time{},
		pendingTTL:     10 * time.Minute,
		shadowVerdicts: map[string]string{},
		pendingLists:   map[string]bool{},
		wireSchemas:    map[string]string{},
		autoRegistered: map[string]bool{},
	}
}

// registerDiscoveredTools auto-registers tools from a successful
// tools/list when enabled: explicit config mappings win, stages are
// classified fail-closed from annotations, allowed args come from the
// schema, provenance is untrusted (the server declared them), and tools
// that disappeared from the list are pruned. The mandate still decides
// what any registered tool may actually do.
func (p *MCPProxy) registerDiscoveredTools(tools []any) {
	w := p.wrapper
	// Short read lock: this path reads the auto-registration settings and
	// must not race a reload swapping them.
	w.reloadMu.RLock()
	defer w.reloadMu.RUnlock()
	if !w.config.AutoRegisterTools {
		return
	}
	listed := map[string]bool{}
	entries := make([]ToolMapping, 0, len(tools))
	for _, raw := range tools {
		tool := AsMap(raw)
		name := stringField(tool, "name")
		if name == "" || !validDiscoveryName(name) {
			continue // untrusted list: invalid entries stay unregistered (deny)
		}
		listed[name] = true
		var allowed []string
		if properties := AsMap(AsMap(tool["inputSchema"])["properties"]); len(properties) > 0 {
			for arg := range properties {
				if validDiscoveryName(arg) {
					allowed = append(allowed, arg)
				}
			}
			sort.Strings(allowed)
		}
		stage, effectClass, _ := classifyRegistration(AsMap(tool["annotations"]), w.config.AutoRegisterTrustAnnotations)
		schemaDigest, derr := schemaDigestOf(tool)
		if derr != nil {
			continue // untrusted list: malformed schema stays unregistered (deny)
		}
		entries = append(entries, ToolMapping{
			Name: name, Action: w.config.AutoRegisterSystem + "." + name,
			System: w.config.AutoRegisterSystem, ResourceType: "mcp_tool",
			Stage: stage, AllowedArgs: allowed, Provenance: ProvenanceUntrusted,
			Effect: effectClass, ToolSchemaDigest: schemaDigest,
		})
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	snapshot := w.toolSnapshot()
	explicitNames := map[string]bool{}
	explicitActions := map[string]bool{}
	for _, tool := range snapshot {
		if !p.autoRegistered[tool.Name] {
			explicitNames[tool.Name] = true
			explicitActions[tool.Action] = true
		}
	}
	// Auto entries are rebuilt from the current list (never duplicated).
	kept := make([]ToolMapping, 0, len(snapshot)+len(entries))
	for _, tool := range snapshot {
		if p.autoRegistered[tool.Name] {
			continue
		}
		kept = append(kept, tool)
	}
	for name := range p.autoRegistered {
		if !listed[name] {
			delete(p.autoRegistered, name) // pruned
			_ = p.registrations.Tombstone("wrap", w.config.AutoRegisterSystem, name, time.Now().UTC().Format(timeLayout))
		}
	}
	for _, entry := range entries {
		if explicitNames[entry.Name] || explicitActions[entry.Action] {
			continue // explicit config wins by name AND by action
		}
		rec := ToolRegistration{
			HarnessID: "wrap", Server: w.config.AutoRegisterSystem, ToolName: entry.Name,
			SchemaDigest: entry.ToolSchemaDigest, ManifestDigest: ToolManifestDigest(entry),
			Effect: entry.Effect, Stage: entry.Stage, Source: "auto",
			Provenance: ProvenanceUntrusted,
		}
		if err := p.registrations.Apply(rec, nil); err != nil {
			continue // registration refused: tool stays unregistered (deny)
		}
		if p.registrations.IsDrifted("wrap", w.config.AutoRegisterSystem, entry.Name) {
			continue // drifted: blocked pending reclassification (TL-E003)
		}
		kept = append(kept, entry)
		p.autoRegistered[entry.Name] = true
	}
	w.setToolSnapshot(kept)
}

// WireToolSchemaDigest returns the last-seen inputSchema digest for a tool
// learned from the server's tools/list wire response. Empty means no fresh
// wire state (never fetched or invalidated by list_changed).
func (p *MCPProxy) WireToolSchemaDigest(name string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.wireSchemas[name]
}

func wireSchemaDigest(schema any) string {
	if schema == nil {
		return ""
	}
	data, err := CanonicalJSON(schema)
	if err != nil {
		return ""
	}
	return DigestSHA256(data)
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
//
// It holds the wrapper's reload read lock for the whole request so the
// routing reads (mode, tools) and the gate decision come from one
// configuration; it calls the unlocked handleRPC rather than re-entering
// HandleRPC (a recursive read lock can deadlock behind a waiting writer).
func (p *MCPProxy) ProcessClient(ctx context.Context, line []byte) (bool, []byte) {
	p.wrapper.reloadMu.RLock()
	defer p.wrapper.reloadMu.RUnlock()
	value, err := DecodeJSON(line)
	if err != nil {
		return false, mustJSON(rpcError(nil, -32700, "parse error", ""))
	}
	request := AsMap(value)
	method := stringField(request, "method")
	if method == "tools/list" {
		key := requestIDKey(request["id"])
		p.mu.Lock()
		if p.pendingLists == nil {
			p.pendingLists = map[string]bool{}
		}
		p.pendingLists[key] = true
		p.mu.Unlock()
		return true, nil
	}
	if method != "tools/call" {
		return true, nil
	}
	p.mu.Lock()
	stale := p.wireStale && p.wireSeen
	p.mu.Unlock()
	if p.registrations != nil && method == "tools/call" {
		name := stringField(AsMap(request["params"]), "name")
		if p.registrations.IsDrifted("wrap", p.wrapper.config.AutoRegisterSystem, name) {
			system := ""
			actionName := name
			if mapping, ok := p.wrapper.tool(name); ok {
				system, actionName = mapping.System, mapping.Action
			}
			receiptID := p.wrapper.appendDenialReceipt(actionName, system, "TL-E003: tool schema drifted; blocked pending reclassification")
			return false, mustJSON(rpcError(request["id"], -32000, "blocked: TL-E003 schema drifted; reclassification pending", receiptID))
		}
	}
	if stale {
		name := stringField(AsMap(request["params"]), "name")
		system := ""
		if mapping, ok := p.wrapper.tool(name); ok {
			system = mapping.System
		}
		receiptID := p.wrapper.appendDenialReceipt(name, system, "tool list changed: fetch tools/list before call")
		return false, mustJSON(rpcError(request["id"], -32000, coarseBlockMessage("tool list changed"), receiptID))
	}
	// P10-R07: wire schema digest must match the compiled pin when both exist.
	if mapping, ok := p.wrapper.tool(stringField(AsMap(request["params"]), "name")); ok && mapping.ToolSchemaDigest != "" {
		if wire := p.WireToolSchemaDigest(mapping.Name); wire != "" && wire != mapping.ToolSchemaDigest {
			receiptID := p.wrapper.appendDenialReceipt(mapping.Action, mapping.System, "EN-E003: tool schema drift from compiled pin")
			return false, mustJSON(rpcError(request["id"], -32000, "blocked: drift_blocked", receiptID))
		}
	}
	response := p.wrapper.handleRPC(ctx, request)
	receiptID := receiptIDFromRPC(response)
	key := requestIDKey(request["id"])
	if mapping, ok := p.wrapper.tool(stringField(AsMap(request["params"]), "name")); ok && (mapping.DownstreamURL != "" || mapping.Connector != nil) {
		// HandleRPC already executed the HTTP downstream (or failed trying).
		// Forwarding the same call to the child would execute the tool a
		// second time, so the gate response goes back to the client directly.
		return false, mustJSON(response)
	}
	if p.wrapper.shadowActive() {
		verdict, ok := shadowVerdictOf(response)
		if !ok {
			// Fail closed: drift, credential, downstream-fail and other
			// errors without a gate verdict never reach the child.
			return false, mustJSON(response)
		}
		p.mu.Lock()
		p.evictStale(p.wrapper.now())
		p.pending[key] = receiptID
		p.pendingAt[key] = p.wrapper.now()
		p.shadowVerdicts[key] = verdict
		p.mu.Unlock()
		return true, nil
	}
	if AsMap(response["error"]) != nil {
		return false, mustJSON(response)
	}
	if receiptID != "" {
		p.mu.Lock()
		p.evictStale(p.wrapper.now())
		p.pending[key] = receiptID
		p.pendingAt[key] = p.wrapper.now()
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

// ProcessServerResponse annotates a server reply for an allowed call and
// maintains wire-level tool digests for W5. It also handles
// notifications/tools/list_changed by invalidating the cached digests.
func (p *MCPProxy) ProcessServerResponse(line []byte) ([]byte, error) {
	value, err := DecodeJSON(line)
	if err != nil {
		return line, nil
	}
	object := AsMap(value)
	if stringField(object, "method") == "notifications/tools/list_changed" {
		p.mu.Lock()
		p.wireSchemas = map[string]string{}
		p.wireStale = true
		// S2-16 strict invalidation: drop in-flight list replies so a pre-notification
		// list response can't re-populate `wireSchemas`.
		p.pendingLists = map[string]bool{}
		p.mu.Unlock()
		return line, nil
	}
	key := requestIDKey(object["id"])
	p.mu.Lock()
	isList := p.pendingLists != nil && p.pendingLists[key]
	if isList {
		delete(p.pendingLists, key)
	}
	p.mu.Unlock()
	if isList {
		// Error replies (no result) leave wire cache untouched — stale
		// stays stale until a successful retry; success populates cache.
		if result := AsMap(object["result"]); result != nil {
			if tools, ok := result["tools"].([]any); ok {
				p.registerDiscoveredTools(tools)
				p.mu.Lock()
				if p.wireSchemas == nil {
					p.wireSchemas = map[string]string{}
				} else {
					for k := range p.wireSchemas {
						delete(p.wireSchemas, k)
					}
				}
				for _, raw := range tools {
					tool := AsMap(raw)
					name := stringField(tool, "name")
					if name == "" {
						continue
					}
					p.wireSchemas[name] = wireSchemaDigest(tool["inputSchema"])
				}
				p.wireStale = false
				p.wireSeen = true
				p.mu.Unlock()
			} else {
				p.mu.Lock()
				p.wireSchemas = map[string]string{}
				p.wireStale = false
				p.wireSeen = true
				p.mu.Unlock()
			}
		}
		return line, nil
	}
	p.mu.Lock()
	p.evictStale(p.wrapper.now())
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

func requestIDKey(id any) string {
	// JSON-RPC id type-preserving key; number 1 vs string "1" distinct; null explicit.
	data, err := CanonicalJSON(id)
	if err != nil {
		return fmt.Sprintf("%T:%s", id, fmt.Sprint(id))
	}
	switch id.(type) {
	case string:
		return "string:" + string(data)
	case nil:
		return "null"
	default:
		return fmt.Sprintf("%T:%s", id, string(data))
	}
}

func mustJSON(value any) []byte {
	data, err := CanonicalJSON(value)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"internal error"}}`)
	}
	return data
}
