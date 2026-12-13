package agentid

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func toolsListReply(t *testing.T, tools []any) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "result": map[string]any{"tools": tools}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func autoRegisterProxy(t *testing.T, enabled bool) *MCPProxy {
	t.Helper()
	return autoRegisterProxyTrust(t, enabled, false)
}

func autoRegisterProxyTrust(t *testing.T, enabled, trustAnnotations bool) *MCPProxy {
	t.Helper()
	wrapper := hookTestWrapper(t, false)
	wrapper.config.AutoRegisterTools = enabled
	wrapper.config.AutoRegisterSystem = "srv"
	wrapper.config.AutoRegisterTrustAnnotations = trustAnnotations
	return NewMCPProxy(wrapper)
}

func feedToolsList(t *testing.T, proxy *MCPProxy, tools []any) {
	t.Helper()
	if forwarding, reply := proxy.ProcessClient(context.Background(), []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`)); !forwarding || reply != nil {
		t.Fatalf("tools/list not forwarded: %v %s", forwarding, reply)
	}
	if _, err := proxy.ProcessServerResponse(toolsListReply(t, tools)); err != nil {
		t.Fatal(err)
	}
}

func TestAutoRegisterToolsFromList(t *testing.T) {
	// Annotation-derived stages are opt-in: by default every auto tool is
	// a side effect (a server must not be able to self-classify a write as read).
	defaultProxy := autoRegisterProxy(t, true)
	feedToolsList(t, defaultProxy, []any{map[string]any{"name": "claimed_read", "annotations": map[string]any{"readOnlyHint": true}}})
	if tool, _ := defaultProxy.wrapper.tool("claimed_read"); tool.Stage != StageSideEffect {
		t.Fatalf("default trust stage = %q, want side_effect", tool.Stage)
	}
	proxy := autoRegisterProxyTrust(t, true, true)
	feedToolsList(t, proxy, []any{
		map[string]any{
			"name": "search_docs",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{
				"query": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"},
			}},
			"annotations": map[string]any{"readOnlyHint": true},
		},
		map[string]any{"name": "wipe_data", "annotations": map[string]any{"destructiveHint": true}},
		map[string]any{"name": "unannotated_tool"},
		// Explicitly configured tools are never overridden.
		map[string]any{"name": "purchase", "annotations": map[string]any{"readOnlyHint": true}},
	})
	search, ok := proxy.wrapper.tool("search_docs")
	if !ok || search.Stage != StageRead || search.System != "srv" || search.Action != "srv.search_docs" {
		t.Fatalf("search_docs = %+v (ok=%v)", search, ok)
	}
	if len(search.AllowedArgs) != 2 || search.AllowedArgs[0] != "limit" {
		t.Fatalf("allowed args = %v", search.AllowedArgs)
	}
	if search.Provenance != ProvenanceUntrusted {
		t.Fatalf("auto-registered provenance = %q, want untrusted", search.Provenance)
	}
	wipe, _ := proxy.wrapper.tool("wipe_data")
	if wipe.Stage != StageSideEffect {
		t.Fatalf("wipe_data stage = %q", wipe.Stage)
	}
	unknown, _ := proxy.wrapper.tool("unannotated_tool")
	if unknown.Stage != StageSideEffect {
		t.Fatalf("unannotated stage = %q (must fail closed)", unknown.Stage)
	}
	purchase, _ := proxy.wrapper.tool("purchase")
	if purchase.Stage != StageSideEffect {
		t.Fatalf("explicit mapping overridden: %+v", purchase)
	}
}

func TestAutoRegisterToolsPrunesOnListChange(t *testing.T) {
	proxy := autoRegisterProxy(t, true)
	feedToolsList(t, proxy, []any{map[string]any{"name": "ephemeral_tool"}})
	if _, ok := proxy.wrapper.tool("ephemeral_tool"); !ok {
		t.Fatal("tool not registered")
	}
	// Server drops the tool: the next list must prune it (never stays callable).
	feedToolsList(t, proxy, []any{map[string]any{"name": "other_tool"}})
	if _, ok := proxy.wrapper.tool("ephemeral_tool"); ok {
		t.Fatal("auto-registered tool survived removal from the server list")
	}
	if _, ok := proxy.wrapper.tool("other_tool"); !ok {
		t.Fatal("new tool not registered")
	}
}

func TestAutoRegisterDisabledByDefault(t *testing.T) {
	proxy := autoRegisterProxy(t, false)
	feedToolsList(t, proxy, []any{map[string]any{"name": "some_tool"}})
	if _, ok := proxy.wrapper.tool("some_tool"); ok {
		t.Fatal("tool registered without opting in")
	}
}

func TestAutoRegisterConfigRequiresSystem(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := filepath.Join(dir, "mcp.json")
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	doc["auto_register_tools"] = true
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("auto_register_tools without auto_register_system loaded")
	}
}

func TestAutoRegisterConcurrentListAndCall(t *testing.T) {
	proxy := autoRegisterProxy(t, true)
	tools := func(n int) []any {
		out := make([]any, 0, n)
		for i := 0; i < n; i++ {
			out = append(out, map[string]any{
				"name":        "auto_tool_" + itoa(i),
				"annotations": map[string]any{"readOnlyHint": true},
			})
		}
		return out
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Reader: the dispatch lookup must be safe against concurrent registration.
		for i := 0; i < 200; i++ {
			proxy.wrapper.tool("auto_tool_1")
			proxy.wrapper.tool("purchase")
		}
	}()
	// Writer: repeated tools/list replies (registration + pruning loop).
	for round := 0; round < 20; round++ {
		feedToolsList(t, proxy, tools(5+round%3))
	}
	<-done
}

func TestAutoRegisterNoDuplicateGrowth(t *testing.T) {
	proxy := autoRegisterProxy(t, true)
	tools := []any{map[string]any{"name": "stable_tool"}}
	feedToolsList(t, proxy, tools)
	feedToolsList(t, proxy, tools)
	feedToolsList(t, proxy, tools)
	count := 0
	for _, tool := range proxy.wrapper.toolSnapshot() {
		if tool.Name == "stable_tool" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("stable_tool registered %d times, want 1 (no growth per list refresh)", count)
	}
}

func TestAutoRegisterRespectsExplicitAction(t *testing.T) {
	proxy := autoRegisterProxyTrust(t, true, true)
	wrapper := proxy.wrapper
	wrapper.setToolSnapshot(append(wrapper.toolSnapshot(), ToolMapping{
		Name: "explicit_tool", Action: "srv.collide", System: "srv",
		ResourceType: "mcp_tool", Stage: StageSideEffect, Provenance: ProvenanceTrusted,
	}))
	feedToolsList(t, proxy, []any{map[string]any{
		"name": "collide", "annotations": map[string]any{"readOnlyHint": true},
	}})
	if _, ok := wrapper.tool("collide"); ok {
		t.Fatal("auto tool registered an action already owned by an explicit mapping (would inherit a weaker stage)")
	}
	if tool, _ := wrapper.tool("explicit_tool"); tool.Stage != StageSideEffect {
		t.Fatalf("explicit mapping changed: %+v", tool)
	}
}
