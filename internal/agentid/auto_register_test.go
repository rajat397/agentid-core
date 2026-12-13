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
	wrapper := hookTestWrapper(t, false)
	wrapper.config.AutoRegisterTools = enabled
	wrapper.config.AutoRegisterSystem = "srv"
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
	proxy := autoRegisterProxy(t, true)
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
