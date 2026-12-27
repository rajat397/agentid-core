package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R4 slice (b): a pack digest stamped at compile lands in mcp.json and
// on every receipt decision, so "which authority was in force" is
// answerable from evidence.
func TestPackDigestFlowsToReceipt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, server.URL)
	out := t.TempDir()
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, _, err := CompileMandateWithOptions(mandatePath, toolsPath, out, CompileOptions{PackDigest: digest}); err != nil {
		t.Fatalf("compile with pack digest: %v", err)
	}
	mcpJSON, err := os.ReadFile(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mcpJSON), `"pack_digest": "`+digest+`"`) {
		t.Fatalf("mcp.json missing pack_digest stamp:\n%s", mcpJSON)
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	request, _ := DecodeJSON(MCPRequestJSON(1, "purchase_ads", map[string]any{
		"account": "acct_1", "amount": 1, "currency": "USD",
	}))
	resp := wrapper.HandleRPC(context.Background(), AsMap(request))
	if AsMap(resp["result"]) == nil && AsMap(resp["error"]) == nil {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if len(wrapper.ledger.Receipts) == 0 {
		t.Fatal("no receipt minted")
	}
	found := false
	for _, r := range wrapper.ledger.Receipts {
		if stringField(r.Decision, "pack_digest") == digest {
			found = true
		}
	}
	if !found {
		t.Fatalf("no receipt carries pack_digest %s: %+v", digest, wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1].Decision)
	}
	// Denial-append path (unknown tool) also carries the stamp.
	before := len(wrapper.ledger.Receipts)
	denialReq, _ := DecodeJSON(MCPRequestJSON(2, "no_such_tool", map[string]any{}))
	_ = wrapper.HandleRPC(context.Background(), AsMap(denialReq))
	if len(wrapper.ledger.Receipts) <= before {
		t.Fatal("unknown-tool denial minted no receipt")
	}
	last := wrapper.ledger.Receipts[len(wrapper.ledger.Receipts)-1]
	if stringField(last.Decision, "pack_digest") != digest {
		t.Fatalf("denial-path receipt missing pack_digest: %v", last.Decision)
	}
	// Invalid digest shapes refuse at compile instead of stamping junk.
	if _, _, err := CompileMandateWithOptions(mandatePath, toolsPath, t.TempDir(), CompileOptions{PackDigest: "not-a-digest"}); err == nil {
		t.Fatal("malformed pack digest must refuse compile")
	}
}
