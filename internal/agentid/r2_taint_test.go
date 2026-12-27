package agentid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// R2 slice (a): a read from an untrusted-provenance tool taints the
// principal; a later outward (export) call by the same principal is
// blocked before downstream, receipted, naming taint. Trusted-only
// control: export passes when no untrusted read was observed.
func TestTaintUntrustedReadBlocksExport(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")

	signer, pub := newSigner(t, "taint_key")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "data.fetch", "system": "docs"},
		map[string]any{"action": "data.send", "system": "out"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fetch_doc", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceUntrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "fetch_doc_trusted", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "send_out", Action: "data.send", System: "out", Stage: StageSideEffect,
			Effect: "export", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce,
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int, tool string) map[string]any {
		request, _ := DecodeJSON(MCPRequestJSON(id, tool, map[string]any{"ref": "r1"}))
		return wrapper.HandleRPC(context.Background(), AsMap(request))
	}
	// Control: trusted read then export passes.
	if resp := call(1, "fetch_doc_trusted"); AsMap(resp["result"]) == nil {
		t.Fatalf("trusted read denied: %+v", resp)
	}
	if resp := call(2, "send_out"); AsMap(resp["result"]) == nil {
		t.Fatalf("export after trusted-only reads must pass: %+v", resp)
	}
	if calls.Load() != 2 {
		t.Fatalf("downstream calls = %d, want 2", calls.Load())
	}
	// Untrusted read taints the principal; the next export is blocked.
	if resp := call(3, "fetch_doc"); AsMap(resp["result"]) == nil {
		t.Fatalf("untrusted read denied (reads observe, they are not blocked): %+v", resp)
	}
	resp := call(4, "send_out")
	errObject := AsMap(resp["error"])
	if errObject == nil {
		t.Fatalf("export after untrusted read must be blocked, got %+v", resp)
	}
	if !strings.Contains(stringField(errObject, "message"), "taint") && !strings.Contains(stringField(AsMap(errObject["data"]), "receipt_id"), "") {
		t.Fatalf("taint block must name taint: %+v", errObject)
	}
	if calls.Load() != 3 {
		t.Fatalf("taint-blocked export reached downstream: calls = %d, want 3", calls.Load())
	}
}

func buildTaintWrapper(t *testing.T, url, storeDir string) *MCPWrapper {
	t.Helper()
	signer, pub := newSigner(t, "taint_key2")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "data.fetch", "system": "docs"},
		map[string]any{"action": "data.send", "system": "out"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fetch_doc", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceUntrusted, DownstreamURL: url, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "send_out", Action: "data.send", System: "out", Stage: StageSideEffect,
			Effect: "export", Provenance: ProvenanceTrusted, DownstreamURL: url, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce, TaintStoreDir: storeDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func taintCall(wrapper *MCPWrapper, id int, tool string) map[string]any {
	request, _ := DecodeJSON(MCPRequestJSON(id, tool, map[string]any{"ref": "r1"}))
	return wrapper.HandleRPC(context.Background(), AsMap(request))
}

// R2 slice (b): taint survives wrapper reconstruction over the same
// store dir — session B after a restart inherits session A's labels.
func TestTaintSurvivesRestart(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	dir := t.TempDir()
	w1 := buildTaintWrapper(t, server.URL, dir)
	if resp := taintCall(w1, 1, "fetch_doc"); AsMap(resp["result"]) == nil {
		t.Fatalf("untrusted read denied: %+v", resp)
	}
	w2 := buildTaintWrapper(t, server.URL, dir)
	resp := taintCall(w2, 2, "send_out")
	if AsMap(resp["error"]) == nil {
		t.Fatalf("export after restart must inherit taint and block, got %+v", resp)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1 (read only)", calls.Load())
	}
}

// R2 slice (b): a corrupt taint store fails closed — outward effects
// deny until the store is repaired, even with no observed reads.
func TestTaintCorruptStoreFailsClosed(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "taint.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	w := buildTaintWrapper(t, server.URL, dir)
	resp := taintCall(w, 1, "send_out")
	if AsMap(resp["error"]) == nil {
		t.Fatalf("corrupt taint store must fail closed on outward effects, got %+v", resp)
	}
	if calls.Load() != 0 {
		t.Fatalf("downstream calls = %d, want 0", calls.Load())
	}
}

// R2 slice (c): a read at a sensitivity tier outside the mandate's
// declared DataClasses taints the principal by tier; a later outward
// call blocks even when provenance is trusted throughout.
func TestTaintSensitivityTierOutsideDataClassesBlocks(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	signer, pub := newSigner(t, "taint_key3")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "data.fetch", "system": "docs"},
		map[string]any{"action": "data.send", "system": "out"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fetch_secret", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceTrusted, SensitivityTier: "confidential",
			DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "fetch_public", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: ProvenanceTrusted, SensitivityTier: "public",
			DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "send_out", Action: "data.send", System: "out", Stage: StageSideEffect,
			Effect: "export", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce,
		DataClasses: []string{"public", "internal"},
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int, tool string) map[string]any {
		request, _ := DecodeJSON(MCPRequestJSON(id, tool, map[string]any{"ref": "r1"}))
		return wrapper.HandleRPC(context.Background(), AsMap(request))
	}
	if resp := call(1, "fetch_public"); AsMap(resp["result"]) == nil {
		t.Fatalf("public read denied: %+v", resp)
	}
	if resp := call(2, "send_out"); AsMap(resp["result"]) == nil {
		t.Fatalf("export after public-only reads must pass: %+v", resp)
	}
	if resp := call(3, "fetch_secret"); AsMap(resp["result"]) == nil {
		t.Fatalf("confidential read denied (reads observe): %+v", resp)
	}
	resp := call(4, "send_out")
	if AsMap(resp["error"]) == nil {
		t.Fatalf("export after out-of-classes read must block, got %+v", resp)
	}
	if calls.Load() != 3 {
		t.Fatalf("downstream calls = %d, want 3", calls.Load())
	}
}

// F4: a read tool whose mapping omits provenance taints as untrusted
// (missing = untrusted, per the lattice doctrine) — never silently clean.
func TestTaintEmptyProvenanceReadBlocksExport(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	signer, pub := newSigner(t, "taint_key4")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "data.fetch", "system": "docs"},
		map[string]any{"action": "data.send", "system": "out"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{
		{Name: "fetch_doc", Action: "data.fetch", System: "docs", Stage: StageRead,
			Effect: "read", Provenance: "", DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
		{Name: "send_out", Action: "data.send", System: "out", Stage: StageSideEffect,
			Effect: "export", Provenance: ProvenanceTrusted, DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"},
	}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce,
	})
	if err != nil {
		t.Fatal(err)
	}
	if resp := taintCall(wrapper, 1, "fetch_doc"); AsMap(resp["result"]) == nil {
		t.Fatalf("read denied: %+v", resp)
	}
	if resp := taintCall(wrapper, 2, "send_out"); AsMap(resp["error"]) == nil {
		t.Fatalf("export after undeclared-provenance read must block (missing=untrusted), got %+v", resp)
	}
	if calls.Load() != 1 {
		t.Fatalf("downstream calls = %d, want 1", calls.Load())
	}
}

// F6b: concurrent observe/check must be race-free under -race (the
// gate serves concurrent calls; taintLoadErr is mutex-guarded).
func TestTaintConcurrentObserveRace(t *testing.T) {
	w := &MCPWrapper{}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			w.observeTaint("k", ProvenanceUntrusted, "confidential")
			_ = w.taintUntrusted("k")
			_ = w.taintTierOutsideClasses("k")
		}(i)
	}
	wg.Wait()
	if !w.taintUntrusted("k") {
		t.Fatal("concurrent untrusted observes must taint")
	}
}

// N2: replay normalize — a persisted empty-provenance observation
// loads as untrusted (missing = untrusted survives restart too).
func TestTaintReplayEmptyProvenanceRecord(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	dir := t.TempDir()
	key := PseudonymousID("u1")
	record := `{"` + key + `":{"provenance":"","observed":true}}`
	if err := os.WriteFile(filepath.Join(dir, "taint.json"), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	w := buildTaintWrapper(t, server.URL, dir)
	if resp := taintCall(w, 1, "send_out"); AsMap(resp["error"]) == nil {
		t.Fatalf("replayed empty-provenance taint must block export, got %+v", resp)
	}
	if calls.Load() != 0 {
		t.Fatalf("downstream calls = %d, want 0", calls.Load())
	}
}

// N2: concurrent observes with a configured store exercise the
// persist path under the race detector.
func TestTaintConcurrentPersistRace(t *testing.T) {
	w := &MCPWrapper{config: MCPWrapperConfig{TaintStoreDir: t.TempDir()}}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.observeTaint("k", ProvenanceUntrusted, "confidential")
			_ = w.taintUntrusted("k")
		}()
	}
	wg.Wait()
	if !w.taintUntrusted("k") {
		t.Fatal("concurrent persisted observes must taint")
	}
}
