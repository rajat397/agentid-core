package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
)

// Characterisation test: a full v1 mandate compiles end to end and the exact
// grant tuples, deny clause and scoped approval land in the delegation.
func TestV1MandateCompilesExactGrantsEndToEnd(t *testing.T) {
	dir := t.TempDir()
	tools := []any{
		map[string]any{"name": "lookup_ticket", "action": "support.ticket.lookup", "system": "zendesk",
			"resource_type": "ticket", "resource_id_field": "ticket_id", "allowed_args": []string{"ticket_id"},
			"stage": "read", "provenance": "trusted", "credential_env": "TEST_TOKEN",
			"downstream_url": "http://127.0.0.1:19998/", "downstream_method": "POST"},
		map[string]any{"name": "purchase_ads", "action": "ad.credit.purchase", "system": "meta-ads",
			"resource_type": "ad_credit_account", "resource_id_field": "account", "allowed_args": []string{"account", "amount", "currency"},
			"stage": "side_effect", "provenance": "trusted", "credential_env": "TEST_TOKEN",
			"downstream_url": "http://127.0.0.1:19999/", "downstream_method": "POST", "budget_key": "support-refund-agent/ads-budget"},
		map[string]any{"name": "export_customers", "action": "support.export_customers", "system": "zendesk",
			"resource_type": "ticket", "resource_id_field": "ticket_id", "allowed_args": []string{"ticket_id"},
			"stage": "read", "provenance": "trusted", "credential_env": "TEST_TOKEN",
			"downstream_url": "http://127.0.0.1:19998/", "downstream_method": "POST"},
	}
	mandate := map[string]any{
		"schema_version": "agentid-mandate/v1",
		"id":             "mnd_e2e",
		"version":        1,
		"principal":      map[string]any{"kind": "human", "issuer": "https://accounts.example.com", "subject": "acme-support"},
		"agent_id":       "support-refund-agent",
		"environment":    "production",
		"purpose":        "handle support refunds within bounds",
		"allow": map[string]any{
			"permissions": []any{
				map[string]any{"effect": "read", "action": "support.ticket.lookup", "system": "zendesk"},
				map[string]any{"effect": "spend", "action": "ad.credit.purchase", "system": "meta-ads"},
			},
			"caps": []any{map[string]any{"key": "support-refund-agent/ads-budget", "amount": 50000, "unit": "USD"}},
		},
		"deny":               []any{map[string]any{"action": "support.export_customers", "system": "zendesk"}},
		"require_approval":   []any{map[string]any{"system": "meta-ads", "amount_above": map[string]any{"value": "500.00", "currency": "USD"}, "approver_role": "finance-lead", "dual": true}},
		"stage_ceiling":      "side_effect",
		"data_classes":       []any{},
		"session_scope":      "task",
		"approver_registry":  map[string]any{"id": "reg1", "version": 1, "digest": "sha256:abc"},
		"expires_at":         "2030-01-01T00:00:00Z",
		"recertify_every":    "720h",
		"evidence_retention": "8760h",
		"provenance":         "authored",
		"trust_source":       "authored",
	}
	writeJSON := func(name string, v any) string {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mandatePath, toolsPath := writeJSON("mandate.json", mandate), writeJSON("tools.json", tools)
	out := filepath.Join(dir, "out")
	t.Setenv("TEST_TOKEN", "test-secret")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}

	raw, err := os.ReadFile(filepath.Join(out, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var delegation map[string]any
	line := raw
	for i, b := range raw {
		if b == '\n' {
			line = raw[:i]
			break
		}
	}
	if err := json.Unmarshal(line, &delegation); err != nil {
		t.Fatal(err)
	}
	constraints := delegation["constraints"].(map[string]any)

	var got []string
	for _, p := range constraints["permissions"].([]any) {
		pm := p.(map[string]any)
		got = append(got, pm["action"].(string)+"|"+pm["system"].(string))
	}
	sort.Strings(got)
	want := []string{"ad.credit.purchase|meta-ads", "support.ticket.lookup|zendesk"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("permissions = %v, want %v (the denied export must be absent)", got, want)
	}

	var types []string
	for _, p := range constraints["predicates"].([]any) {
		pm := p.(map[string]any)
		types = append(types, pm["type"].(string))
		actions := pm["actions"].([]any)
		if len(actions) != 1 || actions[0] != "ad.credit.purchase" {
			t.Fatalf("%s actions = %v, want [ad.credit.purchase]", pm["type"], actions)
		}
	}
	sort.Strings(types)
	if !reflect.DeepEqual(types, []string{"cosign_above", "sum_max"}) {
		t.Fatalf("predicate types = %v, want [cosign_above sum_max]", types)
	}

	readBundle := func(dir string) map[string]any {
		raw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		var b map[string]any
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	b1 := readBundle(out)
	reg, ok := b1["approver_registry"].(map[string]any)
	if !ok || reg["digest"] != "sha256:abc" {
		t.Fatalf("bundle approver_registry = %v, want the pinned digest sha256:abc", b1["approver_registry"])
	}
	mandate2 := map[string]any{}
	for k, v := range mandate {
		mandate2[k] = v
	}
	mandate2["approver_registry"] = map[string]any{"id": "reg1", "version": 1, "digest": "sha256:def"}
	mandate2Path := writeJSON("mandate2.json", mandate2)
	out2 := filepath.Join(dir, "out2")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandate2Path, "--tools", toolsPath, "--out", out2); code != 0 {
		t.Fatalf("second compile exit %d stderr=%s", code, errOut)
	}
	if readBundle(out)["bundle_digest"] == readBundle(out2)["bundle_digest"] {
		t.Fatal("a changed approver registry digest did not change the bundle digest; the registry is not pinned")
	}
	if readBundle(out)["issued_at"] == nil {
		t.Fatal("bundle.json has no issued_at")
	}
	cfgRaw, err := os.ReadFile(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(cfgRaw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg["bundle_issued_at"] == nil || cfg["bundle_ttl"] != DefaultBundleTTL.String() {
		t.Fatalf("mcp.json freshness = %v / %v, want an issued_at and %s", cfg["bundle_issued_at"], cfg["bundle_ttl"], DefaultBundleTTL)
	}
}
