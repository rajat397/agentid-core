package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const memoMiniatureYAML = `agent: support-refund-agent
principal: acme-support
environment: production
allow:
  systems: [stripe, zendesk]
  effects: [read, write]
  refund_usd: 500
  monthly_spend_usd: 10000
require_approval:
  - action: refund
    above_usd: 500
    approver: finance-lead
  - effect: production_write
    approver: on-call-platform
deny:
  - delete_production_data
  - export_customer_database
  - grant_admin_access
expires: 2026-12-31
session_scope: ticket-batch
evidence_retention: 7 years
`

// v1MiniatureYAML is the v1 compile fixture. memoMiniatureYAML above stays
// legacy on purpose: it exercises the parser's legacy spellings, not mandate
// semantics.
const v1MiniatureYAML = `schema_version: agentid-mandate/v1
id: mnd_yaml
version: 1
principal:
  kind: human
  issuer: https://accounts.example.com
  subject: acme-support
agent_id: support-refund-agent
environment: production
purpose: YAML v1 compile proof
allow:
  permissions:
    - effect: read
      action: support.ticket.lookup
      system: zendesk
    - effect: write
      action: support.refund
      system: stripe
deny: []
require_approval:
  - system: stripe
    amount_above:
      value: "500"
      currency: USD
    approver_role: finance-lead
stage_ceiling: side_effect
data_classes: []
session_scope: task
approver_registry:
  id: reg1
  version: 1
  digest: sha256:abc
expires_at: 2030-01-01T00:00:00Z
recertify_every: 720h
evidence_retention: 8760h
provenance: authored
trust_source: authored
`

func TestParseMandateYAMLSubset(t *testing.T) {
	m, err := parseMandateYAML([]byte(memoMiniatureYAML))
	if err != nil {
		t.Fatal(err)
	}
	if m.AgentID != "support-refund-agent" {
		t.Fatalf("agent_id = %q", m.AgentID)
	}
	if m.Principal.Subject != "acme-support" {
		t.Fatalf("principal = %+v", m.Principal)
	}
	if len(m.Allow.Systems) != 2 || m.Allow.Systems[0] != "stripe" {
		t.Fatalf("systems = %v", m.Allow.Systems)
	}
	if m.Allow.Caps.MaxAmount == nil || m.Allow.Caps.MaxAmount.Value != "500" {
		t.Fatalf("caps.max_amount = %+v", m.Allow.Caps.MaxAmount)
	}
	if m.Allow.Caps.MonthlySpendUSD != "10000" {
		t.Fatalf("monthly = %q", m.Allow.Caps.MonthlySpendUSD)
	}
	if len(m.RequireApproval) != 2 || m.RequireApproval[0].Approver != "finance-lead" || m.RequireApproval[0].AboveUSD != "500" {
		t.Fatalf("require_approval = %+v", m.RequireApproval)
	}
	if len(m.Deny) != 3 || m.Deny[0].Action != "delete_production_data" {
		t.Fatalf("deny = %v", m.Deny)
	}
	if m.ExpiresAt != "2026-12-31T00:00:00Z" {
		t.Fatalf("expires_at = %q", m.ExpiresAt)
	}
	if m.RetentionYears != 7 {
		t.Fatalf("retention_years = %d", m.RetentionYears)
	}
	if m.SessionScope != "ticket-batch" {
		t.Fatalf("session_scope = %q", m.SessionScope)
	}
}

func TestParseMandateYAMLErrors(t *testing.T) {
	if _, err := parseMandateYAML([]byte("agent:\n\tfoo: bar\n")); err == nil {
		t.Fatal("tab indentation accepted")
	}
	if _, err := parseMandateYAML([]byte("agent: [unclosed\n")); err == nil {
		t.Fatal("unclosed flow sequence accepted")
	}
	if _, err := parseMandateYAML([]byte("")); err == nil {
		t.Fatal("empty document accepted")
	}
}

func yamlCompileTools(t *testing.T, downstreamURL string) string {
	t.Helper()
	tools := []any{
		map[string]any{"name": "lookup_ticket", "action": "support.ticket.lookup", "system": "zendesk",
			"resource_type": "ticket", "resource_id_field": "ticket_id",
			"allowed_args": []string{"ticket_id"}, "stage": "read", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": downstreamURL, "downstream_method": "POST"},
		map[string]any{"name": "refund", "action": "support.refund", "system": "stripe",
			"resource_type": "charge", "resource_id_field": "charge_id",
			"allowed_args": []string{"charge_id", "amount", "currency"}, "stage": "side_effect", "provenance": "trusted",
			"credential_env": "TEST_TOKEN", "downstream_url": "http://127.0.0.1:19999/", "downstream_method": "POST"},
	}
	data, _ := jsonMarshalForTest(t, tools)
	p := filepath.Join(t.TempDir(), "tools.json")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func jsonMarshalForTest(t *testing.T, v any) ([]byte, error) {
	t.Helper()
	return json.Marshal(v)
}

func TestCompileYAMLLoadsAndGates(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("TEST_TOKEN", "test-secret")
	dir := t.TempDir()
	mandatePath := filepath.Join(dir, "mandate.yaml")
	if err := os.WriteFile(mandatePath, []byte(v1MiniatureYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper := compileAndLoad(t, mandatePath, yamlCompileTools(t, downstream.URL), filepath.Join(dir, "out"))
	ctx := context.Background()
	call := func(name string, args map[string]any) map[string]any {
		return wrapper.HandleRPC(ctx, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
	}
	if resp := call("lookup_ticket", map[string]any{"ticket_id": "t-1"}); AsMap(resp["error"]) != nil {
		t.Fatalf("lookup denied: %v", resp["error"])
	}
	if resp := call("refund", map[string]any{"charge_id": "ch_1", "amount": "1500.00", "currency": "USD"}); AsMap(resp["error"]) == nil {
		t.Fatalf("refund over cap/approval not denied: %v", resp)
	}
}

func TestCompileYAMLJSONSameDigest(t *testing.T) {
	mandatePathYAML := filepath.Join(t.TempDir(), "mandate.yaml")
	if err := os.WriteFile(mandatePathYAML, []byte(v1MiniatureYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonMandate := `{"schema_version":"agentid-mandate/v1","id":"mnd_yaml","version":1,` +
		`"principal":{"kind":"human","issuer":"https://accounts.example.com","subject":"acme-support"},"agent_id":"support-refund-agent",` +
		`"environment":"production","purpose":"YAML v1 compile proof",` +
		`"allow":{"permissions":[{"effect":"read","action":"support.ticket.lookup","system":"zendesk"},` +
		`{"effect":"write","action":"support.refund","system":"stripe"}]},` +
		`"deny":[],"require_approval":[{"system":"stripe","amount_above":{"value":"500","currency":"USD"},"approver_role":"finance-lead"}],` +
		`"stage_ceiling":"side_effect","data_classes":[],"session_scope":"task",` +
		`"approver_registry":{"id":"reg1","version":1,"digest":"sha256:abc"},` +
		`"expires_at":"2030-01-01T00:00:00Z","recertify_every":"720h","evidence_retention":"8760h","provenance":"authored","trust_source":"authored"}`
	mandatePathJSON := filepath.Join(t.TempDir(), "mandate.json")
	if err := os.WriteFile(mandatePathJSON, []byte(jsonMandate), 0o644); err != nil {
		t.Fatal(err)
	}
	toolsPath := yamlCompileTools(t, "http://127.0.0.1:19998/")
	outY, outJ := t.TempDir(), t.TempDir()
	compileAndLoad(t, mandatePathYAML, toolsPath, outY)
	compileAndLoad(t, mandatePathJSON, toolsPath, outJ)
	readDigest := func(dir string) string {
		data, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(data, &doc); err != nil {
			t.Fatal(err)
		}
		d, _ := doc["bundle_digest"].(string)
		return d
	}
	if dy, dj := readDigest(outY), readDigest(outJ); dy == "" || dy != dj {
		t.Fatalf("YAML/JSON digest mismatch: %q vs %q", dy, dj)
	}
}

func TestParseMandateYAMLAnchorsAliases(t *testing.T) {
	doc := "agent: support-refund-agent\n" +
		"principal: acme-support\n" +
		"allow:\n" +
		"  systems: [stripe]\n" +
		"require_approval:\n" +
		"  - &route\n" +
		"    action: refund\n" +
		"    above_usd: 500\n" +
		"    approver: finance-lead\n" +
		"  - *route\n" +
		"deny: [export]\n" +
		"expires: 2030-01-01\n" +
		"session_scope: &scope ticket-batch\n"
	m, err := parseMandateYAML([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.RequireApproval) != 2 {
		t.Fatalf("require_approval len=%d", len(m.RequireApproval))
	}
	for i, r := range m.RequireApproval {
		if r.Action != "refund" || r.Approver != "finance-lead" || r.AboveUSD != "500" {
			t.Fatalf("entry %d = %+v", i, r)
		}
	}
	if m.SessionScope != "ticket-batch" {
		t.Fatalf("session_scope=%q", m.SessionScope)
	}
	if _, err := parseMandateYAML([]byte("agent: *missing\n")); err == nil {
		t.Fatal("unknown alias accepted")
	}
}

func TestParseYAMLBlockLiteral(t *testing.T) {
	lines, err := preprocessYAML([]byte("desc: |\n  line1\n  line2\nkeep: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	idx := 0
	node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("top = %T", node)
	}
	if m["desc"] != "line1\nline2\n" {
		t.Fatalf("literal block = %q", m["desc"])
	}
	lines2, _ := preprocessYAML([]byte("desc: |-\n  line1\n  line2\n"))
	idx = 0
	node2, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines2, &idx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := node2.(map[string]any)["desc"]; got != "line1\nline2" {
		t.Fatalf("strip literal = %q", got)
	}
}

func TestParseYAMLBlockFolded(t *testing.T) {
	parse := func(src string) map[string]any {
		t.Helper()
		lines, err := preprocessYAML([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		idx := 0
		node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
		if err != nil {
			t.Fatal(err)
		}
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("top = %T", node)
		}
		return m
	}
	if got := parse("desc: >\n  line one\n  line two\nkeep: 1\n")["desc"]; got != "line one line two\n" {
		t.Fatalf("folded clip = %q", got)
	}
	if got := parse("desc: >-\n  line one\n  line two\n")["desc"]; got != "line one line two" {
		t.Fatalf("folded strip = %q", got)
	}
	if got := parse("desc: >\n  a\n    indented\n  b\n")["desc"]; got != "a\n  indented\nb\n" {
		t.Fatalf("folded more-indented = %q", got)
	}
	anchored := parse("desc: &d >\n  folded\n  text\nother: *d\n")
	if anchored["desc"] != "folded text\n" || anchored["other"] != "folded text\n" {
		t.Fatalf("anchored folded = %q / %q", anchored["desc"], anchored["other"])
	}
	seq := parse("notes:\n  - >\n    folded\n    text\n  - plain\n")
	items, ok := seq["notes"].([]any)
	if !ok || len(items) != 2 || items[0] != "folded text\n" || items[1] != "plain" {
		t.Fatalf("seq folded = %#v", seq["notes"])
	}
	for name, src := range map[string]string{
		"bad indicator": "desc: >x\n  x\n",
	} {
		lines, _ := preprocessYAML([]byte(src))
		idx := 0
		if _, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestParseYAMLBlockScalarAnchoredSequence(t *testing.T) {
	lines, err := preprocessYAML([]byte("notes:\n  - &a >\n    folded\n    text\n  - *a\n  - &b |-\n    literal\n    lines\n  - *b\n"))
	if err != nil {
		t.Fatal(err)
	}
	idx := 0
	node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, ok := node.(map[string]any)
	if !ok {
		t.Fatalf("top = %T", node)
	}
	items, ok := m["notes"].([]any)
	if !ok || len(items) != 4 {
		t.Fatalf("notes = %#v", m["notes"])
	}
	want := []any{"folded text\n", "folded text\n", "literal\nlines", "literal\nlines"}
	for i, w := range want {
		if items[i] != w {
			t.Fatalf("item %d = %q want %q (all: %#v)", i, items[i], w, items)
		}
	}
}

func TestParseYAMLMergeKeys(t *testing.T) {
	parse := func(src string) (map[string]any, error) {
		lines, err := preprocessYAML([]byte(src))
		if err != nil {
			return nil, err
		}
		idx := 0
		node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
		if err != nil {
			return nil, err
		}
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("top = %T", node)
		}
		return m, nil
	}
	// Explicit keys win over merged ones.
	m, err := parse("base: &b\n  max: 500\n  systems: [stripe]\nallow:\n  <<: *b\n  max: 1000\n")
	if err != nil {
		t.Fatal(err)
	}
	allow := AsMap(m["allow"])
	if allow["max"] != "1000" {
		t.Fatalf("explicit key must win: %v", allow["max"])
	}
	if systems, _ := allow["systems"].([]any); len(systems) != 1 || systems[0] != "stripe" {
		t.Fatalf("merged systems = %v", allow["systems"])
	}
	if _, present := allow["<<"]; present {
		t.Fatal("merge key leaked into the result")
	}
	// Merge sequence: earlier entries take precedence.
	m, err = parse("a: &a {k: from-a}\nb: &b {k: from-b, other: b}\nmerged:\n  <<: [*a, *b]\n")
	if err != nil {
		t.Fatal(err)
	}
	merged := AsMap(m["merged"])
	if merged["k"] != "from-a" || merged["other"] != "b" {
		t.Fatalf("merge precedence = %v", merged)
	}
	// Non-map merge target fails loudly.
	if _, err := parse("scalar: &s hello\nmerged:\n  <<: *s\n"); err == nil {
		t.Fatal("scalar merge accepted")
	}
	// Unresolved merge (no alias) fails loudly, never silently drops keys.
	if _, err := parse("merged:\n  <<: not-an-alias\n"); err == nil {
		t.Fatal("bare merge value accepted")
	}
}

func TestParseYAMLDocumentMarkersAndIndentIndicator(t *testing.T) {
	// A single document with explicit start/end markers parses.
	m, err := parseMandateYAML([]byte("---\nagent: doc-agent\nprincipal: acme\nallow:\n  systems: [stripe]\nexpires: 2026-12-31\n...\n"))
	if err != nil {
		t.Fatalf("document markers rejected: %v", err)
	}
	if m.AgentID != "doc-agent" {
		t.Fatalf("agent = %q", m.AgentID)
	}
	// Two documents are refused loudly, not silently truncated.
	if _, err := parseMandateYAML([]byte("---\nagent: a\n---\nagent: b\n")); err == nil || !strings.Contains(err.Error(), "multi-document") {
		t.Fatalf("multi-document error = %v", err)
	}
	// Explicit indentation indicators: |2 means content starts 2 columns
	// right of the parent; deeper lines keep their extra spaces.
	parse := func(src string) map[string]any {
		t.Helper()
		lines, err := preprocessYAML([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		idx := 0
		node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
		if err != nil {
			t.Fatal(err)
		}
		return node.(map[string]any)
	}
	got := parse("desc: |2\n    indented\n  base\n")
	if got["desc"] != "  indented\nbase\n" {
		t.Fatalf("|2 = %q", got["desc"])
	}
	got = parse("desc: >2-\n  folded\n  text\n")
	if got["desc"] != "folded text" {
		t.Fatalf(">2- = %q", got["desc"])
	}
	// Indicator 0 is invalid.
	if _, err := parseMandateYAML([]byte("x: |0\n  y\n")); err == nil {
		t.Fatal("|0 accepted")
	}
}

func TestParseYAMLDocumentEndTerminates(t *testing.T) {
	if _, err := parseMandateYAML([]byte("agent: a\n...\ndeny: [x]\n")); err == nil {
		t.Fatal("content after the document-end marker was merged into the document")
	}
	if _, err := parseMandateYAML([]byte("agent: a\n...\n")); err != nil {
		t.Fatalf("trailing document-end marker rejected: %v", err)
	}
}

func TestParseYAMLDuplicateMergeRejected(t *testing.T) {
	src := "base: &b {k: v}\nmerged:\n  <<: *b\n  <<: *b\n"
	lines, err := preprocessYAML([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	idx := 0
	if _, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0); err == nil {
		t.Fatal("duplicate merge key accepted")
	}
}

func TestParseYAMLExplicitIndentRejectsUnderIndentedContent(t *testing.T) {
	// |4 declares content at column 4; a column-2 line is under-indented.
	if _, err := parseMandateYAML([]byte("desc: |4\n  two\n    four\n")); err == nil {
		t.Fatal("under-indented content accepted for an explicit indicator")
	}
}

func TestParseYAMLFlowStyleMergeRejected(t *testing.T) {
	if _, err := parseMandateYAML([]byte("base: &b {k: v}\nmerged: {<<: *b}\n")); err == nil {
		t.Fatal("flow-style merge silently accepted")
	}
}

func TestParseYAMLBlockScalarChompingAndBlankLines(t *testing.T) {
	parse := func(src string) map[string]any {
		t.Helper()
		lines, err := preprocessYAML([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		idx := 0
		node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
		if err != nil {
			t.Fatal(err)
		}
		return node.(map[string]any)
	}
	// Interior blank lines are content in literal blocks.
	if got := parse("desc: |\n  a\n\n  b\n")["desc"]; got != "a\n\nb\n" {
		t.Fatalf("literal interior blank = %q", got)
	}
	// Keep chomping preserves every trailing line break.
	if got := parse("desc: |+\n  x\n\n\nnext: 1\n")["desc"]; got != "x\n\n\n" {
		t.Fatalf("literal keep = %q", got)
	}
	// Clip (default) trims trailing blanks to one break.
	if got := parse("desc: |\n  x\n\n\nnext: 1\n")["desc"]; got != "x\n" {
		t.Fatalf("literal clip = %q", got)
	}
	// Folded: a blank line becomes a newline, not a fold.
	if got := parse("desc: >\n  a\n\n  b\n")["desc"]; got != "a\nb\n" {
		t.Fatalf("folded blank = %q", got)
	}
	// Folded keep.
	if got := parse("desc: >+\n  a\n  b\n\n")["desc"]; got != "a b\n\n" {
		t.Fatalf("folded keep = %q", got)
	}
	// Duplicate chomping indicators error.
	if _, err := parseMandateYAML([]byte("x: |+-\n  y\n")); err == nil {
		t.Fatal("duplicate chomping accepted")
	}
}

func TestParseYAMLBlockScalarLeadingBlanks(t *testing.T) {
	parse := func(src string) map[string]any {
		t.Helper()
		lines, err := preprocessYAML([]byte(src))
		if err != nil {
			t.Fatal(err)
		}
		idx := 0
		node, err := (&yamlParser{anchors: map[string]any{}}).parseBlock(lines, &idx, 0)
		if err != nil {
			t.Fatal(err)
		}
		return node.(map[string]any)
	}
	if got := parse("desc: |\n\n  a\n")["desc"]; got != "\na\n" {
		t.Fatalf("literal leading blank = %q", got)
	}
	if got := parse("desc: |+\n\nnext: 1\n")["desc"]; got != "\n" {
		t.Fatalf("blank-only keep = %q", got)
	}
	if got := parse("desc: >\n\n  a\n")["desc"]; got != "\na\n" {
		t.Fatalf("folded leading blank = %q", got)
	}
	// Nested in a sequence-item map: blank lines are still preserved.
	if got := parse("notes:\n  - desc: |+\n      x\n\n      y\n")["notes"].([]any)[0].(map[string]any)["desc"]; got != "x\n\ny\n" {
		t.Fatalf("nested seq-item block = %q", got)
	}
}
