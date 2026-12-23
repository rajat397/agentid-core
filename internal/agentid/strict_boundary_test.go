package agentid

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This file is P3-R07 at the real trust boundaries: every parser that reads an
// agent-supplied document (mandate, envelope, delegation, receipt, hook input,
// config) rejects a duplicate object key instead of keeping the last one.

// duplicateTopLevelKey inserts a second value for key at the top level of a
// compact JSON object, so the document stays syntactically valid and only a
// duplicate-rejecting parser can refuse it.
func duplicateTopLevelKey(t *testing.T, document map[string]any, key, secondValue string) []byte {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	needle := fmt.Sprintf("%q:", key)
	index := strings.Index(string(raw), needle)
	if index < 0 {
		t.Fatalf("key %q not found in %s", key, raw)
	}
	insert := fmt.Sprintf(`%q:%s,`, key, secondValue)
	text := string(raw[:index]) + insert + string(raw[index:])
	return []byte(text)
}

// TestMandateParserRejectsDuplicateKeys: the mandate file, plain or inside a
// signed envelope, refuses a repeated key with PR-E002 - never last-wins.
func TestMandateParserRejectsDuplicateKeys(t *testing.T) {
	document := v1Mandate(nil)
	duplicated := duplicateTopLevelKey(t, document, "agent_id", `"shadow-agent"`)

	if _, _, err := readMandateFile("mandate.json", duplicated); err == nil {
		t.Fatal("mandate with a duplicate agent_id accepted")
	} else if !strings.Contains(err.Error(), "PR-E002") {
		t.Fatalf("mandate error %q does not name PR-E002", err)
	}

	envelope := []byte(fmt.Sprintf(`{"mandate":%s,"signatures":[]}`, duplicated))
	if _, _, err := readMandateFile("mandate.json", envelope); err == nil {
		t.Fatal("signed envelope with a duplicate key inside the mandate accepted")
	} else if !strings.Contains(err.Error(), "PR-E002") {
		t.Fatalf("envelope error %q does not name PR-E002", err)
	}

	// Positive control: the same document without the duplicate parses.
	clean, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := readMandateFile("mandate.json", clean); err != nil {
		t.Fatalf("clean mandate refused: %v", err)
	}
}

// TestHookInputParserRejectsDuplicateKeys: the hook event (an envelope source)
// refuses a repeated tool_name; a last-wins parser would silently run the
// second tool.
func TestHookInputParserRejectsDuplicateKeys(t *testing.T) {
	document := `{"hook_event_name":"PreToolUse","tool_name":"read_file","tool_name":"delete_file","tool_input":{}}`
	if event, err := parseClaudeHookEvent([]byte(document)); err == nil {
		t.Fatalf("duplicate tool_name accepted as %v", event["tool_name"])
	}
	clean := `{"hook_event_name":"PreToolUse","tool_name":"read_file","tool_input":{}}`
	if _, err := parseClaudeHookEvent([]byte(clean)); err != nil {
		t.Fatalf("clean hook input refused: %v", err)
	}
}

// TestReceiptEvidenceParserRejectsDuplicateKeys: an evidence bundle carrying a
// receipt with a repeated key is refused at the file boundary.
func TestReceiptEvidenceParserRejectsDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.json")
	document := `{"version":"agentid-evidence/v1","created_at":"2026-12-24T00:00:00Z",` +
		`"receipts":[{"id":"rcp_a","id":"rcp_b"}],"delegations":[],"anchors":[],` +
		`"status_tokens":[],"signer_keys":{},"manifest":{}}`
	if err := os.WriteFile(path, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	ok, problems := VerifyEvidenceBundleFile(path)
	if ok {
		t.Fatal("bundle with a duplicate receipt key verified")
	}
	joined := strings.Join(problems, "; ")
	if !strings.Contains(joined, "PR-E002") {
		t.Fatalf("problems %q do not name PR-E002", joined)
	}
}

// TestConfigParserRejectsDuplicateKeys: mcp.json refuses a repeated key.
func TestConfigParserRejectsDuplicateKeys(t *testing.T) {
	path := configCheckFixture(t, nil)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	duplicated := strings.Replace(string(data), `"mode":"enforce"`,
		`"mode":"shadow","mode":"enforce"`, 1)
	if duplicated == string(data) {
		t.Fatalf("mode key not found in %s", data)
	}
	if err := os.WriteFile(path, []byte(duplicated), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckMCPConfigFile(path); err == nil {
		t.Fatal("config with a duplicate mode accepted")
	} else if !strings.Contains(err.Error(), "PR-E002") {
		t.Fatalf("config error %q does not name PR-E002", err)
	}
}

// TestShadowReportRejectsDuplicateKeys: the promotion evidence document is a
// trust input for an irreversible step, so it refuses a repeated key too.
func TestShadowReportRejectsDuplicateKeys(t *testing.T) {
	document := `{"schema_version":1,"stage":"read","window":{"from":"2026-12-01T00:00:00Z","to":"2026-12-02T00:00:00Z"},` +
		`"receipts":1,"artifact_diff":{"a":"b"},"verdict_delta":{"matched":0,"would_deny":0,"would_allow":0},` +
		`"stage":"side_effect"}`
	if _, err := parseShadowReport([]byte(document)); err == nil {
		t.Fatal("shadow report with a duplicate stage accepted")
	} else if !strings.Contains(err.Error(), "PR-E002") {
		t.Fatalf("shadow report error %q does not name PR-E002", err)
	}
}

// TestYAMLFlowMappingRejectsDuplicateKeys: the YAML subset parser is a mandate
// boundary too; a flow mapping entry repeated is refused, like block mappings.
func TestYAMLFlowMappingRejectsDuplicateKeys(t *testing.T) {
	document := "schema_version: agentid-mandate/v1\nprincipal: {kind: human, kind: org, subject: usr}\n"
	if _, err := parseMandateYAML([]byte(document)); err == nil {
		t.Fatal("flow mapping with a duplicate key accepted")
	} else if !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("YAML error %q does not name the duplicate", err)
	}
	clean := "schema_version: agentid-mandate/v1\nprincipal: {kind: human, subject: usr}\n"
	if _, err := parseMandateYAML([]byte(clean)); err != nil {
		t.Fatalf("clean YAML refused: %v", err)
	}
}

// TestPredicatePeriodSecondsMustBeExactInt is P3-R07 for a declared int field:
// an exponent or fractional spelling is refused, never truncated to 0 or 1.
func TestPredicatePeriodSecondsMustBeExactInt(t *testing.T) {
	for _, spelling := range []any{json.Number("1.5"), json.Number("1e3"), 1.5} {
		constraints := map[string]any{"predicates": []any{map[string]any{
			"type": "sum_max", "max": "10", "period_seconds": spelling,
		}}}
		if _, _, err := Normalize(constraints); err == nil {
			t.Errorf("period_seconds %v accepted", spelling)
		}
	}
	constraints := map[string]any{"predicates": []any{map[string]any{
		"type": "sum_max", "max": "10", "period_seconds": json.Number("60"),
	}}}
	if _, atoms, err := Normalize(constraints); err != nil || atoms[0].PeriodSeconds != 60 {
		t.Fatalf("exact period_seconds refused or misread: atoms=%+v err=%v", atoms, err)
	}
}
