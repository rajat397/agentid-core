package agentid

import (
	"encoding/json"
	"strings"
	"testing"
)

func validV1Mandate() map[string]any {
	return map[string]any{
		"schema_version":   "agentid-mandate/v1",
		"id":               "mnd_test",
		"version":          1,
		"principal":        map[string]any{"kind": "human", "issuer": "https://accounts.example.com", "subject": "oidc|acme|usr_1"},
		"agent_id":         "support-agent",
		"environment":      "production",
		"purpose":          "refund support tickets",
		"allow":            map[string]any{"permissions": []any{map[string]any{"effect": "write", "action": "refund", "system": "zendesk"}}},
		"deny":             []any{},
		"require_approval": []any{},
		"stage_ceiling":    "side_effect",
		"data_classes":     []any{},
		"session_scope":    "task",
		"approver_registry": map[string]any{
			"id": "reg1", "version": 1, "digest": "sha256:abc",
		},
		"expires_at":         "2030-01-01T00:00:00Z",
		"recertify_every":    "720h",
		"evidence_retention": "8760h",
		"provenance":         "authored",
		"trust_source":       "authored",
	}
}

// v1Mandate is the one shared fixture builder: a complete valid v1 mandate
// with optional top-level overrides (a nil value deletes the key). Tests never
// copy the 15+ required fields by hand.
func v1Mandate(overrides map[string]any) map[string]any {
	m := validV1Mandate()
	for k, v := range overrides {
		if v == nil {
			delete(m, k)
			continue
		}
		m[k] = v
	}
	return m
}

// v1MandateStruct parses v1Mandate into the Mandate type for tests that
// exercise validateMandate or mandateConstraints directly.
func v1MandateStruct(t *testing.T, overrides map[string]any) *Mandate {
	t.Helper()
	raw, err := json.Marshal(v1Mandate(overrides))
	if err != nil {
		t.Fatal(err)
	}
	var m Mandate
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

// v1Err parses and validates a v1 mandate map, returning the first error.
func v1Err(t *testing.T, m map[string]any) error {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	mandate, _, err := readMandateFile("mandate.json", raw)
	if err != nil {
		return err
	}
	return validateMandate(&mandate)
}

func TestMandateV1AcceptsCompleteMandate(t *testing.T) {
	if err := v1Err(t, validV1Mandate()); err != nil {
		t.Fatalf("valid v1 mandate rejected: %v", err)
	}
}

// TestMandateV1RequiresEveryField keeps the policy-required set and moves the
// trust fields to the installability requirement (P1-U): approver_registry and
// trust_source are no longer policy-required, but an installable mandate still
// needs them.
func TestMandateV1RequiresEveryField(t *testing.T) {
	required := []string{
		"id", "version", "principal", "agent_id", "environment", "purpose",
		"allow", "deny", "require_approval", "data_classes", "session_scope",
		"stage_ceiling", "expires_at", "recertify_every", "evidence_retention",
		"provenance",
	}
	for _, key := range required {
		m := validV1Mandate()
		delete(m, key)
		if err := v1Err(t, m); err == nil {
			t.Errorf("v1 mandate without %q accepted, want error", key)
		}
	}
	for _, key := range []string{"approver_registry", "trust_source"} {
		m := validV1Mandate()
		delete(m, key)
		if err := v1Err(t, m); err != nil {
			t.Errorf("policy without %q rejected: %v", key, err)
		}
		if err := v1TrustErr(t, m, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), "not installable") {
			t.Errorf("installable mandate without %q: err = %v, want a not-installable error", key, err)
		}
	}
}

// TestMandateV1Durations: recertify_every is a Go duration that must be
// positive, evidence_retention one that must be non-negative (P1 §3, P1-R01).
func TestMandateV1Durations(t *testing.T) {
	for name, overrides := range map[string]map[string]any{
		"recertify 720h":     {"recertify_every": "720h"},
		"retention zero":     {"evidence_retention": "0s"},
		"retention positive": {"evidence_retention": "8760h"},
		"recertify hour-and": {"recertify_every": "1h30m"},
	} {
		if err := v1Err(t, v1Mandate(overrides)); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
	for name, overrides := range map[string]map[string]any{
		"recertify zero":           {"recertify_every": "0s"},
		"recertify negative":       {"recertify_every": "-1h"},
		"recertify not a duration": {"recertify_every": "not-a-duration"},
		"retention negative":       {"evidence_retention": "-1h"},
		"retention not a duration": {"evidence_retention": "not-a-duration"},
	} {
		if err := v1Err(t, v1Mandate(overrides)); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
}

// TestMandateV1DataClasses: data_classes may be empty, but each entry is a
// non-empty, unique class name. The deployment class registry does not exist
// yet, so membership in it cannot be checked (P1-R01).
func TestMandateV1DataClasses(t *testing.T) {
	for name, classes := range map[string][]any{
		"empty list":    {},
		"distinct pair": {"pii", "financial"},
	} {
		if err := v1Err(t, v1Mandate(map[string]any{"data_classes": classes})); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
	for name, classes := range map[string][]any{
		"duplicate":  {"pii", "pii"},
		"empty name": {"pii", ""},
		"blank name": {"  "},
	} {
		if err := v1Err(t, v1Mandate(map[string]any{"data_classes": classes})); err == nil {
			t.Errorf("%s: accepted, want error", name)
		}
	}
}

func TestMandateV1StrictRejectsUnknownFieldAndVersion(t *testing.T) {
	m := validV1Mandate()
	m["allow_all"] = true
	if err := v1Err(t, m); err == nil {
		t.Error("v1 mandate with unknown field allow_all accepted, want error")
	}
	m = validV1Mandate()
	m["schema_version"] = "agentid-mandate/v2"
	if err := v1Err(t, m); err == nil {
		t.Error("v2 schema_version accepted, want error")
	}
}

func TestMandateV1VersionChain(t *testing.T) {
	m := validV1Mandate()
	m["version"] = 2
	if err := v1Err(t, m); err == nil {
		t.Error("version 2 without prev_version_hash accepted, want error")
	}
	m["prev_version_hash"] = "sha256:abc"
	if err := v1Err(t, m); err != nil {
		t.Errorf("version 2 with prev_version_hash rejected: %v", err)
	}
	m = validV1Mandate()
	m["prev_version_hash"] = "sha256:abc"
	if err := v1Err(t, m); err == nil {
		t.Error("version 1 with prev_version_hash accepted, want error")
	}
}

func TestMandateV1EnumsAndRefs(t *testing.T) {
	m := validV1Mandate()
	m["stage_ceiling"] = "admin"
	if err := v1Err(t, m); err == nil {
		t.Error("unknown stage_ceiling accepted, want error")
	}
	m = validV1Mandate()
	m["provenance"] = "invented"
	if err := v1Err(t, m); err == nil {
		t.Error("unknown provenance accepted, want error")
	}
	m = validV1Mandate()
	m["approver_registry"] = map[string]any{"id": "reg1", "version": 1}
	if err := v1Err(t, m); err == nil {
		t.Error("approver_registry without digest accepted, want error")
	}
}

func TestMandateV1Windows(t *testing.T) {
	withWindows := func(w []any) map[string]any {
		m := validV1Mandate()
		m["allow"] = map[string]any{
			"permissions": []any{map[string]any{"effect": "write", "action": "refund", "system": "zendesk"}},
			"windows":     w,
		}
		return m
	}
	ok := withWindows([]any{map[string]any{"from": "2030-01-01T00:00:00Z", "until": "2030-01-02T00:00:00Z", "tz": "UTC"}})
	if err := v1Err(t, ok); err != nil {
		t.Fatalf("valid window rejected: %v", err)
	}
	for name, w := range map[string][]any{
		"non-UTC tz":   {map[string]any{"from": "2030-01-01T00:00:00Z", "until": "2030-01-02T00:00:00Z", "tz": "PST"}},
		"reversed":     {map[string]any{"from": "2030-01-02T00:00:00Z", "until": "2030-01-01T00:00:00Z", "tz": "UTC"}},
		"missing from": {map[string]any{"until": "2030-01-02T00:00:00Z", "tz": "UTC"}},
	} {
		if err := v1Err(t, withWindows(w)); err == nil {
			t.Errorf("%s: window accepted, want error", name)
		}
	}
}

func TestMandateV1StrictRejectsUnknownNestedFields(t *testing.T) {
	perm := []any{map[string]any{"effect": "write", "action": "refund", "system": "zendesk"}}
	cases := map[string]func(map[string]any){
		"allow": func(m map[string]any) {
			m["allow"] = map[string]any{"permissions": perm, "bogus": true}
		},
		"window": func(m map[string]any) {
			m["allow"] = map[string]any{"permissions": perm, "windows": []any{
				map[string]any{"from": "2030-01-01T00:00:00Z", "until": "2030-01-02T00:00:00Z", "tz": "UTC", "bogus": 1},
			}}
		},
		"approval": func(m map[string]any) {
			m["require_approval"] = []any{map[string]any{"system": "zendesk", "approver_role": "finance", "bogus": true}}
		},
		"registry": func(m map[string]any) {
			m["approver_registry"] = map[string]any{"id": "r", "version": 1, "digest": "sha256:x", "bogus": true}
		},
		"unknown_effect_rule": func(m map[string]any) {
			m["unknown_effect_rule"] = map[string]any{"approver_role": "security", "bogus": true}
		},
		"break_glass": func(m map[string]any) {
			m["break_glass"] = map[string]any{"role": "oncall", "review_required": true, "bogus": true}
		},
	}
	for name, mutate := range cases {
		m := validV1Mandate()
		mutate(m)
		if err := v1Err(t, m); err == nil {
			t.Errorf("%s: unknown nested field accepted, want error", name)
		}
	}
}
