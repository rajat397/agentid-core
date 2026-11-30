package agentid

import (
	"testing"
)

func scimUser() map[string]any {
	return map[string]any{
		"schemas":    []any{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":   "agent@example.com",
		"externalId": "agent-42",
		"active":     true,
		"meta":       map[string]any{"resourceType": "User"},
	}
}

func scimPatch(value any) map[string]any {
	return map[string]any{
		"schemas": []any{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []any{
			map[string]any{"op": "replace", "path": "active", "value": value},
		},
	}
}

func TestVerifySCIMUserResource(t *testing.T) {
	user, err := VerifySCIMUserResource(scimUser())
	if err != nil {
		t.Fatal(err)
	}
	if user.UserName != "agent@example.com" || user.ExternalID != "agent-42" {
		t.Fatalf("user = %+v", user)
	}
	if user.Active == nil || !*user.Active {
		t.Fatalf("active = %+v", user.Active)
	}
}

func TestVerifySCIMUserResourceRejectsInvalid(t *testing.T) {
	tests := []struct {
		name     string
		mutate   func(map[string]any)
		expected string
	}{
		{"missing schemas", func(r map[string]any) { delete(r, "schemas") }, "schemas required"},
		{"empty schemas", func(r map[string]any) { r["schemas"] = []any{} }, "schemas required"},
		{"schema not array", func(r map[string]any) { r["schemas"] = "urn:ietf:params:scim:schemas:core:2.0:User" }, "schemas must be an array"},
		{"duplicate schemas", func(r map[string]any) {
			r["schemas"] = []any{"urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:core:2.0:User"}
		}, "duplicate schema"},
		{"empty schema item", func(r map[string]any) { r["schemas"] = []any{""} }, "schema must be a non-empty string"},
		{"non-string schema item", func(r map[string]any) { r["schemas"] = []any{42} }, "schema must be a non-empty string"},
		{"base schema missing", func(r map[string]any) { r["schemas"] = []any{"urn:example:extension"} }, "user schema missing"},
		{"missing userName", func(r map[string]any) { delete(r, "userName") }, "userName required"},
		{"empty userName", func(r map[string]any) { r["userName"] = "" }, "userName required"},
		{"empty externalId", func(r map[string]any) { r["externalId"] = "" }, "externalId must be non-empty"},
		{"empty id", func(r map[string]any) { r["id"] = "" }, "id must be non-empty"},
		{"non-string id", func(r map[string]any) { r["id"] = 42 }, "id must be non-empty"},
		{"invalid active", func(r map[string]any) { r["active"] = "false" }, "active must be boolean"},
		{"non-map meta", func(r map[string]any) { r["meta"] = "bad" }, "invalid meta"},
		{"wrong resourceType", func(r map[string]any) { r["meta"] = map[string]any{"resourceType": "Group"} }, "invalid meta.resourceType"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := scimUser()
			tc.mutate(raw)
			_, err := VerifySCIMUserResource(raw)
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestVerifySCIMUserResourceAllowsExtensions(t *testing.T) {
	raw := scimUser()
	raw["schemas"] = []any{
		"urn:ietf:params:scim:schemas:core:2.0:User",
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
	}
	raw["employeeNumber"] = "42"
	if _, err := VerifySCIMUserResource(raw); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySCIMUserDeactivation(t *testing.T) {
	raw := scimUser()
	raw["active"] = false
	intent, err := VerifySCIMUserDeactivation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Operation != "deactivate" || intent.Source != "scim-user" {
		t.Fatalf("intent = %+v", intent)
	}
	if intent.SubjectRef != PseudonymousID("agent-42") {
		t.Fatalf("subject ref = %q", intent.SubjectRef)
	}

	active := scimUser()
	_, err = VerifySCIMUserDeactivation(active)
	oauthExpectError(t, err, "user is not deactivated")
}

func TestVerifySCIMDeactivationPatch(t *testing.T) {
	intent, err := VerifySCIMDeactivationPatch(scimPatch(false), "scim-resource-1")
	if err != nil {
		t.Fatal(err)
	}
	if intent.Operation != "deactivate" || intent.Source != "scim-patch" {
		t.Fatalf("intent = %+v", intent)
	}
	if intent.SubjectRef != PseudonymousID("scim-resource-1") {
		t.Fatalf("subject ref = %q", intent.SubjectRef)
	}
}

func TestVerifySCIMDeactivationPatchRejectsInvalid(t *testing.T) {
	tests := []struct {
		name     string
		build    func() map[string]any
		expected string
	}{
		{"wrong value", func() map[string]any { return scimPatch(true) }, "not a deactivation"},
		{"missing patch schema", func() map[string]any {
			raw := scimPatch(false)
			raw["schemas"] = []any{"urn:ietf:params:scim:schemas:core:2.0:User"}
			return raw
		}, "patch schema missing"},
		{"missing operations", func() map[string]any {
			raw := scimPatch(false)
			delete(raw, "Operations")
			return raw
		}, "operations required"},
		{"operations not array", func() map[string]any {
			raw := scimPatch(false)
			raw["Operations"] = "bad"
			return raw
		}, "operations required"},
		{"empty operations", func() map[string]any {
			raw := scimPatch(false)
			raw["Operations"] = []any{}
			return raw
		}, "operations required"},
		{"malformed operation", func() map[string]any {
			raw := scimPatch(false)
			raw["Operations"] = []any{"bad"}
			return raw
		}, "invalid operation"},
		{"unsupported path", func() map[string]any {
			raw := scimPatch(false)
			raw["Operations"] = []any{map[string]any{"op": "replace", "path": "userName", "value": false}}
			return raw
		}, "unsupported patch path"},
		{"missing path", func() map[string]any {
			return map[string]any{
				"schemas":    []any{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
				"Operations": []any{map[string]any{"op": "replace", "value": false}},
			}
		}, "path required"},
		{"remove op", func() map[string]any {
			return map[string]any{
				"schemas":    []any{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
				"Operations": []any{map[string]any{"op": "remove", "path": "active"}},
			}
		}, "unsupported op"},
		{"multiple operations", func() map[string]any {
			return map[string]any{
				"schemas": []any{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
				"Operations": []any{
					map[string]any{"op": "replace", "path": "active", "value": false},
					map[string]any{"op": "replace", "path": "userName", "value": "other"},
				},
			}
		}, "ambiguous operations"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifySCIMDeactivationPatch(tc.build(), "scim-resource-1")
			oauthExpectError(t, err, tc.expected)
		})
	}
	_, err := VerifySCIMDeactivationPatch(scimPatch(false), "")
	oauthExpectError(t, err, "resource id required")
}

func TestVerifySCIMUserDeactivationUsesUserNameFallback(t *testing.T) {
	raw := scimUser()
	delete(raw, "externalId")
	raw["active"] = false
	intent, err := VerifySCIMUserDeactivation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if intent.SubjectRef != PseudonymousID("agent@example.com") {
		t.Fatalf("subject ref = %q", intent.SubjectRef)
	}
}

func TestVerifySCIMUserDeactivationDelegatesInvalidResource(t *testing.T) {
	raw := scimUser()
	delete(raw, "userName")
	raw["active"] = false
	_, err := VerifySCIMUserDeactivation(raw)
	oauthExpectError(t, err, "userName required")
}

func TestVerifySCIMDeactivationPatchDelegatesMalformedSchemas(t *testing.T) {
	raw := scimPatch(false)
	raw["schemas"] = []any{42}
	_, err := VerifySCIMDeactivationPatch(raw, "scim-resource-1")
	oauthExpectError(t, err, "schema must be a non-empty string")
}
