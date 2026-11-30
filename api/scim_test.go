package api

import "testing"

func TestSCIMVerifierPublicWrappers(t *testing.T) {
	raw := map[string]any{
		"schemas":    []any{SCIMUserSchema},
		"userName":   "agent@example.com",
		"externalId": "agent-42",
		"active":     false,
	}
	user, err := VerifySCIMUserResource(raw)
	if err != nil {
		t.Fatal(err)
	}
	if user.UserName != "agent@example.com" {
		t.Fatalf("user = %+v", user)
	}
	intent, err := VerifySCIMUserDeactivation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if intent.Operation != "deactivate" {
		t.Fatalf("intent = %+v", intent)
	}
	patch := map[string]any{
		"schemas": []any{SCIMPatchOpSchema},
		"Operations": []any{
			map[string]any{"op": "replace", "path": "active", "value": false},
		},
	}
	patchIntent, err := VerifySCIMDeactivationPatch(patch, "resource-1")
	if err != nil {
		t.Fatal(err)
	}
	if patchIntent.Source != "scim-patch" {
		t.Fatalf("patch intent = %+v", patchIntent)
	}
}
