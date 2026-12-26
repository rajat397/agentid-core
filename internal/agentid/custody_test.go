package agentid

import "testing"

func TestDevKeysFailClosedInProduction(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	devSigner, err := NewDevSigner(priv, pub, "dev_key")
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "usr"}, "agent",
		map[string]any{"permissions": []any{map[string]any{"action": "test.action", "system": "test"}}},
		"2030-01-01T00:00:00Z", DelegationOptions{Signer: devSigner, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	// Production fleet with dev signer must fail closed.
	_, err = NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{Name: "t", Action: "test.action", System: "test", ResourceType: "r", AllowedArgs: []string{}, Stage: "side_effect", Provenance: "trusted"}},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(), RootKeyPEM: pub, Signer: devSigner, Fleet: "production",
		ApprovalStoreDir: t.TempDir(), // satisfy CN-E007; this test targets the dev-key rule
	})
	if err == nil || !containsStr(err.Error(), "dev keys not allowed") {
		t.Fatalf("dev keys in production should fail closed, got %v", err)
	}
	// Non-production fleet with dev signer should pass (dev use).
	_, err = NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{Name: "t", Action: "test.action", System: "test", ResourceType: "r", AllowedArgs: []string{}, Stage: "side_effect", Provenance: "trusted"}},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(), RootKeyPEM: pub, Signer: devSigner, Fleet: "dev",
	})
	if err != nil {
		t.Fatalf("dev keys in dev fleet should pass, got %v", err)
	}
	// RotatingSigner (hardened local) must be allowed in production.
	dir := t.TempDir()
	if err := RotateLocalKeys(dir, 3600); err != nil {
		t.Fatal(err)
	}
	rotating, err := LoadRotatingSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Need a delegation signed by the rotating signer's current key.
	rotPriv, rotPub, _ := GenerateKeyPair()
	rotSigner, _ := NewDevSigner(rotPriv, rotPub, "rot_prod")
	_ = rotating
	_ = rotSigner
	// RotatingSigner over locally generated dev keys must ALSO refuse in
	// production (P19-R01 adversarial vector: wrapping does not relabel).
	_, err = NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{Name: "t", Action: "test.action", System: "test", ResourceType: "r", AllowedArgs: []string{}, Stage: "side_effect", Provenance: "trusted"}},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(), RootKeyPEM: pub, Signer: rotating, Fleet: "production", ApprovalStoreDir: t.TempDir(),
	})
	if err == nil || !containsStr(err.Error(), "BR-E001") {
		t.Fatalf("wrapped dev RotatingSigner in production should refuse BR-E001, got %v", err)
	}
	// ExternalSigner (KMS) must be allowed in production.
	ext := NewExternalSigner("ext_kid", string(pub), func(b []byte) ([]byte, error) { return []byte("sig"), nil })
	_, err = NewMCPWrapper(MCPWrapperConfig{
		Tools: []ToolMapping{{Name: "t", Action: "test.action", System: "test", ResourceType: "r", AllowedArgs: []string{}, Stage: "side_effect", Provenance: "trusted"}},
		Chain: []Delegation{delegation}, Profile: ExampleProfile(), RootKeyPEM: pub, Signer: ext, Fleet: "production", ApprovalStoreDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("ExternalSigner in production should pass, got %v", err)
	}
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return len(sub) == 0
}
