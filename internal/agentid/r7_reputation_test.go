package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// R7 slices (c)+(d) falsifier: a signed reputation file denies listed
// packages pre-policy with a receipted block; a signed, scoped,
// unexpired exception allows exactly that version; expired or
// different-version exceptions deny again; tampered files fail verify.
func TestReputationDenyWithAppeal(t *testing.T) {
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	signer, pub := newSigner(t, "repkey")
	file := &ReputationFile{
		SchemaVersion: 1,
		Entries: []ReputationEntry{
			{Pattern: "evil-pkg", Kind: "package", Verdict: "deny"},
			{Pattern: "evil-pkg", Kind: "package", Verdict: "allow", Version: "1.0.0",
				ExpiresAt: now.Add(time.Hour).UTC().Format(timeLayout)},
			{Pattern: "stale-pkg", Kind: "package", Verdict: "deny"},
			{Pattern: "stale-pkg", Kind: "package", Verdict: "allow", Version: "2.0.0",
				ExpiresAt: now.Add(-time.Hour).UTC().Format(timeLayout)},
		},
	}
	if err := SignReputationFile(file, signer); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "reputation.json")
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReputationFile(file, string(pub)); err != nil {
		t.Fatalf("signed file must verify: %v", err)
	}
	tampered := *file
	tampered.Entries = append(append([]ReputationEntry{}, file.Entries...),
		ReputationEntry{Pattern: "good-pkg", Kind: "package", Verdict: "allow", Version: "1.0.0", ExpiresAt: "2999-01-01T00:00:00Z"})
	if err := VerifyReputationFile(&tampered, string(pub)); err == nil || !strings.Contains(err.Error(), "signature invalid") {
		t.Fatalf("shape-valid tamper must fail at signature verification, got %v", err)
	}

	var calls atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	t.Setenv("TAINT_TEST_CREDENTIAL", "x")
	grant := map[string]any{"permissions": []any{
		map[string]any{"action": "pkg.install", "system": "pm"},
	}}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u1"}, "agent",
		grant, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	tools := []ToolMapping{{Name: "install", Action: "pkg.install", System: "pm",
		Stage: StageSideEffect, Effect: "write", Provenance: ProvenanceTrusted,
		DownstreamURL: server.URL, CredentialEnv: "TAINT_TEST_CREDENTIAL"}}
	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Tools: tools, Chain: []Delegation{delegation}, Profile: mcpTestProfile(),
		RootKeyPEM: pub, Signer: signer, Mode: OperatorModeEnforce,
		ReputationFile: path, ReputationTrustedKeys: map[string]string{file.Signature.Kid: string(pub)},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	call := func(id int, pkg string) map[string]any {
		request, _ := DecodeJSON(MCPRequestJSON(id, "install", map[string]any{"package": pkg}))
		return wrapper.HandleRPC(context.Background(), AsMap(request))
	}
	// Denied package, no matching exception version.
	resp := call(1, "evil-pkg@9.9.9")
	if errObj := AsMap(resp["error"]); errObj == nil || !strings.Contains(stringField(errObj, "message"), "reputation") {
		t.Fatalf("listed package must be reputation-blocked: %+v", resp)
	}
	if calls.Load() != 0 {
		t.Fatalf("reputation-blocked call reached downstream: %d", calls.Load())
	}
	// Scoped unexpired exception allows exactly version 1.0.0.
	if resp := call(2, "evil-pkg@1.0.0"); AsMap(resp["result"]) == nil {
		t.Fatalf("excepted version must pass: %+v", resp)
	}
	// Expired exception denies again.
	if resp := call(3, "stale-pkg@2.0.0"); AsMap(resp["error"]) == nil {
		t.Fatalf("expired exception must deny again: %+v", resp)
	}
	// Unlisted package passes.
	if resp := call(4, "good-pkg@1.0.0"); AsMap(resp["result"]) == nil {
		t.Fatalf("unlisted package must pass: %+v", resp)
	}
}

// P2-4 falsifiers: unversioned exceptions refuse to sign; entry kind
// is enforced at match time (a package-kind deny cannot match a URL
// candidate and vice versa).
func TestReputationExceptionShapeAndKind(t *testing.T) {
	signer, _ := newSigner(t, "repkey2")
	unversioned := &ReputationFile{SchemaVersion: 1, Entries: []ReputationEntry{
		{Pattern: "evil-pkg", Kind: "package", Verdict: "allow", ExpiresAt: "2999-01-01T00:00:00Z"},
	}}
	if err := SignReputationFile(unversioned, signer); err == nil {
		t.Fatal("unversioned allow exception must refuse to sign")
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	file := &ReputationFile{SchemaVersion: 1, Entries: []ReputationEntry{
		{Pattern: "https://bad.example/x", Kind: "package", Verdict: "deny"},
		{Pattern: "https://bad.example/*", Kind: "url", Verdict: "deny"},
	}}
	if denied, _ := file.ReputationDenied([]string{"https://bad.example/x"}, now); !denied {
		t.Fatal("url-kind deny must match URL candidate")
	}
	onlyPkgKind := &ReputationFile{SchemaVersion: 1, Entries: []ReputationEntry{
		{Pattern: "https://bad.example/x", Kind: "package", Verdict: "deny"},
	}}
	if denied, _ := onlyPkgKind.ReputationDenied([]string{"https://bad.example/x"}, now); denied {
		t.Fatal("package-kind deny must not match a URL candidate")
	}
}

// P3-11 falsifier: trailing data after the reputation document fails load.
func TestReputationTrailingDataRejected(t *testing.T) {
	signer, pub := newSigner(t, "repkey3")
	file := &ReputationFile{SchemaVersion: 1, Entries: []ReputationEntry{
		{Pattern: "evil-pkg", Kind: "package", Verdict: "deny"},
	}}
	if err := SignReputationFile(file, signer); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(file)
	dir := t.TempDir()
	path := filepath.Join(dir, "reputation.json")
	if err := os.WriteFile(path, append(data, []byte("{}")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadReputationFile(path, map[string]string{file.Signature.Kid: string(pub)}); err == nil {
		t.Fatal("trailing data after reputation document must fail load")
	}
}

// P3-6 falsifier: duplicate keys in the reputation document fail load.
func TestReputationDuplicateKeyRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reputation.json")
	dup := []byte(`{"schema_version":1,"schema_version":1,"entries":[]}`)
	if err := os.WriteFile(path, dup, 0o600); err != nil {
		t.Fatal(err)
	}
	_, pub := newSigner(t, "repkey4")
	if _, err := LoadReputationFile(path, map[string]string{"k": string(pub)}); err == nil {
		t.Fatal("duplicate-key reputation document must fail load")
	}
}

// P3-2 falsifier: duplicate keys in an otherwise-valid signed
// document fail at the strict decoder (PR-E002), not later checks.
func TestReputationDuplicateKeyOtherwiseValid(t *testing.T) {
	signer, pub := newSigner(t, "repkey5")
	file := &ReputationFile{SchemaVersion: 1, Entries: []ReputationEntry{
		{Pattern: "evil-pkg", Kind: "package", Verdict: "deny"},
	}}
	if err := SignReputationFile(file, signer); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	dup := strings.Replace(string(data), `{"schema_version":1,`, `{"schema_version":1,"schema_version":1,`, 1)
	if dup == string(data) {
		t.Fatal("fixture construction failed: dup key not inserted")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "reputation.json")
	if err := os.WriteFile(path, []byte(dup), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadReputationFile(path, map[string]string{file.Signature.Kid: string(pub)})
	if err == nil || !strings.Contains(err.Error(), "PR-E002") {
		t.Fatalf("duplicate key must fail with PR-E002, got %v", err)
	}
}
