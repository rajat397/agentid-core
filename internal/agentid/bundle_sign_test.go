package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// compileBundleDir compiles the shared v1 fixtures into a fresh directory and
// returns it: the dev compile flow, including the bundle signature.
func compileBundleDir(t *testing.T) string {
	t.Helper()
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	return out
}

// readJSONDoc reads one JSON object preserving integer tokens (json.Number),
// the same decoding the signed artifacts use.
func readJSONDoc(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return AsMap(value)
}

func writeJSONDoc(t *testing.T, path string, doc map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLoadRejectsUnsignedBundle is P1-R06's negative half: the compiled
// bundle must carry signatures and the gate must refuse a bundle without
// them.
func TestLoadRejectsUnsignedBundle(t *testing.T) {
	dir := compileBundleDir(t)
	bundlePath := filepath.Join(dir, "bundle.json")
	doc := readJSONDoc(t, bundlePath)
	if len(signaturesFromMap(doc["signatures"])) == 0 {
		t.Fatal("compiled bundle carries no signatures; compile must sign the policy body")
	}
	delete(doc, "signatures")
	writeJSONDoc(t, bundlePath, doc)
	_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("unsigned bundle load error = %v, want a not-signed refusal", err)
	}
}

// TestLoadRejectsUntrustedBundleSignature covers the wrong-key half of
// P1-R06: a signature that verifies under no trusted key is rejected, and a
// bundle without a configured trusted key cannot be verified at all.
func TestLoadRejectsUntrustedBundleSignature(t *testing.T) {
	t.Run("wrong trusted key", func(t *testing.T) {
		dir := compileBundleDir(t)
		configPath := filepath.Join(dir, "mcp.json")
		cfg := readJSONDoc(t, configPath)
		keys, _ := cfg["bundle_trusted_keys"].([]any)
		if len(keys) == 0 {
			t.Fatalf("compiled mcp.json names no trusted bundle key: %v", cfg["bundle_trusted_keys"])
		}
		other := t.TempDir()
		if _, _, code := runCLI(t, "mint-dev", "--out", other); code != 0 {
			t.Fatalf("mint-dev exit %d", code)
		}
		cfg["bundle_trusted_keys"] = []any{filepath.Join(other, "root.pem")}
		writeJSONDoc(t, configPath, cfg)
		_, err := LoadMCPWrapper(configPath)
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("wrong trusted key load error = %v, want a signature refusal", err)
		}
	})
	t.Run("tampered signature value", func(t *testing.T) {
		dir := compileBundleDir(t)
		bundlePath := filepath.Join(dir, "bundle.json")
		doc := readJSONDoc(t, bundlePath)
		signatures := signaturesFromMap(doc["signatures"])
		if len(signatures) == 0 {
			t.Fatal("compiled bundle carries no signatures")
		}
		// Flip a bit in the decoded signature, not the last base64 character:
		// that character can encode padding bits only, leaving the bytes (and
		// the signature) unchanged.
		raw, err := base64.RawURLEncoding.DecodeString(signatures[0].Value)
		if err != nil {
			t.Fatal(err)
		}
		raw[0] ^= 0x01
		signatures[0].Value = base64.RawURLEncoding.EncodeToString(raw)
		doc["signatures"] = signaturesToMap(signatures)
		writeJSONDoc(t, bundlePath, doc)
		_, err = LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "does not verify") {
			t.Fatalf("tampered signature load error = %v, want a signature refusal", err)
		}
	})
	t.Run("no trusted key configured", func(t *testing.T) {
		dir := compileBundleDir(t)
		configPath := filepath.Join(dir, "mcp.json")
		cfg := readJSONDoc(t, configPath)
		delete(cfg, "bundle_trusted_keys")
		writeJSONDoc(t, configPath, cfg)
		_, err := LoadMCPWrapper(configPath)
		if err == nil || !strings.Contains(err.Error(), "trusted key") {
			t.Fatalf("bundle without trusted keys load error = %v, want a trust-anchor refusal", err)
		}
	})
}

// TestLoadRejectsTamperedBundlePolicy is P1-R06's adversarial half: the
// signature covers the policy the gate enforces, so changing a tool, the
// profile or the delegation invalidates it even though the bundle file itself
// is untouched.
func TestLoadRejectsTamperedBundlePolicy(t *testing.T) {
	cases := []struct {
		name   string
		tamper func(t *testing.T, dir string)
	}{
		{"changed tool downstream URL", func(t *testing.T, dir string) {
			configPath := filepath.Join(dir, "mcp.json")
			cfg := readJSONDoc(t, configPath)
			tools, _ := cfg["tools"].([]any)
			if len(tools) == 0 {
				t.Fatal("compiled config has no tools")
			}
			AsMap(tools[0])["downstream_url"] = "http://127.0.0.1:19997/"
			writeJSONDoc(t, configPath, cfg)
		}},
		{"removed grant", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "delegations.jsonl")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				if line == "" {
					continue
				}
				value, err := DecodeJSON([]byte(line))
				if err != nil {
					t.Fatal(err)
				}
				delegation := AsMap(value)
				constraints := AsMap(delegation["constraints"])
				permissions, _ := constraints["permissions"].([]any)
				if len(permissions) == 0 {
					t.Fatal("compiled delegation has no permissions")
				}
				constraints["permissions"] = permissions[1:]
				patched, err := json.Marshal(delegation)
				if err != nil {
					t.Fatal(err)
				}
				out = append(out, string(patched))
			}
			if err := os.WriteFile(path, []byte(strings.Join(out, "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"changed profile", func(t *testing.T, dir string) {
			path := filepath.Join(dir, "profile.json")
			doc := readJSONDoc(t, path)
			doc["max_chain_length"] = 99
			writeJSONDoc(t, path, doc)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := compileBundleDir(t)
			c.tamper(t, dir)
			_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
			if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
				t.Fatalf("tampered policy load error = %v, want a bundle digest mismatch", err)
			}
		})
	}
}

// TestSignedBundleLoadsAndServes is P1-R06's positive case: a signed bundle
// with a trusted key loads and the gate serves a granted tool through it.
func TestSignedBundleLoadsAndServes(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, downstream.URL)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	bundle := readJSONDoc(t, filepath.Join(out, "bundle.json"))
	if len(signaturesFromMap(bundle["signatures"])) == 0 {
		t.Fatal("compiled bundle carries no signature; the gate cannot verify what it enforces")
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("signed bundle does not load: %v", err)
	}
	response := wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "lookup_ticket", "arguments": map[string]any{"ticket_id": "t-1"}},
	})
	if errObj := AsMap(response["error"]); errObj != nil {
		t.Fatalf("granted tool denied under a signed bundle: %v", errObj)
	}
	if len(wrapper.Ledger().Receipts) == 0 {
		t.Fatal("allowed call produced no receipt")
	}
}

// TestBundleDigestIgnoresSignaturesAndIssuedAt is P1-R06's digest clause:
// signatures and issued_at are outside the bundle digest, while a semantic
// policy change is inside it.
func TestBundleDigestIgnoresSignaturesAndIssuedAt(t *testing.T) {
	dir := compileBundleDir(t)
	configPath := filepath.Join(dir, "mcp.json")
	bundlePath := filepath.Join(dir, "bundle.json")
	first, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatalf("signed bundle does not load: %v", err)
	}
	if first.bundlePolicy == nil {
		t.Fatal("the gate did not retain the verified policy body")
	}
	rootPEM, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privData, err := os.ReadFile(filepath.Join(dir, "signer.pem"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ParsePrivatePEM(privData)
	if err != nil {
		t.Fatal(err)
	}
	// A second, distinct signature over the same policy body: ES256 is
	// randomized, so re-signing yields a different value under the same key.
	value, err := Sign(priv, first.bundlePolicy)
	if err != nil {
		t.Fatal(err)
	}
	second := Signature{Alg: "ES256", Kid: KeyFingerprint(rootPEM), Value: value}

	doc := readJSONDoc(t, bundlePath)
	existing := signaturesFromMap(doc["signatures"])
	if len(existing) != 1 {
		t.Fatalf("compiled bundle signatures = %d, want 1", len(existing))
	}
	// Reorder the signature list and move issued_at. Neither is policy, so
	// the gate must still accept the bundle: if either were digest input the
	// stored bundle_digest would no longer match the rebuilt policy.
	doc["signatures"] = []any{second.toMap(), existing[0].toMap()}
	doc["issued_at"] = "2000-01-01T00:00:00Z"
	writeJSONDoc(t, bundlePath, doc)
	secondLoad, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatalf("reordered signatures / changed issued_at rejected: %v", err)
	}
	before, err := CanonicalJSON(first.bundlePolicy)
	if err != nil {
		t.Fatal(err)
	}
	after, err := CanonicalJSON(secondLoad.bundlePolicy)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("the policy body changed after a non-policy bundle edit")
	}

	// Negative control: the same file with a semantic change must fail.
	cfg := readJSONDoc(t, configPath)
	tools, _ := cfg["tools"].([]any)
	AsMap(tools[0])["downstream_url"] = "http://127.0.0.1:19997/"
	writeJSONDoc(t, configPath, cfg)
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("a changed tool downstream URL still loads; the digest does not cover the enforced policy")
	}
}
