package agentid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// approverRegistryDoc is a minimal runtime registry document: the pin subject.
func approverRegistryDoc(version int, approverID string) map[string]any {
	return map[string]any{
		"id":      "reg1",
		"version": version,
		"entries": []any{map[string]any{"id": approverID, "role": "finance-lead"}},
	}
}

func writeRegistryFile(t *testing.T, doc map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "registry.json")
	writeJSONDoc(t, path, doc)
	return path
}

// compileWithRegistryDigest compiles the shared v1 fixture with its pinned
// approver registry digest replaced, so a runtime registry can be matched
// against it.
func compileWithRegistryDigest(t *testing.T, digest string) string {
	t.Helper()
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	doc := readJSONDoc(t, mandatePath)
	AsMap(doc["approver_registry"])["digest"] = digest
	writeJSONDoc(t, mandatePath, doc)
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	return out
}

// TestApproverRegistryDigest pins the pin's subject: SHA-256 over the canonical
// JSON of the whole registry document (id, version and entries), so a content,
// id or version change is a different pin while formatting and key order are
// not.
func TestApproverRegistryDigest(t *testing.T) {
	doc := approverRegistryDoc(1, "alice")
	digest, err := approverRegistryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	const canonical = `{"entries":[{"id":"alice","role":"finance-lead"}],"id":"reg1","version":1}`
	want := sha256.Sum256([]byte(canonical))
	if digest != hex.EncodeToString(want[:]) {
		t.Fatalf("digest = %s, want sha256(%s) = %x", digest, canonical, want)
	}
	for name, changed := range map[string]map[string]any{
		"rotated entry":   approverRegistryDoc(1, "bob"),
		"rotated version": approverRegistryDoc(2, "alice"),
	} {
		other, err := approverRegistryDigest(changed)
		if err != nil {
			t.Fatal(err)
		}
		if other == digest {
			t.Fatalf("%s kept the digest %s; the pin would not move", name, digest)
		}
	}
}

// TestLoadApproverRegistryFileRejectsMalformedDocuments: a registry the gate
// cannot read exactly is refused, never half-parsed.
func TestLoadApproverRegistryFileRejectsMalformedDocuments(t *testing.T) {
	cases := []struct {
		name string
		doc  any
		want string
	}{
		{"missing id", map[string]any{"version": 1, "entries": []any{}}, "id"},
		{"missing version", map[string]any{"id": "reg1", "entries": []any{}}, "version"},
		{"zero version", map[string]any{"id": "reg1", "version": 0, "entries": []any{}}, "version"},
		{"entries not an array", map[string]any{"id": "reg1", "version": 1, "entries": "alice"}, "entries"},
		{"not an object", []any{"reg1"}, "object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "registry.json")
			writeDoc(t, path, c.doc)
			_, err := loadApproverRegistryFile(path)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("load error = %v, want an error mentioning %q", err, c.want)
			}
		})
	}
}

// writeDoc writes an arbitrary JSON value (the registry tests need non-object
// documents too).
func writeDoc(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestCheckApproverRegistryPinWithoutAPin: an absent source is allowed (the
// pin still travels in the signed digest), but a configured source with no
// mandate pin has nothing to match and is refused.
func TestCheckApproverRegistryPinWithoutAPin(t *testing.T) {
	doc := approverRegistryDoc(1, "alice")
	digest, err := approverRegistryDigest(doc)
	if err != nil {
		t.Fatal(err)
	}
	path := writeRegistryFile(t, doc)
	if err := checkApproverRegistryPin(nil, ""); err != nil {
		t.Fatalf("no source and no pin rejected: %v", err)
	}
	if err := checkApproverRegistryPin(&RegistryRef{ID: "reg1", Version: 1, Digest: digest}, ""); err != nil {
		t.Fatalf("no source with a pin rejected: %v", err)
	}
	if err := checkApproverRegistryPin(nil, path); err == nil {
		t.Fatal("configured source without a mandate pin accepted, want refusal")
	}
}

// TestLoadEnforcesApproverRegistryPin wires P1-R11 into the gate: when a
// runtime registry source is configured its digest must equal the mandate's
// pinned digest.
func TestLoadEnforcesApproverRegistryPin(t *testing.T) {
	t.Run("matching registry loads and the pin is signed", func(t *testing.T) {
		doc := approverRegistryDoc(1, "alice")
		digest, err := approverRegistryDigest(doc)
		if err != nil {
			t.Fatal(err)
		}
		dir := compileWithRegistryDigest(t, digest)
		patchMCPConfig(t, dir, func(cfg map[string]any) {
			cfg["approver_registry_source"] = writeRegistryFile(t, doc)
			delete(cfg, "config_digest_pin") // P8: post-compile wiring invalidates the stamp; operator re-pins via compile flags
		})
		wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err != nil {
			t.Fatalf("matching registry rejected: %v", err)
		}
		pin, err := registryRefFromDoc(wrapper.bundlePolicy["approver_registry"])
		if err != nil {
			t.Fatal(err)
		}
		if pin == nil || pin.Digest != digest {
			t.Fatalf("signed policy approver_registry = %+v, want digest %q", pin, digest)
		}
	})
	t.Run("rotated registry is rejected", func(t *testing.T) {
		doc := approverRegistryDoc(1, "alice")
		digest, err := approverRegistryDigest(doc)
		if err != nil {
			t.Fatal(err)
		}
		dir := compileWithRegistryDigest(t, digest)
		rotated := writeRegistryFile(t, approverRegistryDoc(1, "mallory"))
		patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["approver_registry_source"] = rotated })
		_, err = LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "approver registry") {
			t.Fatalf("rotated registry load error = %v, want a registry pin refusal", err)
		}
	})
	t.Run("absent source is allowed", func(t *testing.T) {
		doc := approverRegistryDoc(1, "alice")
		digest, err := approverRegistryDigest(doc)
		if err != nil {
			t.Fatal(err)
		}
		dir := compileWithRegistryDigest(t, digest)
		wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err != nil {
			t.Fatalf("absent registry source rejected: %v", err)
		}
		pin, err := registryRefFromDoc(wrapper.bundlePolicy["approver_registry"])
		if err != nil {
			t.Fatal(err)
		}
		if pin == nil || pin.Digest != digest {
			t.Fatalf("the pin is not carried when the source is absent: %+v", pin)
		}
	})
	t.Run("malformed registry is rejected", func(t *testing.T) {
		dir := compileWithRegistryDigest(t, "deadbeef")
		bad := filepath.Join(t.TempDir(), "registry.json")
		writeDoc(t, bad, map[string]any{"id": "reg1"})
		patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["approver_registry_source"] = bad })
		if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil {
			t.Fatal("malformed registry accepted, want refusal")
		}
	})
}
