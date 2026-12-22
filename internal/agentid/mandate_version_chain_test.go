package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCheckMandateVersionChain is P1-R08 at the gate as a table: a version is
// only accepted when the signed prev_version_hash and the operator-pinned
// predecessor agree with the version, and version 1 carries neither.
func TestCheckMandateVersionChain(t *testing.T) {
	cases := []struct {
		name     string
		version  int
		prev     string
		expected string
		wantErr  string
	}{
		{"version 1 without a predecessor", 1, "", "", ""},
		{"version 1 with a signed predecessor", 1, "aaa", "", "version 1"},
		{"version 1 with a configured predecessor", 1, "", "aaa", "version 1"},
		{"version 2 matching the configured predecessor", 2, "aaa", "aaa", ""},
		{"version 2 without a configured predecessor", 2, "aaa", "", "mandate_prev_digest"},
		{"version 2 without a signed predecessor", 2, "", "aaa", "prev_version_hash"},
		{"version 2 with a mismatched predecessor", 2, "aaa", "bbb", "does not match"},
		{"version 3 matching the configured predecessor", 3, "bbb", "bbb", ""},
		{"version 3 without a configured predecessor", 3, "bbb", "", "mandate_prev_digest"},
		{"no recorded version", 0, "", "", "no mandate version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkMandateVersionChain(c.version, c.prev, c.expected)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("checkMandateVersionChain(%d, %q, %q) = %v, want nil", c.version, c.prev, c.expected, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("checkMandateVersionChain(%d, %q, %q) = %v, want an error containing %q", c.version, c.prev, c.expected, err, c.wantErr)
			}
		})
	}
}

// compileChainedBundleDir compiles a version-2 mandate chained to the shared
// version-1 fixture with --predecessor, and returns the output directory and
// the version-1 mandate digest the chain points at.
func compileChainedBundleDir(t *testing.T) (dir, prevDigest string) {
	t.Helper()
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	data, err := os.ReadFile(mandatePath)
	if err != nil {
		t.Fatal(err)
	}
	prev, _, err := readMandateFile(mandatePath, data)
	if err != nil {
		t.Fatal(err)
	}
	_, prevDigest, err = canonicalMandateDigest(&prev)
	if err != nil {
		t.Fatal(err)
	}
	next := prev
	next.Version = 2
	next.PrevVersionHash = prevDigest
	nextData, err := json.MarshalIndent(&next, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	nextPath := filepath.Join(t.TempDir(), "mandate-v2.json")
	if err := os.WriteFile(nextPath, append(nextData, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", nextPath, "--tools", toolsPath, "--predecessor", mandatePath, "--out", dir); code != 0 {
		t.Fatalf("compile v2 exit %d stderr=%s", code, errOut)
	}
	return dir, prevDigest
}

// patchMCPConfig edits the compiled mcp.json in place: the config is the
// operator surface for the predecessor pin and the registry source.
func patchMCPConfig(t *testing.T, dir string, patch func(map[string]any)) {
	t.Helper()
	path := filepath.Join(dir, "mcp.json")
	cfg := readJSONDoc(t, path)
	patch(cfg)
	writeJSONDoc(t, path, cfg)
}

// TestLoadEnforcesMandateVersionChain wires P1-R08 into the gate: the signed
// bundle's version/prev_version_hash and mcp.json's mandate_prev_digest must
// agree, and a successor must name its predecessor.
func TestLoadEnforcesMandateVersionChain(t *testing.T) {
	t.Run("matching chain loads", func(t *testing.T) {
		dir, prevDigest := compileChainedBundleDir(t)
		wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err != nil {
			t.Fatalf("chained v2 deployment rejected: %v", err)
		}
		if got := wrapper.bundlePolicy["mandate_version"]; got != 2 {
			t.Fatalf("signed policy mandate_version = %v, want 2", got)
		}
		if got := stringField(wrapper.bundlePolicy, "mandate_prev_digest"); got != prevDigest {
			t.Fatalf("signed policy mandate_prev_digest = %q, want %q", got, prevDigest)
		}
	})
	t.Run("version 2 without a configured predecessor is rejected", func(t *testing.T) {
		dir, _ := compileChainedBundleDir(t)
		patchMCPConfig(t, dir, func(cfg map[string]any) { delete(cfg, "mandate_prev_digest") })
		_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "mandate_prev_digest") {
			t.Fatalf("v2 without a configured predecessor load error = %v, want a predecessor refusal", err)
		}
	})
	t.Run("configured predecessor mismatch is rejected", func(t *testing.T) {
		dir, _ := compileChainedBundleDir(t)
		patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["mandate_prev_digest"] = "deadbeef" })
		_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("mismatched predecessor load error = %v, want a chain refusal", err)
		}
	})
	t.Run("version 1 with a configured predecessor is rejected", func(t *testing.T) {
		dir := compileBundleDir(t)
		patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["mandate_prev_digest"] = "deadbeef" })
		_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "version 1") {
			t.Fatalf("v1 with a predecessor load error = %v, want a chain refusal", err)
		}
	})
	t.Run("predecessor pin without a bundle is rejected", func(t *testing.T) {
		dir := compileBundleDir(t)
		patchMCPConfig(t, dir, func(cfg map[string]any) {
			delete(cfg, "bundle")
			delete(cfg, "bundle_trusted_keys")
			cfg["mandate_prev_digest"] = "deadbeef"
		})
		_, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
		if err == nil || !strings.Contains(err.Error(), "require bundle") {
			t.Fatalf("predecessor pin without a bundle load error = %v, want a refusal", err)
		}
	})
}

// TestIntField pins the decoder bridge: both the strict decoder's json.Number
// and in-memory ints are accepted, absent is zero, and anything else is an
// error rather than a silent zero.
func TestIntField(t *testing.T) {
	m := map[string]any{"number": json.Number("7"), "int": 3, "fraction": json.Number("1.5"), "string": "x"}
	cases := []struct {
		key  string
		want int
		err  bool
	}{
		{"number", 7, false},
		{"int", 3, false},
		{"absent", 0, false},
		{"fraction", 0, true},
		{"string", 0, true},
	}
	for _, c := range cases {
		got, err := intField(m, c.key)
		if (err != nil) != c.err || got != c.want {
			t.Errorf("intField(%q) = %d, %v; want %d, err=%v", c.key, got, err, c.want, c.err)
		}
	}
}
