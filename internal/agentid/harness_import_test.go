package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeHarnessFile writes a fixture at root/rel, creating parents.
func writeHarnessFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fixture shapes are synthetic-but-shape-faithful copies of the documented
// client formats; they are not captured from real installs.
func harnessMatrixRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeHarnessFile(t, root, ".mcp.json", `{"mcpServers":{"filesystem":{"command":"npx","args":["-y","server-fs","/tmp"]}}}`)
	writeHarnessFile(t, root, ".vscode/mcp.json", `{"servers":{"echo":{"command":"/tmp/echo","args":[]}}}`)
	writeHarnessFile(t, root, ".codex/config.toml", "[mcp_servers.codex_tool]\ncommand = \"npx\"\n")
	writeHarnessFile(t, root, ".cursor/mcp.json", `{"mcpServers":{"cursor_tool":{"command":"npx","args":["cursor-server"]}}}`)
	writeHarnessFile(t, root, ".config/opencode/opencode.json", `{"mcp":{"oc_local":{"type":"local","command":["/tmp/oc","serve"]},"oc_remote":{"type":"remote","url":"https://mcp.example.com"}}}`)
	writeHarnessFile(t, root, ".config/zed/settings.json", `{"context_servers":{"zed_tool":{"command":{"path":"/tmp/zed","args":["ctx"]}}}}`)
	writeHarnessFile(t, root, ".claude/settings.json", `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"agentid claude-hook"}]}]}}`)
	return root
}

func TestHarnessDescriptorsCoverage(t *testing.T) {
	descriptors := HarnessDescriptors()
	if len(descriptors) != 10 {
		t.Fatalf("descriptors = %d, want 10", len(descriptors))
	}
	seen := map[string]bool{}
	for _, descriptor := range descriptors {
		if descriptor.Name == "" || len(descriptor.Paths) == 0 || descriptor.Parse == nil {
			t.Fatalf("incomplete descriptor: %+v", descriptor)
		}
		if descriptor.Projection == "" {
			t.Fatalf("descriptor %q has no projection", descriptor.Name)
		}
		if seen[descriptor.Name] {
			t.Fatalf("duplicate descriptor %q", descriptor.Name)
		}
		seen[descriptor.Name] = true
	}
}

func TestImportHarnessMatrixShapes(t *testing.T) {
	root := harnessMatrixRoot(t)
	found, conflicts, err := ImportHarnessMatrix(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 0 {
		t.Fatalf("unexpected conflicts: %v", conflicts)
	}
	want := map[string][]string{
		"claude-mcp":  {"filesystem"},
		"vscode":      {"echo"},
		"codex":       {"codex_tool"},
		"cursor":      {"cursor_tool"},
		"opencode":    {"oc_local", "oc_remote"},
		"zed":         {"zed_tool"},
		"claude-code": {"PreToolUse[0.0]"},
	}
	for harness, servers := range want {
		got, ok := found[harness]
		if !ok || len(got) != len(servers) {
			t.Fatalf("%s = %v (ok=%v), want %v", harness, got, ok, servers)
		}
	}
}

func TestImportHarnessMatrixConflicts(t *testing.T) {
	root := t.TempDir()
	writeHarnessFile(t, root, ".mcp.json", `{"mcpServers":{"shared":{"command":"/a"}}}`)
	writeHarnessFile(t, root, ".cursor/mcp.json", `{"mcpServers":{"shared":{"command":"/b"}}}`)
	_, conflicts, err := ImportHarnessMatrix(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "shared") {
		t.Fatalf("conflicts = %v", conflicts)
	}
	// Identical endpoints are not a conflict.
	root2 := t.TempDir()
	writeHarnessFile(t, root2, ".mcp.json", `{"mcpServers":{"shared":{"command":"/a"}}}`)
	writeHarnessFile(t, root2, ".cursor/mcp.json", `{"mcpServers":{"shared":{"command":"/a"}}}`)
	if _, conflicts, err := ImportHarnessMatrix(root2); err != nil || len(conflicts) != 0 {
		t.Fatalf("identical endpoints flagged: %v %v", conflicts, err)
	}
}

func TestImportHarnessMatrixStrict(t *testing.T) {
	cases := map[string]string{
		"opencode bad type":      `{"mcp":{"x":{"type":"magic","command":["/a"]}}}`,
		"opencode no cmd":        `{"mcp":{"x":{"type":"local"}}}`,
		"opencode remote no url": `{"mcp":{"x":{"type":"remote"}}}`,
		"zed no path":            `{"context_servers":{"x":{"command":{"args":[]}}}}`,
		"zed command not object": `{"context_servers":{"x":{"command":"/a"}}}`,
	}
	for name, fixture := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			rel := ".config/opencode/opencode.json"
			if strings.HasPrefix(name, "zed") {
				rel = ".config/zed/settings.json"
			}
			writeHarnessFile(t, root, rel, fixture)
			if _, _, err := ImportHarnessMatrix(root); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
	}
	// A server entry with neither command nor url is malformed in the
	// generic shape too.
	root := t.TempDir()
	writeHarnessFile(t, root, ".mcp.json", `{"mcpServers":{"x":{}}}`)
	if _, _, err := ImportHarnessMatrix(root); err == nil {
		t.Fatal("generic entry without command/url accepted")
	}
}

func TestDoctorImportMatrixCLI(t *testing.T) {
	root := harnessMatrixRoot(t)
	outDir := filepath.Join(t.TempDir(), "matrix")
	stdout, errOut, code := runCLI(t, "doctor", "--import-matrix", "--root", root, "--out", outDir)
	if code != 0 {
		t.Fatalf("import-matrix exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	for _, harness := range []string{"claude-mcp", "vscode", "codex", "cursor", "opencode", "zed"} {
		if _, err := os.Stat(filepath.Join(outDir, harness, "tools.json")); err != nil {
			t.Fatalf("%s draft missing: %v", harness, err)
		}
		assertGeneratedDraft(t, filepath.Join(outDir, harness, "mandate.draft.json"))
	}
	if !strings.Contains(stdout, "imported") {
		t.Fatalf("summary missing:\n%s", stdout)
	}
	// Conflicts make the command fail without discarding the drafts.
	conflictRoot := t.TempDir()
	writeHarnessFile(t, conflictRoot, ".mcp.json", `{"mcpServers":{"shared":{"command":"/a"}}}`)
	writeHarnessFile(t, conflictRoot, ".cursor/mcp.json", `{"mcpServers":{"shared":{"command":"/b"}}}`)
	if _, _, code := runCLI(t, "doctor", "--import-matrix", "--root", conflictRoot, "--out", filepath.Join(t.TempDir(), "c")); code != 1 {
		t.Fatalf("conflict exit=%d want 1", code)
	}
}
