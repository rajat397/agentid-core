package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const codexFixture = `
model = "gpt-5-codex"
approval_policy = "on-request"

[mcp_servers.filesystem]
command = "npx"
args = [
  "-y",
  "@modelcontextprotocol/server-filesystem",
  "/tmp",
]
startup_timeout_sec = 20

[mcp_servers.remote-echo]
url = "https://mcp.example.com/sse"
enabled = true
bearer_token_env_var = "ECHO_TOKEN"

[mcp_servers.remote-echo.env]
API_KEY = "from-codex-config"

[history]
persistence = "save-all"
`

func TestDoctorImportCodexTOMLConfig(t *testing.T) {
	dir := t.TempDir()
	clientPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(clientPath, []byte(codexFixture), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "imported")
	stdout, errOut, code := runCLI(t, "doctor", "--import-mcp", clientPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("codex import exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	assertGeneratedDraft(t, filepath.Join(outDir, "mandate.draft.json"))
	draftData, err := os.ReadFile(filepath.Join(outDir, "mandate.draft.json"))
	if err != nil {
		t.Fatal(err)
	}
	var draft Mandate
	if err := json.Unmarshal(draftData, &draft); err != nil {
		t.Fatal(err)
	}
	if strings.Join(draft.Allow.Systems, ",") != "filesystem,remote-echo" {
		t.Fatalf("draft systems=%v", draft.Allow.Systems)
	}
	toolsData, err := os.ReadFile(filepath.Join(outDir, "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tools []ToolMapping
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 2 || tools[0].Name != "filesystem" || tools[1].Name != "remote-echo" {
		t.Fatalf("tools=%+v", tools)
	}
	compileAndLoad(t, legacyDraftAsV1(t, filepath.Join(outDir, "mandate.draft.json"), filepath.Join(outDir, "tools.json")), filepath.Join(outDir, "tools.json"), filepath.Join(dir, "compiled"))
}

func TestDoctorImportCodexRejectsBadShapes(t *testing.T) {
	cases := map[string]string{
		"no command or url":   "[mcp_servers.broken]\nenabled = true\n",
		"duplicate section":   "[mcp_servers.dup]\ncommand = \"a\"\n\n[mcp_servers.dup]\ncommand = \"b\"\n",
		"unterminated string": "[mcp_servers.broken]\ncommand = \"oops\n",
		"no servers":          "model = \"gpt-5\"\n",
		"env before server":   "[mcp_servers.ghost.env]\nKEY = \"v\"\n[mcp_servers.ghost]\ncommand = \"x\"\n",
		"inline table value":  "[mcp_servers.x]\ncommand = {bin = \"x\"}\n",
		"dotted server name":  "[mcp_servers.my.server]\ncommand = \"x\"\n",
		"malformed array":     "[mcp_servers.x]\ncommand = \"x\"\nargs = [\"a\"\n",
		"duplicate command":   "[mcp_servers.x]\ncommand = \"a\"\ncommand = \"b\"\n",
		"duplicate env table": "[mcp_servers.x]\ncommand = \"a\"\n[mcp_servers.x.env]\nK = \"1\"\n[mcp_servers.x.env]\nK = \"2\"\n",
	}
	for name, fixture := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "config.toml")
			if err := os.WriteFile(p, []byte(fixture), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, _, code := runCLI(t, "doctor", "--import-mcp", p, "--out", filepath.Join(dir, "out")); code == 0 {
				t.Fatalf("bad codex shape %q accepted", name)
			}
		})
	}
}
