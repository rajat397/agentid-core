package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func templateFixture(t *testing.T) Template {
	t.Helper()
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19999/")
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		t.Fatal(err)
	}
	var mandate map[string]any
	if err := json.Unmarshal(mandateData, &mandate); err != nil {
		t.Fatal(err)
	}
	toolsData, err := os.ReadFile(toolsPath)
	if err != nil {
		t.Fatal(err)
	}
	var tools []ToolMapping
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	return Template{SchemaVersion: 1, Name: "refund-agent", Description: "starter", Mandate: mandate, Tools: tools}
}

func TestTemplateSignVerifyUse(t *testing.T) {
	signer, pub := newSigner(t, "template_signer")
	template := templateFixture(t)
	if err := SignTemplate(&template, signer); err != nil {
		t.Fatal(err)
	}
	if template.Signature == nil {
		t.Fatal("signature not set")
	}
	if err := VerifyTemplate(template, string(pub)); err != nil {
		t.Fatalf("signed template rejected: %v", err)
	}
	outDir := filepath.Join(t.TempDir(), "used")
	if err := UseTemplate(template, string(pub), outDir); err != nil {
		t.Fatal(err)
	}
	compileAndLoad(t, filepath.Join(outDir, "mandate.json"), filepath.Join(outDir, "tools.json"), filepath.Join(t.TempDir(), "compiled"))
}

func TestTemplateRejectsUntrustedOrTampered(t *testing.T) {
	signer, pub := newSigner(t, "template_signer")
	template := templateFixture(t)
	if err := VerifyTemplate(template, string(pub)); err == nil {
		t.Fatal("unsigned template accepted")
	}
	if err := SignTemplate(&template, signer); err != nil {
		t.Fatal(err)
	}
	if err := SignTemplate(&template, signer); err == nil {
		t.Fatal("double signing accepted")
	}
	_, otherPub := newSigner(t, "other_signer")
	if err := VerifyTemplate(template, string(otherPub)); err == nil {
		t.Fatal("template verified against an untrusted key")
	}
	tampered := template
	tampered.Mandate = map[string]any{}
	for k, v := range template.Mandate {
		tampered.Mandate[k] = v
	}
	tampered.Mandate["agent_id"] = "tampered-agent"
	if err := VerifyTemplate(tampered, string(pub)); err == nil {
		t.Fatal("tampered mandate verified")
	}
	if err := UseTemplate(template, string(otherPub), t.TempDir()); err == nil {
		t.Fatal("use accepted an untrusted template")
	}
	if _, errOut, code := runCLI(t, "template", "verify", "--file", "missing.json", "--trusted-signer", "k.pem"); code != 1 || errOut == "" {
		t.Fatalf("missing file exit=%d", code)
	}
}

func TestTemplateInvalidContents(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]string{
		"not json":       `{`,
		"no name":        `{"schema_version":1,"mandate":{},"tools":[]}`,
		"bad version":    `{"schema_version":9,"name":"x","mandate":{},"tools":[]}`,
		"empty tools":    `{"schema_version":1,"name":"x","mandate":{"agent_id":"a","principal":{"type":"human","id":"u"},"allow":{"systems":["s"]},"expires_at":"2030-01-01T00:00:00Z"},"tools":[]}`,
		"dup tool names": `{"schema_version":1,"name":"x","mandate":{"agent_id":"a","principal":{"type":"human","id":"u"},"allow":{"systems":["s"]},"expires_at":"2030-01-01T00:00:00Z"},"tools":[{"name":"t","action":"s.a","system":"s","stage":"read"},{"name":"t","action":"s.b","system":"s","stage":"read"}]}`,
		"bad stage":      `{"schema_version":1,"name":"x","mandate":{"agent_id":"a","principal":{"type":"human","id":"u"},"allow":{"systems":["s"]},"expires_at":"2030-01-01T00:00:00Z"},"tools":[{"name":"t","action":"s.a","system":"s","stage":"magic"}]}`,
		"unknown field":  `{"schema_version":1,"name":"x","mandate":{"agent_id":"a","principal":{"type":"human","id":"u"},"allow":{"systems":["s"]},"expires_at":"2030-01-01T00:00:00Z"},"tools":[{"name":"t","action":"s.a","system":"s","stage":"read"}],"signer_public":"future-field"}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadTemplate(write(strings.ReplaceAll(name, " ", "-")+".json", content)); err == nil {
				t.Fatalf("invalid template %q loaded", name)
			}
		})
	}
}

func TestTemplateCLI(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	signerPath := filepath.Join(dir, "signer.pem")
	pubPath := filepath.Join(dir, "signer.pub.pem")
	if err := os.WriteFile(signerPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	template := templateFixture(t)
	raw, err := json.Marshal(template)
	if err != nil {
		t.Fatal(err)
	}
	unsignedPath := filepath.Join(dir, "template.json")
	if err := os.WriteFile(unsignedPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	signedPath := filepath.Join(dir, "template.signed.json")
	if _, _, code := runCLI(t, "template", "sign", "--template", unsignedPath, "--signer", signerPath, "--kid", "template_signer", "--out", signedPath); code != 0 {
		t.Fatalf("template sign exit %d", code)
	}
	if _, _, code := runCLI(t, "template", "verify", "--file", signedPath, "--trusted-signer", pubPath); code != 0 {
		t.Fatalf("template verify exit %d", code)
	}
	useDir := filepath.Join(dir, "used")
	stdout, _, code := runCLI(t, "template", "use", "--file", signedPath, "--trusted-signer", pubPath, "--out", useDir)
	if code != 0 {
		t.Fatalf("template use exit %d", code)
	}
	if !strings.Contains(stdout, "refund-agent") {
		t.Fatalf("use output must name the template:\n%s", stdout)
	}
	if _, _, code := runCLI(t, "template", "verify", "--file", signedPath); code != 2 {
		t.Fatalf("missing trusted-signer exit=%d want 2", code)
	}
	if _, _, code := runCLI(t, "template", "bogus"); code != 2 {
		t.Fatalf("unknown template command exit=%d want 2", code)
	}
}
