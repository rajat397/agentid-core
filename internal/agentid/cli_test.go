package agentid

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runCLI(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := Run(args, &out, &errOut)
	return out.String(), errOut.String(), code
}

func TestMintedConfigHookServeExampleDeniesWithReceipt(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	handler := HTTPHookHandler(NewClaudeHookAdapter(wrapper))
	body := []byte(`{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":1500,"currency":"USD"}}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/pre-tool", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var decision HookDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &decision); err != nil {
		t.Fatal(err)
	}
	if decision.Allow || decision.ReceiptID == "" {
		t.Fatalf("documented purchase_ads example must deny with receipt, got %+v", decision)
	}
}

func TestDemoAndFlowAllowPathsStayAllowed(t *testing.T) {
	out, _, code := runCLI(t, "demo")
	if code != 0 {
		t.Fatalf("demo exit %d", code)
	}
	if !strings.Contains(out, "Within authority: valid") {
		t.Fatalf("demo allow path must stay valid, got:\n%s", out)
	}
	trace, err := FlowDemoTrace("allow")
	if err != nil {
		t.Fatal(err)
	}
	if trace.Mode != "allow" || trace.Outcome != "ALLOWED" {
		t.Fatalf("flow-demo allow outcome = %q/%q, want allow/ALLOWED", trace.Mode, trace.Outcome)
	}
	denyTrace, err := FlowDemoTrace("deny")
	if err != nil {
		t.Fatal(err)
	}
	if denyTrace.Outcome != "BLOCKED" {
		t.Fatalf("flow-demo deny outcome = %q, want BLOCKED", denyTrace.Outcome)
	}
}

func TestCLIMintDevRefusesOverwriteAndEnforcesMode(t *testing.T) {
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("first mint-dev exit %d", code)
	}
	signerPath := filepath.Join(dir, "signer.pem")
	info, err := os.Stat(signerPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("signer.pem perm = %o, want 600", perm)
	}
	// Rerun without --force must refuse and leave keys untouched.
	before, _ := os.ReadFile(signerPath)
	if _, errOut, code := runCLI(t, "mint-dev", "--out", dir); code == 0 {
		t.Fatalf("rerun without --force succeeded (stderr=%s)", errOut)
	}
	after, _ := os.ReadFile(signerPath)
	if string(before) != string(after) {
		t.Fatal("refused rerun still overwrote signer.pem")
	}
	// Pre-loosen the mode; --force rerun must restore 0600.
	if err := os.Chmod(signerPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "mint-dev", "--out", dir, "--force"); code != 0 {
		t.Fatalf("--force rerun exit %d", code)
	}
	info, _ = os.Stat(signerPath)
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("signer.pem perm after --force = %o, want 600", perm)
	}
	// Strict --minutes parsing.
	for _, bad := range []string{"60x", "0", "-5", "99999"} {
		if _, _, code := runCLI(t, "mint-dev", "--out", t.TempDir(), "--minutes", bad); code == 0 {
			t.Fatalf("--minutes %q accepted, want rejection", bad)
		}
	}
	// Delegation expiry lands in the future.
	data, err := os.ReadFile(filepath.Join(dir, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	d, err := DelegationFromMap(AsMap(value))
	if err != nil {
		t.Fatal(err)
	}
	exp, err := time.Parse(timeLayout, d.ExpiresAt)
	if err != nil {
		t.Fatalf("expires_at %q unparseable: %v", d.ExpiresAt, err)
	}
	if !exp.After(dateTimeNow()) {
		t.Fatalf("delegation already expired at %s", d.ExpiresAt)
	}
}

func TestCLIMintDevLoadsInWrapper(t *testing.T) {
	dir := t.TempDir()
	out, errOut, code := runCLI(t, "mint-dev", "--out", dir)
	if code != 0 {
		t.Fatalf("mint-dev exit %d: stdout=%s stderr=%s", code, out, errOut)
	}
	for _, name := range []string{"signer.pem", "root.pem", "delegations.jsonl", "profile.json", "mcp.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("empty %s", name)
		}
	}
	wrapper, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("minted config does not load in wrapper: %v", err)
	}
	if wrapper == nil || len(wrapper.config.Chain) != 1 {
		t.Fatalf("expected one delegation in wrapper chain, got %+v", wrapper)
	}
	if !strings.Contains(errOut, "NOT FOR PRODUCTION") {
		t.Fatalf("expected dev-key warning on stderr, got %q", errOut)
	}
}

func TestCLIVersionUsesBuildVersion(t *testing.T) {
	old := BuildVersion
	BuildVersion = "v9.9.9-test"
	defer func() { BuildVersion = old }()

	out, _, code := runCLI(t, "version")
	if code != 0 {
		t.Fatalf("version exit %d: %s", code, out)
	}
	if !strings.Contains(out, "v9.9.9-test") {
		t.Fatalf("version did not use BuildVersion: %s", out)
	}
}

func TestCLICommands(t *testing.T) {
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "bundle.json")

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"version", []string{"version"}, "agentid"},
		{"profile", []string{"profile"}, "digest="},
		{"demo", []string{"demo"}, "Four questions"},
		{"unknown", []string{"nope"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, _, code := runCLI(t, tc.args...)
			if code != 0 && tc.name != "unknown" {
				t.Fatalf("exit %d: %s", code, out)
			}
			if tc.want != "" && !strings.Contains(out, tc.want) {
				t.Fatalf("missing %q in %s", tc.want, out)
			}
		})
	}

	out, _, code := runCLI(t, "evidence", "export", "--demo", "--out", bundlePath)
	if code != 0 || !strings.Contains(out, "wrote") {
		t.Fatalf("evidence export failed: %d %s", code, out)
	}
	out, _, code = runCLI(t, "evidence", "verify", "--self-consistent", "--file", bundlePath)
	if code != 0 || !strings.Contains(out, "VERIFIED") {
		t.Fatalf("evidence verify failed: %d %s", code, out)
	}
}
