package agentid

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func promoteFixture(t *testing.T) (sinkDir, mandatePath, toolsPath string) {
	t.Helper()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	sinkDir = t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	sinkCall(t, wrapper)
	dir := t.TempDir()
	mandate := v1Mandate(map[string]any{
		"agent_id":  "support-refund-agent",
		"principal": map[string]any{"kind": "human", "issuer": "https://accounts.example.com", "subject": "acme-support"},
		"allow": map[string]any{"permissions": []any{
			map[string]any{"effect": "write", "action": "ad.credit.purchase", "system": "meta-ads"},
		}},
	})
	mandateData, _ := json.Marshal(mandate)
	mandatePath = filepath.Join(dir, "mandate.json")
	if err := os.WriteFile(mandatePath, mandateData, 0o644); err != nil {
		t.Fatal(err)
	}
	tools := []any{
		map[string]any{"name": "purchase", "action": "ad.credit.purchase", "system": "meta-ads",
			"resource_type": "ad_credit_account", "resource_id_field": "account",
			"allowed_args": []string{"amount", "currency"}, "stage": "side_effect", "provenance": "trusted",
			"credential_env": "PROMOTE_TOKEN", "downstream_url": downstream.URL, "downstream_method": "POST"},
	}
	toolsData, _ := json.Marshal(tools)
	toolsPath = filepath.Join(dir, "tools.json")
	if err := os.WriteFile(toolsPath, toolsData, 0o644); err != nil {
		t.Fatal(err)
	}
	return sinkDir, mandatePath, toolsPath
}

func TestPromoteWritesVersionedMandateThatCompiles(t *testing.T) {
	t.Setenv("PROMOTE_TOKEN", "promote-secret")
	sinkDir, mandatePath, toolsPath := promoteFixture(t)
	out := filepath.Join(t.TempDir(), "promoted.json")
	stdout, errOut, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme")
	if code != 0 {
		t.Fatalf("promote exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var promoted Mandate
	if err := json.Unmarshal(data, &promoted); err != nil {
		t.Fatal(err)
	}
	if promoted.Version != 2 {
		t.Fatalf("promoted version=%d want 2 (one version above the fixture)", promoted.Version)
	}
	if promoted.PrevVersionHash == "" {
		t.Fatal("promoted mandate has no prev_version_hash; the version chain is broken")
	}
	if promoted.Promoted == nil || promoted.Promoted.Stage != "approved-writes" || promoted.Promoted.Approver != "alice@acme" {
		t.Fatalf("promotion record = %+v", promoted.Promoted)
	}
	if promoted.Promoted.Receipts < 1 || promoted.Promoted.SinkHead == "" {
		t.Fatalf("promotion evidence missing: %+v", promoted.Promoted)
	}
	// The promotion record is legacy operator metadata outside the v1 schema;
	// the v1 mandate itself must compile and load.
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "promoted")
	cleanData, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	cleanPath := filepath.Join(t.TempDir(), "promoted.v1.json")
	if err := os.WriteFile(cleanPath, cleanData, 0o644); err != nil {
		t.Fatal(err)
	}
	compileAndLoad(t, cleanPath, toolsPath, filepath.Join(t.TempDir(), "compiled"))
}

func TestPromoteRequiresApproverAndValidChain(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	out := filepath.Join(t.TempDir(), "promoted.json")
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes"); code == 0 {
		t.Fatal("promote without --approver succeeded")
	}
	// Tamper sink chain → promote must refuse.
	sinkFile := filepath.Join(sinkDir, "receipts.jsonl")
	data, err := os.ReadFile(sinkFile)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(data), `"action":"ad.credit.purchase"`, `"action":"ad.credit.purchaseX"`, 1)
	if tampered == string(data) {
		tampered = string(data) + "{\"bogus\":true}\n"
	}
	if err := os.WriteFile(sinkFile, []byte(tampered), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme"); code == 0 {
		t.Fatal("promote accepted tampered sink chain")
	}
}

func TestPromoteGatesMinReceiptsAndShadowReport(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	out := filepath.Join(t.TempDir(), "promoted.json")
	// Min-receipts gate: sink has 2 receipts (act+result), demand 3.
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme", "--min-receipts", "3"); code == 0 {
		t.Fatal("promote accepted below-minimum receipt count")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("gated promote wrote output (stat err=%v)", err)
	}
	// Missing shadow report file → refusal.
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme",
		"--shadow-report", filepath.Join(t.TempDir(), "missing.txt")); code == 0 {
		t.Fatal("promote accepted missing shadow report")
	}
	// Present shadow report → hash recorded in promotion record.
	reportPath := filepath.Join(t.TempDir(), "shadow.txt")
	report := []byte("would-deny diff: 0 critical\n")
	if err := os.WriteFile(reportPath, report, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme",
		"--min-receipts", "2", "--shadow-report", reportPath); code != 0 {
		t.Fatalf("promote with gates satisfied exit %d", code)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var promoted Mandate
	if err := json.Unmarshal(data, &promoted); err != nil {
		t.Fatal(err)
	}
	wantSHA := fmt.Sprintf("%x", sha256.Sum256(report))
	if promoted.Promoted == nil || promoted.Promoted.ShadowReportSHA != wantSHA {
		t.Fatalf("shadow sha = %+v want %s", promoted.Promoted, wantSHA)
	}
}

func TestPromoteDualSignoffAndCanary(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	out := filepath.Join(t.TempDir(), "promoted.json")
	base := []string{"receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme"}
	// Same-person dual signoff must refuse.
	if _, _, code := runCLI(t, append(append([]string{}, base...), "--co-approver", "alice@acme")...); code == 0 {
		t.Fatal("self-dual-signoff accepted")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("refused promotion wrote output (stat err=%v)", err)
	}
	// Distinct co-approver + canary window records both.
	args := append(append([]string{}, base...), "--co-approver", "bob@acme", "--canary-hours", "24")
	if _, errOut, code := runCLI(t, args...); code != 0 {
		t.Fatalf("dual-signoff promote exit %d stderr=%s", code, errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var promoted Mandate
	if err := json.Unmarshal(data, &promoted); err != nil {
		t.Fatal(err)
	}
	if promoted.Promoted == nil || promoted.Promoted.CoApprover != "bob@acme" {
		t.Fatalf("co-approver record = %+v", promoted.Promoted)
	}
	canaryUntil, err := time.Parse(timeLayout, promoted.Promoted.CanaryUntil)
	if err != nil {
		t.Fatalf("canary_until %q unparseable: %v", promoted.Promoted.CanaryUntil, err)
	}
	now := dateTimeNow()
	if !canaryUntil.After(now) || canaryUntil.After(now.Add(25*time.Hour)) {
		t.Fatalf("canary_until %s outside (now, now+25h]", canaryUntil)
	}
}
