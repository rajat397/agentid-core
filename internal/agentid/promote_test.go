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

// writeMandate rewrites the fixture mandate with v1 overrides.
func writeMandate(t *testing.T, path string, overrides map[string]any) {
	t.Helper()
	data, err := json.Marshal(v1Mandate(overrides))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// shadowEvidence builds the P1-R13 evidence document for the receipts
// already in sinkDir: the window spans them (from padded by one second so a
// same-second act/result pair still satisfies from < to), the count is the
// number of sink receipts inside it, and the artifact diff and verdict delta
// are present. override mutates the document so a test can make exactly one
// field wrong at a time.
func shadowEvidence(t *testing.T, sinkDir string, override func(map[string]any)) (path string, receipts int, from, to string) {
	t.Helper()
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.Receipts) == 0 {
		t.Fatal("sink has no receipts to shadow")
	}
	first, err := time.Parse(timeLayout, ledger.Receipts[0].IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	last, err := time.Parse(timeLayout, ledger.Receipts[len(ledger.Receipts)-1].IssuedAt)
	if err != nil {
		t.Fatal(err)
	}
	from = first.Add(-time.Second).Format(timeLayout)
	to = last.Format(timeLayout)
	receipts = len(ledger.Receipts)
	doc := map[string]any{
		"schema_version": 1,
		"stage":          "side_effect",
		"window":         map[string]any{"from": from, "to": to},
		"receipts":       receipts,
		"artifact_diff":  map[string]any{"mandate_digest": "sha256:beef", "bundle_digest": "sha256:f00d"},
		"verdict_delta":  map[string]any{"matched": receipts, "would_deny": 0, "would_allow": 0},
	}
	if override != nil {
		override(doc)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "shadow-report.json")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path, receipts, from, to
}

// promoteArgs is the minimum promotion that can pass the evidence gate.
func promoteArgs(sinkDir, mandatePath, out, reportPath string) []string {
	return []string{"receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme",
		"--shadow-report", reportPath}
}

func TestPromoteWritesVersionedMandateThatCompiles(t *testing.T) {
	t.Setenv("PROMOTE_TOKEN", "promote-secret")
	sinkDir, mandatePath, toolsPath := promoteFixture(t)
	reportPath, receipts, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	stdout, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...)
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
	if promoted.Promoted.ShadowReceipts != receipts {
		t.Fatalf("shadow receipt count = %d want %d", promoted.Promoted.ShadowReceipts, receipts)
	}
	// The promotion record is operator metadata outside the normative v1
	// schema; the v1 mandate itself must compile and load.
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
	reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	if _, _, code := runCLI(t, "receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--shadow-report", reportPath); code == 0 {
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
	if _, _, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...); code == 0 {
		t.Fatal("promote accepted tampered sink chain")
	}
}

func TestPromoteGatesMinReceiptsAndShadowReport(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	// Min-receipts gate: sink has 2 receipts (act+result), demand 3.
	if _, _, code := runCLI(t, append(promoteArgs(sinkDir, mandatePath, out, reportPath), "--min-receipts", "3")...); code == 0 {
		t.Fatal("promote accepted below-minimum receipt count")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("gated promote wrote output (stat err=%v)", err)
	}
	// Missing shadow report file → refusal.
	if _, _, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, filepath.Join(t.TempDir(), "missing.json"))...); code == 0 {
		t.Fatal("promote accepted missing shadow report")
	}
	// No shadow report at all → refusal: the promotion record would
	// reference neither a report digest nor a receipt count (P1-R13).
	args := []string{"receipts", "promote", "--sink", sinkDir, "--mandate", mandatePath,
		"--out", out, "--stage", "approved-writes", "--approver", "alice@acme"}
	_, errOut, code := runCLI(t, args...)
	if code != 2 {
		t.Fatalf("promote without shadow report exit=%d want 2 (usage)", code)
	}
	if !strings.Contains(errOut, "--shadow-report is required") {
		t.Fatalf("missing-shadow error is not clear: %s", errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("promote without shadow report wrote output (stat err=%v)", err)
	}
}

func TestPromoteAcceptsMatchingShadowEvidence(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	reportPath, receipts, from, to := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	if _, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...); code != 0 {
		t.Fatalf("promote with matching shadow evidence exit %d stderr=%s", code, errOut)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var promoted Mandate
	if err := json.Unmarshal(data, &promoted); err != nil {
		t.Fatal(err)
	}
	reportData, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	wantSHA := fmt.Sprintf("%x", sha256.Sum256(reportData))
	if promoted.Promoted == nil {
		t.Fatal("promotion record missing")
	}
	if promoted.Promoted.ShadowReportSHA != wantSHA {
		t.Fatalf("shadow report sha = %q want %q", promoted.Promoted.ShadowReportSHA, wantSHA)
	}
	if promoted.Promoted.ShadowReceipts != receipts {
		t.Fatalf("shadow receipts = %d want %d", promoted.Promoted.ShadowReceipts, receipts)
	}
	if promoted.Promoted.ShadowWindowFrom != from || promoted.Promoted.ShadowWindowTo != to {
		t.Fatalf("shadow window = [%s, %s] want [%s, %s]",
			promoted.Promoted.ShadowWindowFrom, promoted.Promoted.ShadowWindowTo, from, to)
	}
}

func TestPromoteRefusesInvalidShadowReport(t *testing.T) {
	window := func(from, to string) map[string]any { return map[string]any{"from": from, "to": to} }
	now := dateTimeNow()
	cases := []struct {
		name    string
		mutate  func(map[string]any)
		wantErr string
	}{
		{"count mismatch", func(doc map[string]any) { doc["receipts"] = doc["receipts"].(int) + 1 }, "receipts"},
		{"zero receipts", func(doc map[string]any) { doc["receipts"] = 0 }, "receipts"},
		{"window still open", func(doc map[string]any) {
			doc["window"] = window(now.Add(-time.Hour).Format(timeLayout), now.Add(time.Hour).Format(timeLayout))
		}, "window"},
		{"window reversed", func(doc map[string]any) {
			doc["window"] = window(now.Format(timeLayout), now.Add(-time.Hour).Format(timeLayout))
		}, "window"},
		{"window unparseable", func(doc map[string]any) { doc["window"] = window("yesterday", "today") }, "window"},
		{"unsupported schema", func(doc map[string]any) { doc["schema_version"] = 2 }, "schema_version"},
		{"unknown field", func(doc map[string]any) { doc["extra"] = true }, "extra"},
		{"empty artifact diff", func(doc map[string]any) { doc["artifact_diff"] = map[string]any{} }, "artifact_diff"},
		{"negative verdict delta", func(doc map[string]any) {
			doc["verdict_delta"] = map[string]any{"matched": -1, "would_deny": 0, "would_allow": 0}
		}, "verdict_delta"},
		{"missing verdict delta", func(doc map[string]any) { delete(doc, "verdict_delta") }, "verdict_delta"},
		{"unknown stage", func(doc map[string]any) { doc["stage"] = "teleport" }, "stage"},
		{"stage below the mandate ceiling", func(doc map[string]any) { doc["stage"] = "read" }, "stage_ceiling"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sinkDir, mandatePath, _ := promoteFixture(t)
			reportPath, _, _, _ := shadowEvidence(t, sinkDir, tc.mutate)
			out := filepath.Join(t.TempDir(), "promoted.json")
			_, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...)
			if code == 0 {
				t.Fatalf("promote accepted an invalid shadow report (%s)", tc.name)
			}
			if !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("error does not name %q: %s", tc.wantErr, errOut)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("refused promotion wrote output (stat err=%v)", err)
			}
		})
	}
}

func TestPromoteRefusesIrreversibleEffectClasses(t *testing.T) {
	for _, effect := range []string{"spend", "delete", "deploy", "privilege", "export"} {
		t.Run(effect, func(t *testing.T) {
			sinkDir, mandatePath, _ := promoteFixture(t)
			writeMandate(t, mandatePath, map[string]any{"allow": map[string]any{"permissions": []any{
				map[string]any{"effect": effect, "action": "ad.credit.purchase", "system": "meta-ads"},
			}}})
			reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
			out := filepath.Join(t.TempDir(), "promoted.json")
			_, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...)
			if code == 0 {
				t.Fatalf("promotion accepted for irreversible effect %q", effect)
			}
			if !strings.Contains(errOut, "irreversible") || !strings.Contains(errOut, effect) {
				t.Fatalf("error does not name the irreversible class %q: %s", effect, errOut)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("refused promotion wrote output (stat err=%v)", err)
			}
		})
	}
}

func TestSimulateRefusesIrreversibleEffectClasses(t *testing.T) {
	sinkDir, mandatePath, toolsPath := promoteFixture(t)
	writeMandate(t, mandatePath, map[string]any{"allow": map[string]any{"permissions": []any{
		map[string]any{"effect": "spend", "action": "ad.credit.purchase", "system": "meta-ads"},
	}}})
	_, errOut, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir, "--mandate", mandatePath, "--tools", toolsPath)
	if code == 0 {
		t.Fatal("shadow simulation accepted an irreversible effect class")
	}
	if !strings.Contains(errOut, "irreversible") || !strings.Contains(errOut, "spend") {
		t.Fatalf("error does not name the irreversible class: %s", errOut)
	}
}

func TestPromoteBlocksUnelapsedCanary(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	stampCanary := func(until time.Time) {
		data, err := os.ReadFile(mandatePath)
		if err != nil {
			t.Fatal(err)
		}
		var mandate Mandate
		if err := json.Unmarshal(data, &mandate); err != nil {
			t.Fatal(err)
		}
		mandate.Promoted = &PromotionRecord{
			Stage:       "approved-writes",
			Approver:    "alice@acme",
			PromotedAt:  time.Now().UTC().Add(-2 * time.Hour).Format(timeLayout),
			CanaryUntil: until.UTC().Format(timeLayout),
		}
		data, err = json.Marshal(mandate)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(mandatePath, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// An open canary window blocks the next promotion.
	stampCanary(time.Now().Add(time.Hour))
	_, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...)
	if code == 0 {
		t.Fatal("promotion accepted while the previous canary window is still open")
	}
	if !strings.Contains(errOut, "canary") {
		t.Fatalf("error does not name the canary window: %s", errOut)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("blocked promotion wrote output (stat err=%v)", err)
	}
	// Once the window has elapsed, the same promotion is accepted.
	stampCanary(time.Now().Add(-time.Hour))
	if _, errOut, code := runCLI(t, promoteArgs(sinkDir, mandatePath, out, reportPath)...); code != 0 {
		t.Fatalf("promotion after the canary window exit %d stderr=%s", code, errOut)
	}
}

func TestPromotedV1MandateStaysReadableByMonitor(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	if _, errOut, code := runCLI(t, append(promoteArgs(sinkDir, mandatePath, out, reportPath), "--canary-hours", "24")...); code != 0 {
		t.Fatalf("promote with canary exit %d stderr=%s", code, errOut)
	}
	// The canary fields must round-trip: monitor reads the promoted v1
	// mandate and reports the window as still pending.
	stdout, errOut, code := runCLI(t, "receipts", "monitor", "--sink", sinkDir, "--mandate", out)
	if code != 2 {
		t.Fatalf("monitor on a fresh canary exit=%d want 2 (pending) stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "canary: pending") {
		t.Fatalf("missing pending verdict:\n%s", stdout)
	}
}

func TestPromoteDualSignoffAndCanary(t *testing.T) {
	sinkDir, mandatePath, _ := promoteFixture(t)
	reportPath, _, _, _ := shadowEvidence(t, sinkDir, nil)
	out := filepath.Join(t.TempDir(), "promoted.json")
	base := promoteArgs(sinkDir, mandatePath, out, reportPath)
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
