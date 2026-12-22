package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// simulateSink mints a mixed traffic set through a compiled wrapper and
// returns the sink dir plus the mandate/tools paths.
func simulateSink(t *testing.T) (sinkDir, mandatePath, toolsPath string) {
	t.Helper()
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(downstream.Close)
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath = compileFixtures(t, downstream.URL)
	// P8-R06 forbids shadow on irreversible effect classes and simulate is
	// the shadow step, so this fixture's purchase grant is rewritten from
	// spend to the reversible write. The spend refusal itself is covered by
	// TestSimulateRefusesIrreversibleEffectClasses.
	mandatePath = patchedMandate(t, mandatePath, func(doc map[string]any) {
		for _, raw := range AsSlice(AsMap(doc["allow"])["permissions"]) {
			grant := AsMap(raw)
			if stringField(grant, "action") == "ad.credit.purchase" {
				grant["effect"] = "write"
			}
		}
	})
	wrapper := compileAndLoad(t, mandatePath, toolsPath, t.TempDir())
	sinkDir = t.TempDir()
	wrapper.config.Ledger = &Ledger{SinkDir: sinkDir}
	rebuilt, err := NewMCPWrapper(wrapper.config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	call := func(name string, args map[string]any) {
		t.Helper()
		rebuilt.HandleRPC(ctx, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name, "arguments": args},
		})
	}
	call("lookup_ticket", map[string]any{"ticket_id": "t-1"})                                       // allowed read
	call("purchase_ads", map[string]any{"account": "acme", "amount": "400.00", "currency": "USD"})  // allowed under cap
	call("purchase_ads", map[string]any{"account": "acme", "amount": "1500.00", "currency": "USD"}) // denied: approval
	call("export_customers", map[string]any{"ticket_id": "t-1"})                                    // denied: deny list
	return sinkDir, mandatePath, toolsPath
}

func patchedMandate(t *testing.T, mandatePath string, mutate func(map[string]any)) string {
	t.Helper()
	data, err := os.ReadFile(mandatePath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	mutate(doc)
	patched, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "mandate.patched.json")
	if err := os.WriteFile(out, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReceiptsSimulateMatchesSameMandate(t *testing.T) {
	sinkDir, mandatePath, toolsPath := simulateSink(t)
	stdout, errOut, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir, "--mandate", mandatePath, "--tools", toolsPath)
	if code != 0 {
		t.Fatalf("simulate exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "would-deny 0") {
		t.Fatalf("same mandate must produce no would-deny diffs:\n%s", stdout)
	}
	if !strings.Contains(stdout, "replayed 4") {
		t.Fatalf("all minted receipts must be replayed:\n%s", stdout)
	}
}

func TestReceiptsSimulateTightenedMandateFlagsBreaking(t *testing.T) {
	sinkDir, mandatePath, toolsPath := simulateSink(t)
	// Side-effect tools are approval-gated in the compiled profile, so the
	// only recorded-allowed traffic is reads: dropping the lookup grant makes
	// the previously allowed lookup a breaking would-deny.
	tightened := patchedMandate(t, mandatePath, func(doc map[string]any) {
		allow := AsMap(doc["allow"])
		var kept []any
		for _, raw := range AsSlice(allow["permissions"]) {
			if stringField(AsMap(raw), "action") == "support.ticket.lookup" {
				continue
			}
			kept = append(kept, raw)
		}
		allow["permissions"] = kept
	})
	stdout, _, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir, "--mandate", tightened, "--tools", toolsPath)
	if code != 1 {
		t.Fatalf("tightened mandate exit=%d want 1 (breaking diffs) stdout=%s", code, stdout)
	}
	if !strings.Contains(stdout, "would-deny 1") {
		t.Fatalf("dropping the read system must flag the allowed lookup:\n%s", stdout)
	}
	if !strings.Contains(stdout, "would_deny") || !strings.Contains(stdout, "support.ticket.lookup") {
		t.Fatalf("diff example must name the class and action:\n%s", stdout)
	}
}

func TestReceiptsSimulateLoosenedMandateReportsWouldAllow(t *testing.T) {
	sinkDir, mandatePath, toolsPath := simulateSink(t)
	loosened := patchedMandate(t, mandatePath, func(doc map[string]any) {
		doc["deny"] = []string{}
	})
	stdout, _, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir, "--mandate", loosened, "--tools", toolsPath)
	if code != 0 {
		t.Fatalf("loosened mandate exit=%d want 0 (no breaking diffs) stdout=%s", code, stdout)
	}
	if !strings.Contains(stdout, "would-allow 1") {
		t.Fatalf("removing the deny list must flag the export as would-allow:\n%s", stdout)
	}
}

func TestReceiptsSimulateUsageAndErrors(t *testing.T) {
	sinkDir, mandatePath, toolsPath := simulateSink(t)
	if _, _, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir); code != 2 {
		t.Fatalf("missing mandate exit=%d want 2", code)
	}
	if _, _, code := runCLI(t, "receipts", "simulate", "--mandate", mandatePath); code != 2 {
		t.Fatalf("missing sink exit=%d want 2", code)
	}
	if _, _, code := runCLI(t, "receipts", "simulate", "--sink", sinkDir, "--mandate", filepath.Join(t.TempDir(), "nope.json"), "--tools", toolsPath); code != 1 {
		t.Fatalf("missing mandate file exit=%d want 1", code)
	}
}
