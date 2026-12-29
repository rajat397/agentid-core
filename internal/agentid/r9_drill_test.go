package agentid

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R9 slice (d): timed incident drill over the shipped operator
// surfaces — drift signal → steward draft → compile → kill-switch →
// break-glass open/close. Elapsed per step is logged (reported, not
// asserted against an invented bound); every step's artifact/state is
// asserted. Fixture operator only — the stranger-with-a-clock
// criterion remains external evidence under R10.
func TestIncidentDrillTimed(t *testing.T) {
	step := func(name string, fn func()) {
		start := time.Now()
		fn()
		t.Logf("drill step %-28s %s", name, time.Since(start).Round(time.Millisecond))
	}
	dir := stewardFixtureDir(t, driftRegs)
	mandateData, err := json.Marshal(v1Mandate(nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mandate.json"), mandateData, 0o600); err != nil {
		t.Fatal(err)
	}
	// (1) Drift signal.
	var reportOut string
	step("steward report (drift)", func() {
		out, _, code := runCLI(t, "steward", "report", "--registrations", dir,
			"--tools", filepath.Join(dir, "tools.json"), "--mandate", filepath.Join(dir, "mandate.json"))
		if code != 1 || !strings.Contains(out, "sha256:bbb") {
			t.Fatalf("drift step: exit=%d out=%s", code, out)
		}
		reportOut = out
	})
	_ = reportOut
	// (2) Steward draft (unsigned, machine-written).
	outDir := filepath.Join(dir, "drafts")
	step("steward draft", func() {
		_, errOut, code := runCLI(t, "steward", "draft", "--registrations", dir,
			"--tools", filepath.Join(dir, "tools.json"), "--mandate", filepath.Join(dir, "mandate.json"),
			"--out", outDir)
		if code != 0 {
			t.Fatalf("draft step: exit=%d stderr=%s", code, errOut)
		}
	})
	// (3) Compile the draft pair through the existing path.
	step("compile draft", func() {
		if _, _, err := CompileMandate(filepath.Join(outDir, "mandate.draft.json"),
			filepath.Join(outDir, "tools.draft.json"), filepath.Join(dir, "compiled")); err != nil {
			t.Fatalf("compile step: %v", err)
		}
	})
	// (3b) Enforce: the compiled draft gate decides a call (receipt minted).
	step("load+decide compiled gate", func() {
		wrapper, err := LoadMCPWrapper(filepath.Join(dir, "compiled", "mcp.json"))
		if err != nil {
			t.Fatalf("load compiled gate: %v", err)
		}
		request, _ := DecodeJSON(MCPRequestJSON(1, "purchase_ads", map[string]any{"account": "a", "amount": 1, "currency": "USD"}))
		resp := wrapper.HandleRPC(context.Background(), AsMap(request))
		if AsMap(resp["result"]) == nil && AsMap(resp["error"]) == nil {
			t.Fatalf("compiled gate must decide: %+v", resp)
		}
		if len(wrapper.ledger.Receipts) == 0 {
			t.Fatal("compiled gate minted no receipt")
		}
	})
	// (4) Kill-switch activate + reenable (distinct pinned keys).
	signers, trustedPath := p4cMakeCLISigners(t, dir, "dk1", "dk2")
	storeDir := filepath.Join(dir, "lifecycle")
	step("kill-switch activate", func() {
		_, errOut, code := runCLI(t, "lifecycle", "kill-switch", "activate",
			"--dir", storeDir, "--scope", "fleet",
			"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "alice",
			"--key", signers[0].privPath, "--kid", signers[0].kid)
		if code != 0 {
			t.Fatalf("kill-switch step: exit=%d stderr=%s", code, errOut)
		}
	})
	step("kill-switch reenable", func() {
		_, errOut, code := runCLI(t, "lifecycle", "kill-switch", "reenable",
			"--dir", storeDir, "--scope", "fleet",
			"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "bob",
			"--key", signers[1].privPath, "--kid", signers[1].kid, "--trusted-keys", trustedPath)
		if code != 0 {
			t.Fatalf("reenable step: exit=%d stderr=%s", code, errOut)
		}
	})
	// (5) Break-glass request→grant→activate→(expiry)→review→close.
	// 5s grant window: activate must land inside it even under full-suite
	// load (a 1s window flaked with LC-E005 expired-on-activate).
	expires := time.Now().Add(5 * time.Second).UTC().Format(time.RFC3339)
	drill := func(name string, args ...string) {
		step(name, func() {
			_, errOut, code := runCLI(t, args...)
			if code != 0 {
				t.Fatalf("%s: exit=%d stderr=%s", name, code, errOut)
			}
		})
	}
	drill("break-glass request", "lifecycle", "break-glass", "request", "--dir", storeDir, "--id", "drill-bg",
		"--scope", "system:meta-ads", "--role", "oncall", "--justification", "drill",
		"--expires-at", expires,
		"--by-kind", "human", "--by-issuer", "https://accounts.example.com", "--by-subject", "requester")
	drill("break-glass grant", "lifecycle", "break-glass", "grant", "--dir", storeDir, "--id", "drill-bg",
		"--trusted-keys", trustedPath,
		"--signer", signers[0].privPath, "--signer-kid", signers[0].kid, "--identity", "alice",
		"--signer", signers[1].privPath, "--signer-kid", signers[1].kid, "--identity", "bob")
	drill("break-glass activate", "lifecycle", "break-glass", "activate", "--dir", storeDir, "--id", "drill-bg",
		"--trusted-keys", trustedPath)
	// BeginReview transitions expired lazily itself; wait past the 5s
	// expiry (activate above landed well inside the window).
	time.Sleep(6 * time.Second)
	drill("break-glass begin-review", "lifecycle", "break-glass", "begin-review", "--dir", storeDir, "--id", "drill-bg",
		"--trusted-keys", trustedPath)
	drill("break-glass close", "lifecycle", "break-glass", "close", "--dir", storeDir, "--id", "drill-bg",
		"--trusted-keys", trustedPath, "--review-receipt", "rcp_drill_1")
	if _, err := os.Stat(filepath.Join(outDir, "mandate.draft.json")); err != nil {
		t.Fatalf("drill artifacts missing: %v", err)
	}
}
