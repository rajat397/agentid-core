package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// P8-R01/R02: a fully predicated path grades G2; egress evidence is required
// for G3 and is never inferred upward.
func TestP8CoverageGradesNeverInferredUpward(t *testing.T) {
	cfg := p8TestConfig()
	report := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if len(report.Paths) != 1 || report.Paths[0].Grade != "G2" || report.Grade != "G2" {
		t.Fatalf("expected G2 report, got %+v", report)
	}
	if report.EvidenceDigest == "" {
		t.Fatal("report missing evidence digest")
	}
	if !strings.Contains(report.GradeBasis, "code-verified") {
		t.Fatalf("G2 grade basis not labelled: %q", report.GradeBasis)
	}
	egress := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", EgressDigest: "sha256:" + strings.Repeat("a", 64), ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if egress.Paths[0].Grade != "G3" || egress.Grade != "G3" {
		t.Fatalf("egress evidence did not yield G3: %+v", egress)
	}
	confined := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", EgressDigest: "sha256:" + strings.Repeat("a", 64), OSConfDigest: "sha256:" + strings.Repeat("b", 64), ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if confined.Paths[0].Grade != "G4" {
		t.Fatalf("os evidence did not yield G4: %+v", confined.Paths[0])
	}
	// Arbitrary operator strings are not evidence (format-verified).
	bogus := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", EgressDigest: "trust-me", OSConfDigest: "also-fake", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if bogus.Paths[0].Grade != "G2" {
		t.Fatalf("arbitrary evidence strings inferred above G2: %+v", bogus.Paths[0])
	}
	// OS evidence without egress stays G2 (ladder is strict).
	onlyOS := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", OSConfDigest: "sha256:" + strings.Repeat("b", 64), ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if onlyOS.Paths[0].Grade != "G2" {
		t.Fatalf("OS-only evidence inferred above G2: %+v", onlyOS.Paths[0])
	}
}

// P8-R10/NC1: an alternate credential in the agent environment grade-fails
// the path; it is never passed.
func TestP8AlternateCredentialGradeFailsPath(t *testing.T) {
	cfg := p8TestConfig()
	report := GenerateCoverageReport(cfg, CoverageEvidence{
		Owner:                    "ops",
		AlternateCredentialNames: []string{"META_ADS_SECRET"},
	})
	if len(report.Paths) != 0 || len(report.Uncovered) != 1 {
		t.Fatalf("expected one uncovered path, got paths=%v uncovered=%v", report.Paths, report.Uncovered)
	}
	if !strings.Contains(strings.Join(report.Uncovered[0].Missing, ","), "no_alternate_credential") {
		t.Fatalf("uncovered missing predicate not named: %+v", report.Uncovered[0])
	}
	if report.Uncovered[0].Owner != "ops" {
		t.Fatalf("uncovered owner = %q", report.Uncovered[0].Owner)
	}
}

// P8-R05/NC4: a child-forward consequential tool appears UNCOVERED (never
// silently absent); read-only tools are excluded with a reason.
func TestP8UncoveredAndExcludedPathsListed(t *testing.T) {
	cfg := p8TestConfig()
	cfg.Tools = append(cfg.Tools,
		ToolMapping{Name: "local_write", Action: "doc.write", System: "local", Stage: StageSideEffect},
		ToolMapping{Name: "lookup", Action: "doc.read", System: "local", Stage: StageRead,
			DownstreamURL: "http://127.0.0.1:9/read", CredentialEnv: "READ_SECRET"},
	)
	report := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	foundUncovered := false
	for _, u := range report.Uncovered {
		if u.Harness == "mcp" && u.Tool == "local_write" && u.Owner == "ops" {
			foundUncovered = true
		}
	}
	if !foundUncovered {
		t.Fatalf("child-forward consequential tool not UNCOVERED: %+v", report)
	}
	foundExcluded := false
	for _, e := range report.Excluded {
		if e.Tool == "lookup" {
			foundExcluded = true
		}
	}
	if !foundExcluded {
		t.Fatalf("read-only tool not in excluded list: %+v", report.Excluded)
	}
}

// P8-R04/NC2 + NB-E004: group/world-writable gate config and config-digest
// pin mismatch both refuse startup.
func TestP8StartupRefusals(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0666); err != nil {
		t.Fatal(err)
	}
	cfg := p8TestConfig()
	cfg.ConfigPath = cfgPath
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("world-writable config not refused (NB-E003): %v", err)
	}
	if err := os.Chmod(cfgPath, 0600); err != nil {
		t.Fatal(err)
	}
	cfg.ConfigDigestPin = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("digest pin mismatch not refused (NB-E004): %v", err)
	}
	cfg.ConfigDigestPin = EffectiveConfigDigest(cfg)
	if _, err := NewMCPWrapper(cfg); err != nil && strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("matching pin refused by integrity check: %v", err)
	}
}

// P8-R07: receipts carry the effective config digest as policy_digest.
func TestP8ReceiptCarriesPolicyDigest(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	configDigest := EffectiveConfigDigest(w.config)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 2000, "currency": "USD"}},
	})
	_ = resp
	found := false
	for _, receipt := range w.ledger.Receipts {
		if stringField(receipt.Decision, "policy_digest") == configDigest && configDigest != "" {
			found = true
		}
	}
	if !found {
		for _, receipt := range w.ledger.Receipts {
			t.Logf("receipt decision: %+v wrapperDigest=%s testDigest=%s", receipt.Decision, w.configDigest, configDigest)
		}
		t.Fatalf("no receipt carried policy_digest=%s", configDigest)
	}
}

// P8-R08/R03: child env scrub removes configured credential names (and
// credential-shaped names); inspection reports names only, never values.
func TestP8EnvScrubAndInspect(t *testing.T) {
	env := []string{"PATH=/bin", "META_ADS_SECRET=hunter2", "HOME=/home/x", "AWS_TOKEN=tok", "GENERIC_SECRET=s"}
	scrubbed := ScrubChildEnv(env, []string{"META_ADS_SECRET"})
	joined := strings.Join(scrubbed, "\n")
	if strings.Contains(joined, "META_ADS_SECRET") || strings.Contains(joined, "AWS_TOKEN") || strings.Contains(joined, "GENERIC_SECRET") {
		t.Fatalf("credential material survived scrub: %s", joined)
	}
	if !strings.Contains(joined, "PATH=/bin") || !strings.Contains(joined, "HOME=/home/x") {
		t.Fatalf("non-secret env lost in scrub: %s", joined)
	}
	found := InspectEnvironmentForSecrets(env, []string{"META_ADS_SECRET", "ABSENT_NAME"})
	if len(found) != 1 || found[0] != "META_ADS_SECRET" {
		t.Fatalf("inspection found %v", found)
	}
	if strings.Contains(strings.Join(found, ","), "hunter2") {
		t.Fatal("inspection leaked a secret value")
	}
}

func p8TestConfig() MCPWrapperConfig {
	return MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "purchase", Action: "ad.credit.purchase", System: "meta-ads",
			Stage: StageSideEffect, DownstreamURL: "http://127.0.0.1:9/post",
			CredentialEnv: "META_ADS_SECRET",
		}},
	}
}

// P8-R06: shadow never executes an irreversible effect class, even when the
// action is otherwise valid.
func TestP8ShadowRefusesIrreversibleClass(t *testing.T) {
	w, calls, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.Tools[0].Effect = "spend"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := shadow.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("shadow executed a spend-class action")
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatalf("downstream hits = %d, want 0", atomic.LoadInt64(calls))
	}
}

// P8-R06: an expired shadow trial behaves as enforce for denied results
// (no forwarding), while a live shadow trial still forwards once.
func TestP8ExpiredShadowDoesNotForward(t *testing.T) {
	var hits int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	t.Setenv("P8_SHADOW_SECRET", "s")
	issuer, issuerPub := newSigner(t, "p8_shadow_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"max_amount":  map[string]any{"value": "50.00", "currency": "USD"},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	gateSigner, _ := newSigner(t, "p8_shadow_gate")
	build := func(expires string) *MCPWrapper {
		cfg := MCPWrapperConfig{
			Mode: OperatorModeShadow, ShadowExpiresAt: expires,
			Tools: []ToolMapping{{
				Name: "do_x", Action: "x.do", System: "sys", Stage: StageSideEffect, Effect: "write",
				Provenance: ProvenanceTrusted, DownstreamURL: downstream.URL,
				DownstreamMethod: "POST", CredentialEnv: "P8_SHADOW_SECRET",
				AllowedArgs:  []string{"thing_id", "amount", "currency"},
				ResourceType: "thing", ResourceIDField: "thing_id",
			}},
			Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
			Signer: gateSigner,
		}
		w, err := NewMCPWrapper(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	call := func(w *MCPWrapper) {
		w.HandleRPC(context.Background(), map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": "do_x", "arguments": map[string]any{"thing_id": "t1", "amount": 100, "currency": "USD"}},
		})
	}
	// Live shadow forwards the denied (over-max) result once.
	call(build(""))
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("live shadow did not forward once: hits=%d", atomic.LoadInt64(&hits))
	}
	// Expired shadow behaves as enforce: denied results never forward.
	call(build("2020-01-01T00:00:00Z"))
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("expired shadow forwarded downstream: hits=%d", atomic.LoadInt64(&hits))
	}
}

// P8-R07 (adversarial finding 3): security-relevant config fields are inside
// the effective digest (fleet downgrade and budget-key tamper are visible).
func TestP8DigestCoversFleetAndBudgetKey(t *testing.T) {
	base := p8TestConfig()
	base.Tools[0].BudgetKey = "ads"
	digest := EffectiveConfigDigest(base)
	flipped := base
	flipped.Fleet = "production"
	if EffectiveConfigDigest(flipped) == digest {
		t.Fatal("fleet flip did not change effective config digest")
	}
	flipped.Fleet = base.Fleet
	flipped.Tools = append([]ToolMapping{}, base.Tools...)
	flipped.Tools[0].BudgetKey = "other"
	if EffectiveConfigDigest(flipped) == digest {
		t.Fatal("budget-key tamper did not change effective config digest")
	}
}

// P8-R07 (adversarial finding 4): reload propagates the candidate digest and
// integrity state; receipts then carry the new policy digest.
func TestP8ReloadPropagatesConfigDigest(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	oldDigest := w.configDigest
	cfg := w.config
	cfg.Tools = append(append([]ToolMapping{}, cfg.Tools...), ToolMapping{
		Name: "extra", Action: "extra.do", System: "sys", Stage: StageRead,
	})
	candidate, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.applyReload(candidate); err != nil {
		t.Fatal(err)
	}
	if w.configDigest == oldDigest || w.configDigest != EffectiveConfigDigest(w.config) {
		t.Fatalf("reload digest stale: wrapper=%s effective=%s old=%s",
			w.configDigest, EffectiveConfigDigest(w.config), oldDigest)
	}
}

// P8-R06 (adversarial finding 5): shadow never executes a child-forward
// (uncovered) tool, even when the action is otherwise valid.
func TestP8ShadowBlocksChildForwardTool(t *testing.T) {
	w, calls, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.Tools[0].DownstreamURL = ""
	cfg.Tools[0].CredentialEnv = ""
	cfg.Tools[0].Effect = "spend"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := shadow.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil {
		t.Fatal("shadow executed a child-forward irreversible tool")
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatalf("downstream hits = %d, want 0", atomic.LoadInt64(calls))
	}
}

// P8-R01 (adversarial finding 2): a read-stage tool with a spend effect is
// consequential, never excluded.
func TestP8ReadStageSpendEffectIsConsequential(t *testing.T) {
	cfg := p8TestConfig()
	cfg.Tools[0].Stage = StageRead
	cfg.Tools[0].Effect = "spend"
	report := GenerateCoverageReport(cfg, CoverageEvidence{Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}})
	if len(report.Excluded) != 0 {
		t.Fatalf("read+spend tool excluded as non-consequential: %+v", report.Excluded)
	}
	if len(report.Paths) != 1 {
		t.Fatalf("read+spend tool not classified as a covered path: %+v", report)
	}
}

// P8-R05 (adversarial round-2 finding 1/4): doctor coverage emits a generated
// UNCOVERED record when the config refuses to load, and pure JSON on stdout
// when the deployment is clean.
func TestP8DoctorCoverageLoadRefusalAndCleanRun(t *testing.T) {
	t.Setenv("TEST_TOKEN", "doctor-fixture-token")
	dir := compileBundleDir(t)
	cleanPath := filepath.Join(dir, "mcp.json")
	var stdout, stderr strings.Builder
	code := cmdDoctorCoverage(cleanPath, "ops", "", "", &stdout, &stderr)
	if code != 0 {
		t.Fatalf("clean doctor coverage exit=%d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	var report CoverageReport
	if err := json.Unmarshal([]byte(stdout.String()), &report); err != nil {
		t.Fatalf("doctor coverage stdout is not pure JSON: %v", err)
	}
	if report.Grade == "" || report.EvidenceDigest == "" {
		t.Fatalf("clean report incomplete: %+v", report)
	}
	// Pin mismatch: tamper a tool name in the file -> digest mismatch on load.
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		tools := cfg["tools"].([]any)
		tools[0].(map[string]any)["name"] = "tampered_tool"
	})
	stdout.Reset()
	stderr.Reset()
	code = cmdDoctorCoverage(cleanPath, "ops", "", "", &stdout, &stderr)
	if code != 1 {
		t.Fatalf("pin-mismatch doctor coverage exit=%d, want 1", code)
	}
	report = CoverageReport{}
	if err := json.Unmarshal([]byte(stdout.String()), &report); err != nil {
		t.Fatalf("load-refusal stdout is not a JSON report: %v (%s)", err, stdout.String())
	}
	if report.Grade != "UNCOVERED" || len(report.Uncovered) == 0 {
		t.Fatalf("load-refusal report not UNCOVERED: %+v", report)
	}
}

// P8-R05/NB-E005 (adversarial finding 4): a hook binary removed mid-run makes
// the wrapper deny at call time.
func TestP8HookBinaryRemovedMidRunDenies(t *testing.T) {
	dir := t.TempDir()
	hookPath := filepath.Join(dir, "agentid-hook")
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n"), 0755); err != nil {
		t.Fatal(err)
	}
	w, calls, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.HookBinary = hookPath
	gate, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(hookPath); err != nil {
		t.Fatal(err)
	}
	resp := gate.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil || !strings.Contains(stringField(AsMap(resp["error"]), "message"), "NB-E005") {
		t.Fatalf("missing hook binary not denied at call time: %v", resp)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatalf("downstream executed without hook binary: hits=%d", atomic.LoadInt64(calls))
	}
}

// P8-R06 (adversarial finding 4): an unclassified-effect tool is blocked in
// shadow (fail closed), never forwarded as reversible.
func TestP8ShadowBlocksUnclassifiedEffect(t *testing.T) {
	w, calls, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.Tools[0].Effect = ""
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := shadow.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil || !strings.Contains(stringField(AsMap(resp["error"]), "message"), "unclassified") {
		t.Fatalf("unclassified shadow tool not blocked: %v", resp)
	}
	if atomic.LoadInt64(calls) != 0 {
		t.Fatalf("unclassified shadow tool executed: hits=%d", atomic.LoadInt64(calls))
	}
}

// P8-R04 (adversarial finding 4): a missing gate config file fails closed at
// startup (stat error is a refusal, not a pass).
func TestP8StartupRefusesMissingConfigFile(t *testing.T) {
	cfg := p8TestConfig()
	cfg.ConfigPath = filepath.Join(t.TempDir(), "does-not-exist.json")
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("missing config file not refused fail-closed: %v", err)
	}
}

// P8-R07 (adversarial finding 2): a profile weakening changes the digest.
func TestP8DigestCoversProfile(t *testing.T) {
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	weakened := base
	weakened.Profile = mcpTestProfile()
	weakened.Profile.AllowUnapprovedSideEffect = true
	if EffectiveConfigDigest(weakened) == digest {
		t.Fatal("profile weakening did not change effective config digest")
	}
}

// P8-R07 (adversarial round-3 finding 1): attestation freshness and
// unknown-effect rule content are inside the effective digest.
func TestP8DigestCoversAttestationAgeAndUnknownRule(t *testing.T) {
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	flipped := base
	flipped.MaxAttestationAgeSeconds = 300
	if EffectiveConfigDigest(flipped) == digest {
		t.Fatal("max_attestation_age_seconds flip did not change digest")
	}
	flipped.MaxAttestationAgeSeconds = base.MaxAttestationAgeSeconds
	flipped.UnknownEffectRule = &UnknownEffectRule{ApproverRole: "finance-lead", Dual: true}
	if EffectiveConfigDigest(flipped) == digest {
		t.Fatal("unknown-effect rule content did not change digest")
	}
}

// P8-R07 (adversarial round-4 findings 3/5): recertify window, break-glass
// role, bundle TTL and profile URI flips are all digest-visible; an
// undigestible profile digests as an explicit marker, never empty.
func TestP8DigestCoversRecertifyBreakGlassTTLAndURI(t *testing.T) {
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	flips := []struct {
		name   string
		mutate func(cfg *MCPWrapperConfig)
	}{
		{"recertify", func(c *MCPWrapperConfig) { c.RecertifyEvery = 24 * time.Hour }},
		{"breakglass", func(c *MCPWrapperConfig) {
			c.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
		}},
		{"bundlettl", func(c *MCPWrapperConfig) { c.BundleTTL = 720 * time.Hour }},
		{"profileuri", func(c *MCPWrapperConfig) { c.Profile.URI = "vio:profile:v2" }},
	}
	for _, flip := range flips {
		mutated := base
		flip.mutate(&mutated)
		if EffectiveConfigDigest(mutated) == digest {
			t.Fatalf("%s flip did not change digest", flip.name)
		}
	}
	bgBase := base
	bgBase.BreakGlassRule = &BreakGlassRule{Role: "oncall", Dual: true, ReviewRequired: true}
	bgDigest := EffectiveConfigDigest(bgBase)
	bgBase.BreakGlassRule.Role = "other-role"
	if EffectiveConfigDigest(bgBase) == bgDigest {
		t.Fatal("break-glass role flip did not change digest (role not isolated)")
	}
	broken := base
	broken.Profile.TypeProfile = map[string]any{"bad": make(chan int)}
	if EffectiveConfigDigest(broken) == digest {
		t.Fatal("undigestible profile did not change digest (silent empty marker)")
	}
	if EffectiveConfigDigest(broken) == EffectiveConfigDigest(p8TestConfig()) {
		t.Fatal("undigestible profile collides with valid-profile digest path")
	}
	if got := configDigestInputForConfig(broken).ProfileDigest; got != "sha256:profile-undigestible" {
		t.Fatalf("undigestible profile marker = %q, want sha256:profile-undigestible", got)
	}
}
