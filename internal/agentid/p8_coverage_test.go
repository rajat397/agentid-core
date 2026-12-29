package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	// Force the writable bits regardless of process umask (CI runners
	// use 022, which would strip WriteFile's 0666 to 0644).
	if err := os.Chmod(cfgPath, 0666); err != nil {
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
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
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
	call(build("2999-01-01T00:00:00Z"))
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
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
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
	// Doctor scans the process env checklist: start from a clean slate so
	// the host's own agent sockets/tokens do not grade-fail the fixture.
	t.Setenv("HOME", t.TempDir())
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if name != "TEST_TOKEN" && credentialShapedName(name) {
			original, had := os.LookupEnv(name)
			_ = os.Unsetenv(name)
			t.Cleanup(func() {
				if had {
					os.Setenv(name, original)
				}
			})
		}
	}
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
	if AsMap(resp["error"]) == nil || !strings.Contains(stringField(AsMap(resp["error"]), "message"), "denied_policy_unavailable") {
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
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Constructor now fills empty effects (fail-closed write); inject the
	// unclassified legacy shape at the snapshot to exercise the shadow guard.
	tools := shadow.toolSnapshot()
	tools[0].Effect = ""
	shadow.setToolSnapshot(tools)
	resp := shadow.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) == nil || !strings.Contains(stringField(AsMap(resp["error"]), "message"), "denied_indeterminate") {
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

// P8-B (no-feasible-skip): the trusted-approver flag and trusted key content
// are inside the effective digest.
func TestP8DigestCoversTrustedFlagAndKeys(t *testing.T) {
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	trusted := base
	trusted.RequireTrustedApprover = true
	if EffectiveConfigDigest(trusted) == digest {
		t.Fatal("RequireTrustedApprover flip not in digest")
	}
	keyed := base
	keyed.TrustedApproverKeys = map[string]string{"carol": "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAK++...\n-----END PUBLIC KEY-----"}
	if EffectiveConfigDigest(keyed) == digest {
		t.Fatal("trusted key content not in digest")
	}
	keyed2 := base
	keyed2.TrustedApproverKeys = map[string]string{"carol": "-----BEGIN PUBLIC KEY-----\nOTHER\n-----END PUBLIC KEY-----"}
	if EffectiveConfigDigest(keyed2) == EffectiveConfigDigest(keyed) {
		t.Fatal("trusted key swap not in digest")
	}
}

// P8-B: shadow mode without an expiry is refused at construction (time-box
// is mandatory, not optional), and a trial record is created.
func TestP8ShadowRequiresExpiryAndRecordsTrial(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	cfg.ShadowExpiresAt = ""
	if _, err := NewMCPWrapper(cfg); err == nil {
		t.Fatal("shadow without expiry constructed")
	}
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	trials := shadow.ShadowTrials()
	if len(trials) != 1 || trials[0].Status != "active" {
		t.Fatalf("shadow trial not recorded active: %+v", trials)
	}
	cfg.ShadowExpiresAt = "2000-01-01T00:00:00Z"
	expired, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	trials = expired.ShadowTrials()
	if len(trials) != 1 || trials[0].Status != "expired" {
		t.Fatalf("expired shadow trial status = %+v", trials)
	}
}

// P8-B: agent-UID writability and key-file writability are startup refusals.
func TestP8AgentUIDAndKeyPathWritability(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	keyPath := filepath.Join(dir, "signer.pem")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0666); err != nil {
		t.Fatal(err)
	}
	cfg := p8TestConfig()
	cfg.ConfigPath = cfgPath
	cfg.KeyPaths = []string{keyPath}
	cfg.AgentUID = os.Geteuid()
	cfg.AgentUIDSet = true
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("group/world-writable key path not refused: %v", err)
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}
	// Config owned by agent UID and owner-writable -> refused.
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("agent-owned writable config not refused: %v", err)
	}
	if err := os.Chmod(cfgPath, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath, 0400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	// A different agent UID owns nothing here: owner checks pass (the gate
	// binary/test binary is owned by the operator, not the agent).
	cfg.AgentUID = os.Geteuid() + 1
	if _, err := NewMCPWrapper(cfg); err != nil && strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("read-only non-agent-owned config refused: %v", err)
	}
}

// P8-B: credential checklist scan finds alternate material by env shape and
// known file paths, without reading file contents.
func TestP8CredentialChecklistScan(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".aws"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".aws", "credentials"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=/bin", "OTHER_TOKEN=abc", "META_ADS_SECRET=xyz"}
	findings := InspectCredentialChecklist(env, home, []string{"META_ADS_SECRET"})
	joined := strings.Join(findings, ",")
	if !strings.Contains(joined, "OTHER_TOKEN") {
		t.Fatalf("alternate env credential not found by shape: %v", findings)
	}
	if !strings.Contains(joined, ".aws/credentials") {
		t.Fatalf("known credential file not found: %v", findings)
	}
	if strings.Contains(joined, "META_ADS_SECRET") {
		t.Fatalf("configured gate credential flagged as alternate: %v", findings)
	}
}

// P8-B: G3 evidence must come from a real artifact file digest.
func TestP8EvidenceFileDigest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "egress-artifact.txt")
	content := []byte("egress allowlist: broker only\n")
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatal(err)
	}
	digest, err := EvidenceDigestForFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if digest != "sha256:"+DigestSHA256(content) {
		t.Fatalf("evidence file digest = %s want sha256:%s", digest, DigestSHA256(content))
	}
	if _, err := EvidenceDigestForFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing evidence file accepted")
	}
	cfg := p8TestConfig()
	report := GenerateCoverageReport(cfg, CoverageEvidence{
		Owner: "ops", ResolvedCredentialNames: []string{"META_ADS_SECRET"}, EgressDigest: digest,
	})
	if len(report.Paths) != 1 || report.Paths[0].Grade != "G3" {
		t.Fatalf("evidence-file digest did not yield G3: %+v", report)
	}
}

// P8-B (adversarial finding 1): compile-time trusted-approver wiring stamps
// a pin the loader accepts without manual pin deletion.
func TestP8CompileTrustedWiringRoundTrips(t *testing.T) {
	_, approverPub := newSigner(t, "p8_compile_approver")
	keysPath := filepath.Join(t.TempDir(), "approver-keys.json")
	doc, err := json.Marshal(map[string]string{"carol": string(approverPub)})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keysPath, doc, 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--trusted-approver-keys", keysPath, "--out", out); code != 0 {
		t.Fatalf("compile with trusted keys exit %d stderr=%s", code, errOut)
	}
	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("compiled trusted-wired config refused to load (pin prediction wrong): %v", err)
	}
	if !w.config.RequireTrustedApprover || w.config.TrustedApproverKeys["carol"] == "" {
		t.Fatalf("trusted wiring not live after load: %+v", w.config.TrustedApproverKeys)
	}
}

// P8-B round-2 finding 5: direct falsifiers for scrub names and roles digest.
func TestP8ScrubAndRolesFalsifiers(t *testing.T) {
	env := []string{
		"AWS_ACCESS_KEY_ID=AKIA", "MY_APIKEY=k", "REDIS_URL=redis://x", "KUBECONFIG=/k", "SSH_AUTH_SOCK=/s",
		"APP_ACCESS_KEY_ID=AK", "PATH=/bin",
	}
	scrubbed := strings.Join(ScrubChildEnv(env, nil), "\n")
	for _, name := range []string{"AWS_ACCESS_KEY_ID", "MY_APIKEY", "REDIS_URL", "KUBECONFIG", "SSH_AUTH_SOCK", "APP_ACCESS_KEY_ID"} {
		if strings.Contains(scrubbed, name) {
			t.Fatalf("scrub missed %s: %s", name, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "PATH=/bin") {
		t.Fatalf("scrub lost PATH: %s", scrubbed)
	}
	base := p8TestConfig()
	base.Profile = mcpTestProfile()
	digest := EffectiveConfigDigest(base)
	roled := base
	roled.ApproverRoles = map[string]string{"carol": "finance-lead"}
	if EffectiveConfigDigest(roled) == digest {
		t.Fatal("approver-roles content not in digest")
	}
	roled.ApproverRoles = map[string]string{"carol": "viewer"}
	if EffectiveConfigDigest(roled) == digest {
		t.Fatal("approver-role swap not in digest")
	}
}

// P8-B round-2 finding 1: loader-level KeyPaths wiring — a writable
// trusted-approver keys file refuses startup through LoadMCPWrapper.
func TestP8LoaderRefusesWritableTrustedKeysFile(t *testing.T) {
	dir := compileBundleDir(t)
	keysPath := filepath.Join(t.TempDir(), "approver-keys.json")
	if err := os.WriteFile(keysPath, []byte(`{"carol":"k"}`), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keysPath, 0666); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["trusted_approver_keys"] = keysPath
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("writable trusted keys file not refused at load: %v", err)
	}
}

// P8-B round-2 finding 2: compile predicts the loader for registry-only and
// keys+registry combinations (precedence-mirrored stamp).
func TestP8CompileRegistryPrecedenceRoundTrips(t *testing.T) {
	_, approverPub := newSigner(t, "p8_prec_approver")
	regDoc := approverRegistryDoc(1, "alice")
	regDigest, err := approverRegistryDigest(regDoc)
	if err != nil {
		t.Fatal(err)
	}
	registryPath := writeRegistryFile(t, regDoc)
	keysDoc, err := json.Marshal(map[string]string{"carol": string(approverPub)})
	if err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(keysPath, keysDoc, 0600); err != nil {
		t.Fatal(err)
	}
	compileWith := func(extra ...string) string {
		t.Helper()
		mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
		doc := readJSONDoc(t, mandatePath)
		AsMap(doc["approver_registry"])["digest"] = regDigest
		writeJSONDoc(t, mandatePath, doc)
		out := t.TempDir()
		args := append([]string{"compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out}, extra...)
		if _, errOut, code := runCLI(t, args...); code != 0 {
			t.Fatalf("compile exit %d stderr=%s", code, errOut)
		}
		return out
	}
	// Registry only.
	dir := compileWith("--approver-registry-source", registryPath)
	w, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("registry-only compiled config refused (pin prediction wrong): %v", err)
	}
	if w.config.ApproverRoles["alice"] == "" {
		t.Fatalf("registry roles not loaded: %+v", w.config.ApproverRoles)
	}
	// Keys file + registry: keys override keys-only, registry roles survive.
	dir = compileWith("--approver-registry-source", registryPath, "--trusted-approver-keys", keysPath)
	w, err = LoadMCPWrapper(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatalf("keys+registry compiled config refused (pin prediction wrong): %v", err)
	}
	if w.config.TrustedApproverKeys["carol"] == "" || w.config.ApproverRoles["alice"] == "" {
		t.Fatalf("precedence wrong after load: keys=%v roles=%v", w.config.TrustedApproverKeys, w.config.ApproverRoles)
	}
}

// P8-B round-2 finding 4: malformed trusted wiring fails compilation itself.
func TestP8CompileFailsOnMalformedTrustedKeys(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(badPath, []byte(`{not json`), 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--trusted-approver-keys", badPath, "--out", out); code == 0 {
		t.Fatalf("compile with malformed trusted keys succeeded (stderr=%s)", errOut)
	}
}

// P8-B round-2 finding 3: shadow trial history survives reload (concluded,
// never discarded or rewritten to expired).
func TestP8ShadowTrialsSurviveReload(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	shadow1, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Shadow -> shadow reload: prior trial concluded, new trial appended.
	cfg2 := shadow1.config
	cfg2.ShadowExpiresAt = "2000-01-01T00:00:00Z" // candidate already expired
	shadow2, err := NewMCPWrapper(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow1.applyReload(shadow2); err != nil {
		t.Fatal(err)
	}
	trials := shadow1.ShadowTrials()
	if len(trials) != 2 {
		t.Fatalf("trials after shadow reload = %+v, want concluded+new", trials)
	}
	if trials[0].Status != "concluded" {
		t.Fatalf("prior trial status = %q, want concluded (not discarded/expired)", trials[0].Status)
	}
	if trials[1].Status != "expired" {
		t.Fatalf("new trial status = %q, want expired", trials[1].Status)
	}
	// Shadow -> enforce reload: retained trials are concluded, never lost.
	enforceCfg := shadow1.config
	enforceCfg.Mode = OperatorModeEnforce
	enforceCfg.ShadowExpiresAt = ""
	enforce, err := NewMCPWrapper(enforceCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow1.applyReload(enforce); err != nil {
		t.Fatal(err)
	}
	trials = shadow1.ShadowTrials()
	if len(trials) != 2 || trials[0].Status != "concluded" || trials[1].Status != "expired" {
		t.Fatalf("trials after enforce reload = %+v, want retained concluded+expired", trials)
	}
}

// P8-B round-3 finding 1/4: loader-level writability via the file `key_paths`
// list and compile-time --key-paths stamping.
func TestP8LoaderKeyPathsFieldAndCompileFlag(t *testing.T) {
	dir := compileBundleDir(t)
	binaryPath := filepath.Join(t.TempDir(), "agentid")
	if err := os.WriteFile(binaryPath, []byte("bin"), 0666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(binaryPath, 0666); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["key_paths"] = []any{binaryPath}
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("writable key_paths file not refused at load: %v", err)
	}
	// Compile-time flag round-trips the pin.
	if err := os.Chmod(binaryPath, 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--key-paths", binaryPath, "--out", out); code != 0 {
		t.Fatalf("compile --key-paths exit %d stderr=%s", code, errOut)
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("compiled --key-paths config refused (stamp/keypaths mismatch): %v", err)
	}
}

// P8-B round-3 finding 2: registry source without a mandate pin fails compile.
func TestP8CompileRegistrySourceWithoutPinFails(t *testing.T) {
	registryPath := writeRegistryFile(t, approverRegistryDoc(1, "alice"))
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--approver-registry-source", registryPath, "--out", out); code == 0 {
		t.Fatalf("compile with unpinned registry source succeeded (stderr=%s)", errOut)
	}
}

// P8-B round-3 finding 6: malformed trusted roles file fails compilation.
func TestP8CompileFailsOnMalformedTrustedRoles(t *testing.T) {
	badPath := filepath.Join(t.TempDir(), "roles.json")
	if err := os.WriteFile(badPath, []byte(`{not json`), 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--trusted-approver-roles", badPath, "--out", out); code == 0 {
		t.Fatalf("compile with malformed trusted roles succeeded (stderr=%s)", errOut)
	}
}

// P8-B round-3 finding 3: doctor with an unresolvable agent_uid fails visibly.
func TestP8DoctorAgentHomeUnresolvedFails(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // isolate from the real operator home
	t.Setenv("TEST_TOKEN", "doctor-fixture-token")
	dir := compileBundleDir(t)
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["agent_uid"] = 999999
		delete(cfg, "config_digest_pin")
	})
	// A credential file in the OPERATOR home must not be scanned (agent home
	// is unresolved): findings must be env-only plus agent_home_unresolved.
	if err := os.MkdirAll(filepath.Join(os.Getenv("HOME"), ".aws"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("HOME"), ".aws", "credentials"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	code := cmdDoctorCoverage(filepath.Join(dir, "mcp.json"), "ops", "", "", &stdout, &stderr)
	if code != 1 {
		t.Fatalf("doctor with unresolvable agent_uid exit=%d, want 1 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "\"grade\": \"UNCOVERED\"") {
		t.Fatalf("doctor grade not UNCOVERED: %s", stdout.String())
	}
	if !strings.Contains(stdout.String(), "agent_home_unresolved") {
		t.Fatalf("agent_home_unresolved finding missing: %s", stdout.String())
	}
	if strings.Contains(stdout.String(), "file:") {
		t.Fatalf("operator-home credential file was scanned despite unresolved agent home: %s", stdout.String())
	}
}

// P8-B round-3 finding 2: parent-directory writability, key_paths digest
// binding, and executable-path refusal falsifiers.
func TestP8ParentDirAndExecutableWritability(t *testing.T) {
	// Parent-dir: config+key read-only (0400) but parent dir 0700 owned by
	// the agent UID -> replaceable -> refused.
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "mcp.json")
	keyPath := filepath.Join(dir, "signer.pem")
	for path, mode := range map[string]os.FileMode{cfgPath: 0400, keyPath: 0400} {
		if err := os.WriteFile(path, []byte("x"), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := p8TestConfig()
	cfg.ConfigPath = cfgPath
	cfg.KeyPaths = []string{keyPath}
	cfg.AgentUID = os.Geteuid()
	cfg.AgentUIDSet = true
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("agent-writable parent dir not refused: %v", err)
	}
	// ExecutablePaths: world-writable signer/hook executable refused.
	exePath := filepath.Join(t.TempDir(), "signer-cmd")
	if err := os.WriteFile(exePath, []byte("#!/bin/sh\n"), 0777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exePath, 0777); err != nil { // WriteFile perm is umask-masked
		t.Fatal(err)
	}
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	ecfg := w.config
	ecfg.ExecutablePaths = []string{exePath}
	if _, err := NewMCPWrapper(ecfg); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("world-writable executable not refused: %v", err)
	}
}

// P8-B round-3 finding 2c: patching key_paths post-compile breaks the pin.
func TestP8KeyPathsDigestBinding(t *testing.T) {
	binaryPath := filepath.Join(t.TempDir(), "agentid")
	if err := os.WriteFile(binaryPath, []byte("bin"), 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--key-paths", binaryPath, "--out", out); code != 0 {
		t.Fatalf("compile --key-paths exit %d stderr=%s", code, errOut)
	}
	other := filepath.Join(t.TempDir(), "other")
	if err := os.WriteFile(other, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, out, func(cfg map[string]any) {
		cfg["key_paths"] = []any{binaryPath, other} // pin retained on purpose
	})
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("key_paths patch with pin retained not refused (NB-E004): %v", err)
	}
}

// P8-B round-4 finding 1: loader-level writability for the newly wired
// broker_secret_dir and delegations paths, and digest binding for
// broker_secret_dir/status_file patches.
func TestP8LoaderWritabilityNewPaths(t *testing.T) {
	// Broker secret dir world-writable -> NB-E003 at load.
	dir := compileBundleDir(t)
	secretDir := t.TempDir()
	if err := os.Chmod(secretDir, 0777); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["broker_secret_dir"] = secretDir
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("world-writable broker_secret_dir not refused at load: %v", err)
	}
	// Delegations file group-writable -> NB-E003 at load.
	dir2 := compileBundleDir(t)
	delegationsPath := filepath.Join(dir2, "delegations.jsonl")
	if err := os.Chmod(delegationsPath, 0664); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir2, func(cfg map[string]any) { delete(cfg, "config_digest_pin") })
	if _, err := LoadMCPWrapper(filepath.Join(dir2, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("group-writable delegations file not refused at load: %v", err)
	}
}

// P8-B round-4 finding 1/3: patching broker_secret_dir or status_file with
// the pin retained breaks NB-E004; compile flags stamp them round-trip.
func TestP8BrokerStatusDigestBindingAndCompileFlags(t *testing.T) {
	secretDir := t.TempDir()
	statusFile := filepath.Join(t.TempDir(), "status.jwt")
	if err := os.WriteFile(statusFile, []byte("tok"), 0600); err != nil {
		t.Fatal(err)
	}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--broker-secret-dir", secretDir, "--status-file", statusFile, "--out", out); code != 0 {
		t.Fatalf("compile broker/status exit %d stderr=%s", code, errOut)
	}
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err != nil {
		t.Fatalf("compiled broker/status config refused (stamp mismatch): %v", err)
	}
	patchMCPConfig(t, out, func(cfg map[string]any) {
		cfg["broker_secret_dir"] = filepath.Join(t.TempDir(), "other")
	})
	if _, err := LoadMCPWrapper(filepath.Join(out, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("broker_secret_dir patch with pin retained not refused (NB-E004): %v", err)
	}
}

// P8-B round-4 finding 2: gate-binary writability helper falsifier.
func TestP8GateBinaryWritableHelper(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "agentid")
	if err := os.WriteFile(exe, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if gateBinaryWritable(exe, false, 0) {
		t.Fatal("0755 non-agent-owned binary flagged writable")
	}
	if err := os.Chmod(exe, 0777); err != nil {
		t.Fatal(err)
	}
	if !gateBinaryWritable(exe, false, 0) {
		t.Fatal("0777 binary not flagged world-writable")
	}
	if err := os.Chmod(exe, 0755); err != nil {
		t.Fatal(err)
	}
	if !gateBinaryWritable(exe, true, os.Geteuid()) {
		t.Fatal("agent-owned 0755 binary not flagged for agent UID")
	}
	if gateBinaryWritable(exe, true, os.Geteuid()+1) {
		t.Fatal("other-UID-owned 0755 binary flagged for unrelated agent UID")
	}
}

// P8-B round-4 finding 1: loader-level writability for the remaining
// state/trust paths, and digest binding for status_file/bundle patches.
func TestP8LoaderWritabilityRemainingPaths(t *testing.T) {
	// Profile file group-writable -> NB-E003 at load.
	dir := compileBundleDir(t)
	profilePath := filepath.Join(dir, "profile.json")
	if err := os.Chmod(profilePath, 0664); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) { delete(cfg, "config_digest_pin") })
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("group-writable profile not refused at load: %v", err)
	}
	// PQ queue dir world-writable -> NB-E003 at load.
	dir2 := compileBundleDir(t)
	pqDir := t.TempDir()
	if err := os.Chmod(pqDir, 0777); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir2, func(cfg map[string]any) {
		cfg["pq_queue_dir"] = pqDir
		cfg["pq_async"] = true
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir2, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("world-writable pq_queue_dir not refused at load: %v", err)
	}
	// Digest: status_file patch with pin retained -> NB-E004.
	dir3 := compileBundleDir(t)
	statusPath := filepath.Join(t.TempDir(), "status.jwt")
	if err := os.WriteFile(statusPath, []byte("tok"), 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir3, func(cfg map[string]any) { cfg["status_file"] = statusPath })
	if _, err := LoadMCPWrapper(filepath.Join(dir3, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("status_file patch with pin retained not refused (NB-E004): %v", err)
	}
	// Digest: bundle path patch (same content, other path) -> NB-E004.
	dir4 := compileBundleDir(t)
	bundleBytes, err := os.ReadFile(filepath.Join(dir4, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	altBundle := filepath.Join(t.TempDir(), "bundle.json")
	if err := os.WriteFile(altBundle, bundleBytes, 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir4, func(cfg map[string]any) { cfg["bundle"] = altBundle })
	if _, err := LoadMCPWrapper(filepath.Join(dir4, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E004") {
		t.Fatalf("bundle path patch with pin retained not refused (NB-E004): %v", err)
	}
}

// P8-B round-4 finding 3: group-writable executable owned by the agent's
// group is flagged (0775 + agent in owning group).
func TestP8GateBinaryGroupWritableFlagged(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "agentid")
	if err := os.WriteFile(exe, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(exe, 0775); err != nil {
		t.Fatal(err)
	}
	if !gateBinaryWritable(exe, true, os.Geteuid()) {
		t.Fatal("0775 binary owned by agent's group not flagged")
	}
	if gateBinaryWritable(exe, true, os.Geteuid()+1) {
		t.Fatal("0775 binary flagged for unrelated UID")
	}
}

// P8-B round-5 findings 1-3: shadow trial report export/persistence,
// evidence semantic validation, group-writability isolation, loader
// group-dir refusal.
func TestP8ShadowTrialReportExport(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2000-01-01T00:00:00Z"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nested", "shadow-report.json")
	digest, err := shadow.WriteShadowTrialReport(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Digest != digest || len(report.Trials) != 1 || report.Trials[0].Status != "expired" {
		t.Fatalf("trial report wrong: %+v digest=%s", report, digest)
	}
}

func TestP8EvidenceSemanticValidation(t *testing.T) {
	valid := []byte(`{"kind":"egress-allowlist","broker_only":true,"allows_direct_downstream":false}`)
	if err := ValidateEgressEvidenceContent(valid); err != nil {
		t.Fatalf("valid egress evidence rejected: %v", err)
	}
	direct := []byte(`{"kind":"egress-allowlist","broker_only":true,"allows_direct_downstream":true}`)
	if err := ValidateEgressEvidenceContent(direct); err == nil {
		t.Fatal("direct-downstream egress evidence accepted")
	}
	paths := []byte(`{"kind":"egress-allowlist","broker_only":true,"direct_paths":["https://api.example.com"]}`)
	if err := ValidateEgressEvidenceContent(paths); err == nil {
		t.Fatal("egress evidence with direct_paths accepted")
	}
	if err := ValidateOSConfEvidenceContent([]byte(`{"kind":"os-confinement","separate_user":true,"network_restricted":true}`)); err != nil {
		t.Fatalf("valid os evidence rejected: %v", err)
	}
	if err := ValidateOSConfEvidenceContent([]byte(`{"kind":"os-confinement","separate_user":true}`)); err == nil {
		t.Fatal("os evidence without network restriction accepted")
	}
	// Doctor rejects a direct-downstream artifact end to end.
	dir := compileBundleDir(t)
	bad := filepath.Join(t.TempDir(), "egress.json")
	if err := os.WriteFile(bad, direct, 0600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr strings.Builder
	code := cmdDoctorCoverageArgs([]string{"--config", filepath.Join(dir, "mcp.json"), "--egress-evidence-file", bad}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "direct downstream") {
		t.Fatalf("doctor accepted direct-downstream evidence: code=%d stderr=%s", code, stderr.String())
	}
}

func TestP8GroupWritableByAgentIsolation(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "agentid")
	if err := os.WriteFile(exe, []byte("bin"), 0755); err != nil {
		t.Fatal(err)
	}
	if groupWritableByAgent(exe, os.Geteuid()) {
		t.Fatal("0755 file flagged group-writable")
	}
	if err := os.Chmod(exe, 0775); err != nil {
		t.Fatal(err)
	}
	if !groupWritableByAgent(exe, os.Geteuid()) {
		t.Fatal("0775 file owned by agent group not flagged")
	}
	if groupWritableByAgent(exe, os.Geteuid()+4242) {
		t.Fatal("0775 file flagged for unrelated UID")
	}
}

func TestP8LoaderRefusesGroupWritableBrokerDir(t *testing.T) {
	dir := compileBundleDir(t)
	brokerDir := t.TempDir()
	if err := os.Chmod(brokerDir, 0775); err != nil {
		t.Fatal(err)
	}
	uid := os.Geteuid()
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["broker_dir"] = brokerDir
		cfg["agent_uid"] = uid
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("group-writable broker_dir (agent in group) not refused: %v", err)
	}
}

// P8-B round-6 finding 2: pure dir-writability predicate branches.
func TestP8DirWritabilityPredicateBranches(t *testing.T) {
	cases := []struct {
		name       string
		perm       os.FileMode
		owner, grp bool
		want       bool
	}{
		{"0755 neither", 0755, false, false, false},
		{"0777 world", 0777, false, false, true},
		{"0775 owner", 0775, true, false, true},
		{"0775 group-only", 0775, false, true, true},
		{"0770 group-only", 0770, false, true, true},
		{"0750 group no-write (caller-computed false)", 0750, false, false, false},
		{"0700 owner", 0700, true, false, true},
	}
	for _, tc := range cases {
		if got := dirWritabilityRefused(tc.perm, tc.owner, tc.grp); got != tc.want {
			t.Fatalf("%s: dirWritabilityRefused(%04o,%v,%v)=%v want %v", tc.name, tc.perm, tc.owner, tc.grp, got, tc.want)
		}
	}
}

// P8-B round-6 finding addressed: shadow report auto-persists on reload
// conclusion and via the CLI; digest verifies by recomputation.
func TestP8ShadowReportAutoPersistAndCLI(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "trial-report.json")
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	cfg.ShadowReportPath = reportPath
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Construction must NOT write: a reload candidate that is later refused
	// would otherwise clobber persisted history (round-7 finding 2).
	if _, err := os.Stat(reportPath); !os.IsNotExist(err) {
		t.Fatalf("construction unexpectedly persisted trial report (err=%v)", err)
	}
	// Reload to enforce: concluded report is rewritten and retained.
	enforceCfg := shadow.config
	enforceCfg.Mode = OperatorModeEnforce
	enforceCfg.ShadowExpiresAt = ""
	enforce, err := NewMCPWrapper(enforceCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow.applyReload(enforce); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Trials) != 1 || report.Trials[0].Status != "concluded" {
		t.Fatalf("persisted report trials = %+v, want one concluded", report.Trials)
	}
	// Digest verifies by recomputation (tamper-evident binding).
	clearReport := report
	clearReport.Digest = ""
	canonical, err := CanonicalJSON(clearReport)
	if err != nil {
		t.Fatal(err)
	}
	if DigestSHA256(canonical) != report.Digest {
		t.Fatal("shadow trial report digest does not verify by recomputation")
	}
}

// P8-B round-7 findings 1-4: reload atomicity (write failure refuses with
// serving state untouched), CLI shadow report falsifier, ancestor
// negative/positive falsifiers.
func TestP8ShadowReloadAtomicityAndCLI(t *testing.T) {
	// Unwritable report path: reload must refuse and leave trials untouched.
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfg2 := shadow.config
	cfg2.ShadowReportPath = filepath.Join(t.TempDir(), "nope", "report.json")
	// Parent is a regular file -> MkdirAll fails -> write fails.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg2.ShadowReportPath = filepath.Join(blocker, "report.json")
	candidate, err := NewMCPWrapper(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	beforeTrials := shadow.ShadowTrials()
	beforeConfig := shadow.config
	if err := shadow.applyReload(candidate); err == nil {
		t.Fatal("reload with unwritable shadow report path succeeded")
	}
	afterTrials := shadow.ShadowTrials()
	if len(afterTrials) != len(beforeTrials) || afterTrials[0].Status != beforeTrials[0].Status {
		t.Fatalf("refused reload mutated trial history: before=%+v after=%+v", beforeTrials, afterTrials)
	}
	if shadow.config.ShadowReportPath != beforeConfig.ShadowReportPath {
		t.Fatal("refused reload mutated serving config")
	}
	// Retry with a good path must not duplicate the candidate trial.
	goodPath := filepath.Join(t.TempDir(), "report.json")
	cfg2.ShadowReportPath = goodPath
	candidate2, err := NewMCPWrapper(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow.applyReload(candidate2); err != nil {
		t.Fatal(err)
	}
	trials := shadow.ShadowTrials()
	if len(trials) != 2 || trials[0].Status != "concluded" || trials[1].Status != "active" {
		t.Fatalf("trials after retry = %+v, want prior concluded + good candidate active (failed candidate not appended)", trials)
	}
}

func TestP8ShadowReportCLI(t *testing.T) {
	dir := compileBundleDir(t)
	out := filepath.Join(t.TempDir(), "report.json")
	var stdout, stderr strings.Builder
	code := cmdShadow([]string{"report", "--config", filepath.Join(dir, "mcp.json"), "--out", out}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("shadow report CLI exit=%d stderr=%s", code, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatal(err)
	}
	if report.Digest == "" || !strings.Contains(stdout.String(), report.Digest) {
		t.Fatalf("CLI output missing report digest: stdout=%s report=%+v", stdout.String(), report)
	}
	if code := cmdShadow([]string{"report", "--config", filepath.Join(dir, "mcp.json")}, &stdout, &stderr); code == 0 {
		t.Fatal("shadow report CLI without --out succeeded")
	}
}

func TestP8AncestorWritabilityFalsifiers(t *testing.T) {
	// Non-existent broker_secret_dir under a 0775 ancestor owned by the
	// test uid (owner branch fires; group-only isolation is covered by the
	// pure-predicate and groupWritableByAgent unit tests) -> NB-E003.
	dir := compileBundleDir(t)
	base := t.TempDir()
	if err := os.Chmod(base, 0775); err != nil {
		t.Fatal(err)
	}
	brokerPath := filepath.Join(base, "secrets")
	uid := os.Geteuid()
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["broker_secret_dir"] = brokerPath
		cfg["agent_uid"] = uid
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir, "mcp.json")); err == nil || !strings.Contains(err.Error(), "NB-E003") {
		t.Fatalf("non-existent path under group-writable ancestor not refused: %v", err)
	}
	// Control: 0750 ancestor + unrelated agent UID -> loads (integrity ok).
	dir2 := compileBundleDir(t)
	base2 := t.TempDir()
	if err := os.Chmod(base2, 0750); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir2, func(cfg map[string]any) {
		cfg["broker_secret_dir"] = filepath.Join(base2, "secrets")
		cfg["agent_uid"] = uid + 4242
		delete(cfg, "config_digest_pin")
	})
	if _, err := LoadMCPWrapper(filepath.Join(dir2, "mcp.json")); err != nil {
		t.Fatalf("non-existent path under safe ancestor refused: %v", err)
	}
}

// P8-B round-8 findings 1-3: end-to-end ReloadFrom atomicity (unwritable
// report path refuses with serving state untouched), candidate-path
// fallback carry-forward, and serve-startup write helper.
func TestP8ReloadFromAtomicityAndFallback(t *testing.T) {
	dir := compileBundleDir(t)
	path := filepath.Join(dir, "mcp.json")
	serving, err := LoadMCPWrapper(path)
	if err != nil {
		t.Fatal(err)
	}
	// Patch the file into a shadow config with an unwritable report path
	// (parent is a regular file).
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["mode"] = OperatorModeShadow
		cfg["shadow_expires_at"] = "2999-01-01T00:00:00Z"
		cfg["shadow_report_path"] = filepath.Join(blocker, "report.json")
		delete(cfg, "config_digest_pin")
	})
	beforeMode := serving.config.Mode
	beforeTrials := len(serving.ShadowTrials())
	if err := serving.ReloadFrom(path); err == nil {
		t.Fatal("ReloadFrom with unwritable shadow report path succeeded")
	}
	if serving.config.Mode != beforeMode || len(serving.ShadowTrials()) != beforeTrials {
		t.Fatalf("refused ReloadFrom mutated serving state: mode=%q trials=%+v", serving.config.Mode, serving.ShadowTrials())
	}
}

func TestP8ShadowReportFallbackCarryForward(t *testing.T) {
	reportPath := filepath.Join(t.TempDir(), "report.json")
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	cfg.ShadowReportPath = reportPath
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Candidate omits the report path; first reload (shadow, omitted) must
	// write via fallback and carry the path into the serving config.
	candCfg := shadow.config
	candCfg.ShadowReportPath = ""
	candidate, err := NewMCPWrapper(candCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow.applyReload(candidate); err != nil {
		t.Fatal(err)
	}
	if shadow.config.ShadowReportPath != reportPath {
		t.Fatalf("fallback path not carried: serving=%q", shadow.config.ShadowReportPath)
	}
	// Second concluding reload (also omitted) still writes to the fallback.
	enforceCfg := shadow.config
	enforceCfg.Mode = OperatorModeEnforce
	enforceCfg.ShadowExpiresAt = ""
	enforceCfg.ShadowReportPath = ""
	enforce, err := NewMCPWrapper(enforceCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := shadow.applyReload(enforce); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatalf("fallback report not persisted on concluding reload: %v", err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatal(err)
	}
	foundConcluded := false
	for _, tr := range report.Trials {
		if tr.Status == "concluded" {
			foundConcluded = true
		}
	}
	if !foundConcluded {
		t.Fatalf("persisted report has no concluded trial: %+v", report.Trials)
	}
}

func TestP8WriteInitialShadowReportHelper(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	reportPath := filepath.Join(t.TempDir(), "report.json")
	cfg.ShadowReportPath = reportPath
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	if !writeInitialShadowReport(shadow, &stderr) {
		t.Fatalf("startup write failed: %s", stderr.String())
	}
	if _, err := os.Stat(reportPath); err != nil {
		t.Fatalf("startup report not written: %v", err)
	}
	// Unwritable path -> fail closed.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.ShadowReportPath = filepath.Join(blocker, "report.json")
	shadow2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if writeInitialShadowReport(shadow2, &stderr) {
		t.Fatal("startup write to unwritable path succeeded")
	}
}

// P8-B round-9 finding 2: ReloadFrom retry half — after a refused reload, a
// corrected file reloads cleanly with concluded+active history, no dupes.
func TestP8ReloadFromRetryAfterRefusal(t *testing.T) {
	dir := compileBundleDir(t)
	path := filepath.Join(dir, "mcp.json")
	goodReport := filepath.Join(t.TempDir(), "report.json")
	// Serving wrapper starts as shadow with a working report path.
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["mode"] = OperatorModeShadow
		cfg["shadow_expires_at"] = "2999-01-01T00:00:00Z"
		cfg["shadow_report_path"] = goodReport
		delete(cfg, "config_digest_pin")
	})
	serving, err := LoadMCPWrapper(path)
	if err != nil {
		t.Fatal(err)
	}
	if !writeInitialShadowReport(serving, &strings.Builder{}) {
		t.Fatal("initial serve write failed")
	}
	// Break the report path; reload must refuse atomically.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["shadow_report_path"] = filepath.Join(blocker, "report.json")
	})
	if err := serving.ReloadFrom(path); err == nil {
		t.Fatal("ReloadFrom with unwritable report path succeeded")
	}
	if len(serving.ShadowTrials()) != 1 || serving.ShadowTrials()[0].Status != "active" {
		t.Fatalf("refused ReloadFrom mutated trials: %+v", serving.ShadowTrials())
	}
	// Fix the path; retry succeeds with concluded prior + active candidate.
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["shadow_report_path"] = goodReport
	})
	if err := serving.ReloadFrom(path); err != nil {
		t.Fatalf("retry ReloadFrom failed: %v", err)
	}
	trials := serving.ShadowTrials()
	if len(trials) != 2 || trials[0].Status != "concluded" || trials[1].Status != "active" {
		t.Fatalf("trials after retry = %+v, want concluded+active", trials)
	}
	data, err := os.ReadFile(goodReport)
	if err != nil {
		t.Fatal(err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Trials) != 2 || report.Trials[0].Status != "concluded" {
		t.Fatalf("persisted report after retry = %+v", report.Trials)
	}
}

// P8-B round-9 finding 3: serve entry points fail closed on unwritable
// shadow report paths before serving/starting children.
func TestP8ServeEntryPointsFailClosedOnReportPath(t *testing.T) {
	dir := compileBundleDir(t)
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	patchMCPConfig(t, dir, func(cfg map[string]any) {
		cfg["mode"] = OperatorModeShadow
		cfg["shadow_expires_at"] = "2999-01-01T00:00:00Z"
		cfg["shadow_report_path"] = filepath.Join(blocker, "report.json")
		delete(cfg, "config_digest_pin")
	})
	configPath := filepath.Join(dir, "mcp.json")
	var stdout, stderr strings.Builder
	if code := cmdHookServe([]string{"--config", configPath, "--addr", "127.0.0.1:0"}, &stdout, &stderr); code != 1 {
		t.Fatalf("hook-serve unwritable report exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdWrap([]string{"--config", configPath, "--", "true"}, &stdout, &stderr); code != 1 {
		t.Fatalf("wrap unwritable report exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	// Claude Code semantics: exit 2 is the blocking error; exit 1 would let
	// the tool call proceed. The hook must block (2), not merely refuse.
	if code := cmdClaudeHook([]string{"--config", configPath}, &stdout, &stderr); code != 2 {
		t.Fatalf("claude-hook unwritable report exit=%d, want blocking 2 (stderr=%s)", code, stderr.String())
	}
	// mcp-serve and gateway reach the same fail-closed startup write.
	// Use a read-only directory (not a blocker file) so-load integrity
	// passes and the failure is specifically the report write.
	roDir := t.TempDir()
	if err := os.Chmod(roDir, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(roDir, 0700)
	roCfgDir := compileBundleDir(t)
	patchMCPConfig(t, roCfgDir, func(cfg map[string]any) {
		cfg["mode"] = OperatorModeShadow
		cfg["shadow_expires_at"] = "2999-01-01T00:00:00Z"
		cfg["shadow_report_path"] = filepath.Join(roDir, "report.json")
		delete(cfg, "config_digest_pin")
	})
	configPath = filepath.Join(roCfgDir, "mcp.json")
	t.Setenv("P8_SERVE_TOKEN", "tok")
	stdout.Reset()
	stderr.Reset()
	if code := cmdMCPServe([]string{"--config", configPath, "--auth-token-env", "P8_SERVE_TOKEN"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "write shadow trial report") {
		t.Fatalf("mcp-serve unwritable report exit=%d stderr=%s", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdGateway([]string{"--config", configPath, "--auth-token-env", "P8_SERVE_TOKEN"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "write shadow trial report") {
		t.Fatalf("gateway unwritable report exit=%d stderr=%s", code, stderr.String())
	}
	// Claude-hook load failure is also blocking (exit 2), not exit 1.
	stdout.Reset()
	stderr.Reset()
	if code := cmdClaudeHook([]string{"--config", "/nonexistent/mcp.json"}, &stdout, &stderr); code != 2 {
		t.Fatalf("claude-hook load failure exit=%d, want blocking 2 (stderr=%s)", code, stderr.String())
	}
}

// P8-B round-10 finding 4: concurrent one-shot report writers cannot tear
// each other's temp files (unique temp path per write).
func TestP8ConcurrentShadowReportWrites(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Mode = OperatorModeShadow
	cfg.ShadowExpiresAt = "2999-01-01T00:00:00Z"
	shadow, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := shadow.WriteShadowTrialReport(path); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent report write failed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var report ShadowTrialReport
	if err := DecodeJSONInto(data, &report); err != nil {
		t.Fatalf("persisted report torn/corrupt after concurrent writes: %v", err)
	}
	clearReport := report
	clearReport.Digest = ""
	canonical, err := CanonicalJSON(clearReport)
	if err != nil {
		t.Fatal(err)
	}
	if DigestSHA256(canonical) != report.Digest {
		t.Fatal("persisted report digest does not verify after concurrent writes")
	}
}
