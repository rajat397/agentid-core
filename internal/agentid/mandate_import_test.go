package agentid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// legacyToolsFixture is a realistic legacy tool registry: a read tool, a spend
// tool with a declared effect and budget key, an export tool and one tool whose
// effect is unclassified.
func legacyToolsFixture() []ToolMapping {
	return []ToolMapping{
		{
			Name: "lookup_ticket", Action: "support.ticket.lookup", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id", AllowedArgs: []string{"ticket_id"},
			Stage: StageRead, Provenance: ProvenanceTrusted, CredentialEnv: "TEST_TOKEN",
			DownstreamURL: "http://127.0.0.1:19998/", DownstreamMethod: "POST",
		},
		{
			Name: "purchase_ads", Action: "ad.credit.purchase", System: "meta-ads",
			ResourceType: "ad_credit_account", ResourceIDField: "account",
			AllowedArgs: []string{"account", "amount", "currency"},
			Stage:       StageSideEffect, Effect: "spend", Provenance: ProvenanceTrusted,
			CredentialEnv: "TEST_TOKEN", DownstreamURL: "http://127.0.0.1:19999/",
			DownstreamMethod: "POST", BudgetKey: "support-agent/ads-budget",
		},
		{
			Name: "export_customers", Action: "support.export_customers", System: "zendesk",
			ResourceType: "ticket", ResourceIDField: "ticket_id", AllowedArgs: []string{"ticket_id"},
			Stage: StageRead, Provenance: ProvenanceTrusted, CredentialEnv: "TEST_TOKEN",
		},
	}
}

// legacyLeafFixture is the leaf delegation of a legacy deployment. Its
// constraints are the authority: the legacy validator requires an exact
// (action, system) match against permissions. It carries every constraint shape
// the mandate can express, one permission with no tool, and a stage ceiling.
func legacyLeafFixture() map[string]any {
	return map[string]any{
		"id": "dlg_legacy_leaf", "chain_depth": 1,
		"subject":    map[string]any{"type": "human", "id": "acme|operator"},
		"actor":      map[string]any{"id": "support-agent"},
		"expires_at": "2030-01-01T00:00:00Z",
		"constraints": map[string]any{
			"permissions": []any{
				map[string]any{"action": "support.ticket.lookup", "system": "zendesk"},
				map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"},
				map[string]any{"action": "support.export_customers", "system": "zendesk"},
				map[string]any{"action": "ghost.action", "system": "ghost"},
			},
			"stage":                         "side_effect",
			"max_amount":                    map[string]any{"value": "250.00", "currency": "USD"},
			"budget":                        map[string]any{"value": "500.00", "key": "support-agent/ads-budget", "period_seconds": 2592000},
			"requires_human_approval_above": map[string]any{"value": "100.00"},
			"predicates": []any{
				map[string]any{"type": "cosign_above", "path": "/attributes/amount",
					"value": "150.00", "actions": []any{"ad.credit.purchase"}},
			},
		},
	}
}

func writeImportJSON(t *testing.T, path string, value any) string {
	t.Helper()
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeLegacyDeployment writes the legacy three-artifact configuration
// (mcp.json with tool mappings, profile.json, delegations.jsonl) into dir.
func writeLegacyDeployment(t *testing.T, tools []ToolMapping, leaf, profile map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	if profile == nil {
		profile = ExampleProfile().Document()
	}
	mcp := MCPConfigFile{
		Mode:        OperatorModeEnforce,
		Tools:       tools,
		Delegations: filepath.Join(dir, "delegations.jsonl"),
		Profile:     filepath.Join(dir, "profile.json"),
		RootKey:     filepath.Join(dir, "root.pem"),
		SignerKey:   filepath.Join(dir, "signer.pem"),
	}
	writeImportJSON(t, filepath.Join(dir, "mcp.json"), mcp)
	writeImportJSON(t, filepath.Join(dir, "profile.json"), profile)
	leafData, err := json.Marshal(leaf)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "delegations.jsonl"), append(leafData, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// writeImportFiles materialises an import result so it can be compiled.
func writeImportFiles(t *testing.T, imported *LegacyImport, dir string) (mandatePath, toolsPath string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	mandatePath = writeImportJSON(t, filepath.Join(dir, "mandate.json"), imported.Mandate)
	toolsPath = writeImportJSON(t, filepath.Join(dir, "tools.json"), imported.Tools)
	return mandatePath, toolsPath
}

// compiledConstraints reads the leaf delegation constraints a compile wrote.
func compiledConstraints(t *testing.T, outDir string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(outDir, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(raw), "\n", 2)[0]
	value, err := DecodeJSON([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	delegation, err := DelegationFromMap(AsMap(value))
	if err != nil {
		t.Fatal(err)
	}
	return delegation.Constraints
}

func bundleDigest(t *testing.T, outDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(outDir, "bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	digest, _ := doc["bundle_digest"].(string)
	if digest == "" {
		t.Fatalf("bundle.json has no bundle_digest: %s", data)
	}
	return digest
}

// constraintWidenings reports every dimension on which compiled authority is
// wider than the legacy constraints it was imported from: a compiled
// (action, system) permission the legacy delegation never granted, or a legacy
// amount atom with no compiled atom at least as tight (same type and path, same
// sum key, no larger bound). Action scoping is not compared: scoping an atom can
// only narrow it, and on /attributes/amount the legacy atom's effective domain
// is the amount-bearing actions. A new compiled atom with no legacy source is a
// new restriction, never a widening.
func constraintWidenings(t *testing.T, legacy, compiled map[string]any) []string {
	t.Helper()
	legacyPerms, legacyAtoms, err := Normalize(legacy)
	if err != nil {
		t.Fatalf("legacy constraints: %v", err)
	}
	compiledPerms, compiledAtoms, err := Normalize(compiled)
	if err != nil {
		t.Fatalf("compiled constraints: %v", err)
	}
	var out []string
	granted := map[Permission]bool{}
	for _, p := range legacyPerms {
		granted[p] = true
	}
	for _, p := range compiledPerms {
		if !granted[p] {
			out = append(out, fmt.Sprintf("permission %s on %s is not granted by the legacy delegation", p.Action, p.System))
		}
	}
	for _, la := range legacyAtoms {
		rule, registered := predicateAttenuation[la.Type]
		enforced := false
		for _, ca := range compiledAtoms {
			if ca.Type != la.Type || ca.Path != la.Path {
				continue
			}
			// Action scoping is deliberately not compared here (scoping an
			// atom can only narrow it); the per-kind lattice rule is the
			// real comparison.
			if registered && rule(la, ca) == nil {
				enforced = true
				break
			}
		}
		if !enforced {
			out = append(out, fmt.Sprintf("legacy %s on %s is not enforced at least as tightly", la.Type, la.Path))
		}
	}
	sort.Strings(out)
	return out
}

func TestLegacyImportBuildsImportedV1Mandate(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	imported, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m := imported.Mandate
	if m.SchemaVersion != mandateSchemaV1 {
		t.Errorf("schema_version = %q, want %q", m.SchemaVersion, mandateSchemaV1)
	}
	if m.Provenance != MandateProvenanceImported {
		t.Errorf("provenance = %q, want %q", m.Provenance, MandateProvenanceImported)
	}
	// Trust comes only from the operator baseline; with none it must be absent.
	if m.TrustSource != "" || m.Principal.Issuer != "" || m.ApproverRegistry != nil {
		t.Errorf("no baseline yet trust was proposed: trust_source=%q issuer=%q registry=%+v",
			m.TrustSource, m.Principal.Issuer, m.ApproverRegistry)
	}
	if m.AgentID != "support-agent" {
		t.Errorf("agent_id = %q, want support-agent", m.AgentID)
	}
	if m.Principal.Subject != "acme|operator" || m.Principal.Kind != "human" {
		t.Errorf("principal = %+v, want the leaf subject as a human", m.Principal)
	}
	if m.ExpiresAt != "2030-01-01T00:00:00Z" {
		t.Errorf("expires_at = %q, want the leaf expiry", m.ExpiresAt)
	}
	if m.StageCeiling != "side_effect" {
		t.Errorf("stage_ceiling = %q, want side_effect (the spend tool's stage)", m.StageCeiling)
	}
	var grants []string
	for _, g := range m.Allow.Permissions {
		grants = append(grants, g.Effect+"|"+g.Action+"|"+g.System)
	}
	sort.Strings(grants)
	want := []string{
		"read|support.export_customers|zendesk",
		"read|support.ticket.lookup|zendesk",
		"spend|ad.credit.purchase|meta-ads",
	}
	if strings.Join(grants, "\n") != strings.Join(want, "\n") {
		t.Errorf("grants =\n%s\nwant\n%s", strings.Join(grants, "\n"), strings.Join(want, "\n"))
	}
	if m.Allow.Caps.MaxAmount == nil || m.Allow.Caps.MaxAmount.Value != "250.00" {
		t.Errorf("caps.max_amount = %+v, want the legacy max 250.00", m.Allow.Caps.MaxAmount)
	}
	if len(m.Allow.Caps.List) != 1 || m.Allow.Caps.List[0] != (Cap{Key: "support-agent/ads-budget", Amount: 50000, Unit: "USD"}) {
		t.Errorf("caps list = %+v, want support-agent/ads-budget 50000 USD", m.Allow.Caps.List)
	}
	approvals := map[string]bool{}
	for _, rule := range m.RequireApproval {
		value := rule.AboveUSD
		if rule.AmountAbove != nil {
			value = rule.AmountAbove.Value
		}
		system := rule.System
		if system == "" {
			system = "all"
		}
		approvals[system+"|"+value] = true
	}
	for _, want := range []string{"all|100.00", "meta-ads|150.00"} {
		if !approvals[want] {
			t.Errorf("approvals = %v, missing %s (100.00 unscoped, 150.00 on meta-ads)", approvals, want)
		}
	}
	// The mandate is policy-valid but not installable without trust (P1-R01).
	if err := validateMandate(m); err != nil {
		t.Fatalf("imported mandate is not policy-valid: %v", err)
	}
	if err := validateMandateTrust(m, testTrustBaseline()); err == nil || !strings.Contains(err.Error(), "not installable") {
		t.Fatalf("imported mandate without trust: err = %v, want a not-installable error", err)
	}
}

func TestLegacyImportWithoutBaselineIsADraft(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	imported, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	mandatePath, toolsPath := writeImportFiles(t, imported, work)

	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", filepath.Join(work, "enforced")); code != 1 || !strings.Contains(errOut, "not installable") {
		t.Fatalf("plain compile of the trust-free import: exit %d stderr=%s, want exit 1 not installable", code, errOut)
	}
	draftDir := filepath.Join(work, "draft")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", draftDir, "--draft"); code != 0 {
		t.Fatalf("compile --draft exit %d stderr=%s", code, errOut)
	}
	if _, err := LoadMCPWrapper(filepath.Join(draftDir, "mcp.json")); err == nil {
		t.Fatal("the gate loaded a non-installable draft")
	}
}

func TestLegacyImportWithBaselineInstalls(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	baseline := &TrustBaseline{
		ApproverRegistryID: "reg1", ApproverRegistryVersion: 1,
		ApproverRegistryDigest: "sha256:abc", PrincipalIssuer: "https://accounts.example.com",
	}
	imported, err := ImportLegacyDeployment(dir, LegacyImportOptions{TrustBaseline: baseline})
	if err != nil {
		t.Fatal(err)
	}
	m := imported.Mandate
	if m.TrustSource != MandateTrustInherited {
		t.Errorf("trust_source = %q, want inherited", m.TrustSource)
	}
	if m.Principal.Issuer != baseline.PrincipalIssuer {
		t.Errorf("principal.issuer = %q, want the baseline issuer", m.Principal.Issuer)
	}
	if m.ApproverRegistry == nil || m.ApproverRegistry.Digest != baseline.ApproverRegistryDigest ||
		m.ApproverRegistry.ID != baseline.ApproverRegistryID || m.ApproverRegistry.Version != baseline.ApproverRegistryVersion {
		t.Errorf("approver_registry = %+v, want the baseline ref", m.ApproverRegistry)
	}
	work := t.TempDir()
	mandatePath, toolsPath := writeImportFiles(t, imported, work)
	baselinePath := writeImportJSON(t, filepath.Join(work, "trust-baseline.json"), baseline)
	outDir := filepath.Join(work, "out")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", outDir, "--trust-baseline", baselinePath); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	if _, err := LoadMCPWrapper(filepath.Join(outDir, "mcp.json")); err != nil {
		t.Fatalf("the gate refused an installable import: %v", err)
	}
}

func TestLegacyImportNeverWidens(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	imported, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	mandatePath, toolsPath := writeImportFiles(t, imported, work)
	outDir := filepath.Join(work, "out")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
		"--out", outDir, "--draft"); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	compiled := compiledConstraints(t, outDir)
	legacy := AsMap(legacyLeafFixture()["constraints"])
	if widenings := constraintWidenings(t, legacy, compiled); len(widenings) != 0 {
		t.Fatalf("the import widened authority:\n%s", strings.Join(widenings, "\n"))
	}
	// The legacy stage ceiling still bounds every granted tool.
	if stage := stringField(legacy, "stage"); stage != "" {
		ceilingRank := stageRank[stage]
		for _, tool := range imported.Tools {
			if rank, ok := stageRank[tool.Stage]; ok && rank > ceilingRank {
				if grantExistsFor(imported.Mandate.Allow.Permissions, tool) {
					t.Errorf("tool %q stage %q exceeds the legacy ceiling %q", tool.Name, tool.Stage, stage)
				}
			}
		}
	}
	// Negative control: a deliberately widened mapping must fail the check.
	var widened map[string]any
	raw, err := json.Marshal(compiled)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &widened); err != nil {
		t.Fatal(err)
	}
	predicates, _ := widened["predicates"].([]any)
	seenMax := false
	for _, item := range predicates {
		p := AsMap(item)
		if p["type"] == "max" {
			p["value"] = "2500.00"
			seenMax = true
		}
	}
	if !seenMax {
		for i := range predicates {
			p := AsMap(predicates[i])
			if p["type"] == "sum_max" {
				p["max"] = "5000.00"
				seenMax = true
			}
		}
	}
	if !seenMax {
		t.Fatalf("no amount predicate to widen in %v", compiled["predicates"])
	}
	if widenings := constraintWidenings(t, legacy, widened); len(widenings) == 0 {
		t.Fatal("the direction check accepted a widened mapping")
	}
}

// grantExistsFor reports whether the mandate grants the tool's (action, system).
func grantExistsFor(grants []Grant, tool ToolMapping) bool {
	for _, g := range grants {
		if g.Action == tool.Action && g.System == tool.System {
			return true
		}
	}
	return false
}

func TestLegacyImportReportsUnmappable(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	imported, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(imported.Report.Mapped) == 0 {
		t.Fatal("report has no mapped entries")
	}
	unmappable := strings.Join(imported.Report.Unmappable, "\n")
	for _, want := range []string{"profile.max_chain_length", "downstream_url"} {
		if !strings.Contains(unmappable, want) {
			t.Errorf("unmappable report does not mention %q:\n%s", want, unmappable)
		}
	}
	warnings := strings.Join(imported.Report.Warnings, "\n")
	for _, want := range []string{"ghost.action", "trust baseline"} {
		if !strings.Contains(warnings, want) {
			t.Errorf("warnings do not mention %q:\n%s", want, warnings)
		}
	}
}

func TestLegacyImportRefusesUnexpressibleAuthority(t *testing.T) {
	cases := map[string]func(map[string]any){
		"audience pin": func(c map[string]any) {
			c["aud"] = "api.example.com"
		},
		"unknown constraint": func(c map[string]any) {
			c["denied_actions"] = []any{"support.export_customers"}
		},
		"non-amount predicate": func(c map[string]any) {
			c["predicates"] = []any{map[string]any{"type": "in", "path": "/attributes/region", "values": []any{"eu"}}}
		},
	}
	for name, mutate := range cases {
		leaf := legacyLeafFixture()
		mutate(AsMap(leaf["constraints"]))
		dir := writeLegacyDeployment(t, legacyToolsFixture(), leaf, nil)
		if _, err := ImportLegacyDeployment(dir, LegacyImportOptions{}); err == nil {
			t.Errorf("%s: import accepted authority it cannot express", name)
		}
	}
}

func TestLegacyImportIsIdempotent(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	first, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := ImportLegacyDeployment(dir, LegacyImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	encode := func(imported *LegacyImport) []byte {
		data, err := json.MarshalIndent(imported.Mandate, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if !bytes.Equal(encode(first), encode(second)) {
		t.Fatalf("two imports of the same deployment differ:\n%s\n---\n%s", encode(first), encode(second))
	}
	digests := map[string]string{}
	for name, imported := range map[string]*LegacyImport{"first": first, "second": second} {
		work := t.TempDir()
		mandatePath, toolsPath := writeImportFiles(t, imported, work)
		outDir := filepath.Join(work, "out")
		if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath,
			"--out", outDir, "--draft"); code != 0 {
			t.Fatalf("%s compile exit %d stderr=%s", name, code, errOut)
		}
		digests[name] = bundleDigest(t, outDir)
	}
	if digests["first"] != digests["second"] {
		t.Fatalf("bundle digests differ across imports: %s vs %s", digests["first"], digests["second"])
	}
}

func TestMandateImportCLI(t *testing.T) {
	dir := writeLegacyDeployment(t, legacyToolsFixture(), legacyLeafFixture(), nil)
	outDir := filepath.Join(t.TempDir(), "imported")
	stdout, stderr, code := runCLI(t, "mandate", "import", "--from", dir, "--out", outDir)
	if code != 0 {
		t.Fatalf("mandate import exit %d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "imported") {
		t.Errorf("summary does not say imported:\n%s", stdout)
	}
	for _, name := range []string{"mandate.json", "tools.json"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Errorf("missing %s: %v", name, err)
		}
	}
	if !strings.Contains(stderr, "profile.max_chain_length") {
		t.Errorf("unmappable profile option not reported on stderr:\n%s", stderr)
	}
	// With a baseline the import is installable by construction.
	baselinePath := writeImportJSON(t, filepath.Join(t.TempDir(), "baseline.json"), TrustBaseline{
		ApproverRegistryID: "reg1", ApproverRegistryVersion: 1,
		ApproverRegistryDigest: "sha256:abc", PrincipalIssuer: "https://accounts.example.com",
	})
	outDir2 := filepath.Join(t.TempDir(), "imported-trusted")
	if _, stderr, code := runCLI(t, "mandate", "import", "--from", dir, "--out", outDir2, "--trust-baseline", baselinePath); code != 0 {
		t.Fatalf("mandate import --trust-baseline exit %d stderr=%s", code, stderr)
	}
	data, err := os.ReadFile(filepath.Join(outDir2, "mandate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m Mandate
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m.TrustSource != MandateTrustInherited || m.ApproverRegistry == nil {
		t.Fatalf("baseline trust not inherited: trust_source=%q registry=%+v", m.TrustSource, m.ApproverRegistry)
	}
	// Missing flags are a usage error.
	if _, _, code := runCLI(t, "mandate", "import"); code != 2 {
		t.Errorf("mandate import without flags exit %d, want 2", code)
	}
}
