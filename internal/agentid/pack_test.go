package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func packFixture(t *testing.T) MandatePack {
	t.Helper()
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19999/")
	pack, err := BuildMandatePack(mandatePath, toolsPath, "", "")
	if err != nil {
		t.Fatal(err)
	}
	return pack
}

func TestPackBuildSignVerify(t *testing.T) {
	pack := packFixture(t)
	if pack.SchemaVersion != 1 || len(pack.Tools) != 3 {
		t.Fatalf("pack = %+v", pack)
	}
	digest, err := pack.Digest()
	if err != nil || digest == "" {
		t.Fatalf("digest = %q, %v", digest, err)
	}
	again, err := pack.Digest()
	if err != nil || again != digest {
		t.Fatal("pack digest is not deterministic")
	}
	signer, pub := newSigner(t, "pack_signer")
	if err := VerifyMandatePack(pack, string(pub)); err == nil {
		t.Fatal("unsigned pack verified")
	}
	if err := SignMandatePack(&pack, signer); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMandatePack(pack, string(pub)); err != nil {
		t.Fatalf("signed pack rejected: %v", err)
	}
	// Tampering with the mandate changes the signed payload.
	tampered := pack
	tampered.Mandate = map[string]any{}
	for k, v := range pack.Mandate {
		tampered.Mandate[k] = v
	}
	tampered.Mandate["agent_id"] = "swapped-agent"
	if err := VerifyMandatePack(tampered, string(pub)); err == nil {
		t.Fatal("tampered pack verified")
	}
	_, otherPub := newSigner(t, "other")
	if err := VerifyMandatePack(pack, string(otherPub)); err == nil {
		t.Fatal("pack verified against an untrusted key")
	}
	// Content change changes the digest.
	changed := pack
	changed.Mandate = map[string]any{}
	for k, v := range pack.Mandate {
		changed.Mandate[k] = v
	}
	changed.Mandate["agent_id"] = "another-agent"
	changedDigest, _ := changed.Digest()
	if changedDigest == digest {
		t.Fatal("digest did not change with content")
	}
}

func TestPackProjectionAttenuation(t *testing.T) {
	pack := packFixture(t)
	withProjection := func(proj PackProjection) MandatePack {
		out := pack
		out.Projections = map[string]PackProjection{"test": withLineage(t, pack, proj)}
		return out
	}
	// Narrowing projection is fine.
	if err := withProjection(PackProjection{
		Entry: "hook", Systems: []string{"zendesk"},
		ToolActions: []string{"support.ticket.lookup"},
		AllowedArgs: map[string][]string{"lookup_ticket": {"ticket_id"}},
	}).Validate(); err != nil {
		t.Fatalf("narrowing projection rejected: %v", err)
	}
	cases := map[string]PackProjection{
		"widening system": {Entry: "hook", Systems: []string{"zendesk", "stripe"}},
		"widening action": {Entry: "hook", ToolActions: []string{"support.ticket.lookup", "admin.grant"}},
		"widening arg":    {Entry: "hook", AllowedArgs: map[string][]string{"lookup_ticket": {"ticket_id", "admin"}}},
		"unknown tool":    {Entry: "hook", AllowedArgs: map[string][]string{"ghost_tool": {"x"}}},
		"unknown entry":   {Entry: "magic"},
	}
	for name, proj := range cases {
		t.Run(name, func(t *testing.T) {
			if err := withProjection(proj).Validate(); err == nil {
				t.Fatalf("widening projection %q accepted", name)
			}
		})
	}
}

// withLineage completes a projection with the pack's mandate lineage, which
// every projection must carry (P1-R09); the attenuation cases still fail on
// their own widening before lineage is checked.
func withLineage(t *testing.T, pack MandatePack, projection PackProjection) PackProjection {
	t.Helper()
	version, digest, index, err := pack.mandateLineage()
	if err != nil {
		t.Fatal(err)
	}
	projection.MandateVersion = version
	projection.MandateDigest = digest
	projection.ProvenanceIndex = index
	return projection
}

func TestPackProjectionMandateLineage(t *testing.T) {
	pack := packFixture(t)
	// A version-2 pack so the stale-version case is distinct from "missing".
	pack.Mandate["version"] = 2
	pack.Mandate["prev_version_hash"] = "previous"
	version, digest, index, err := pack.mandateLineage()
	if err != nil {
		t.Fatal(err)
	}
	if version != 2 || digest == "" || len(index) == 0 {
		t.Fatalf("lineage = %d %q %v", version, digest, index)
	}
	with := func(proj PackProjection) MandatePack {
		out := pack
		out.Projections = map[string]PackProjection{"p": proj}
		return out
	}
	valid := PackProjection{Entry: "hook", MandateVersion: version, MandateDigest: digest, ProvenanceIndex: index}
	if err := with(valid).Validate(); err != nil {
		t.Fatalf("valid projection rejected: %v", err)
	}
	altered := ProvenanceIndex{}
	extra := ProvenanceIndex{}
	for key, value := range index {
		altered[key] = value
		extra[key] = value
	}
	for key := range altered {
		altered[key] = "/allow/nope"
		break
	}
	extra["bundle.json#/not-emitted"] = "/allow"
	cases := map[string]PackProjection{
		"missing lineage": {Entry: "hook"},
		"stale version":   {Entry: "hook", MandateVersion: version - 1, MandateDigest: digest, ProvenanceIndex: index},
		"stale digest":    {Entry: "hook", MandateVersion: version, MandateDigest: "deadbeef", ProvenanceIndex: index},
		"future version":  {Entry: "hook", MandateVersion: version + 1, MandateDigest: digest, ProvenanceIndex: index},
		"missing index":   {Entry: "hook", MandateVersion: version, MandateDigest: digest},
		"altered index":   {Entry: "hook", MandateVersion: version, MandateDigest: digest, ProvenanceIndex: altered},
		"extra index":     {Entry: "hook", MandateVersion: version, MandateDigest: digest, ProvenanceIndex: extra},
	}
	for name, proj := range cases {
		t.Run(name, func(t *testing.T) {
			if err := with(proj).Validate(); err == nil {
				t.Fatalf("%s accepted", name)
			}
		})
	}
}

func TestPackRequiresMandateProvenanceIndex(t *testing.T) {
	pack := packFixture(t)
	if len(pack.ProvenanceIndex) == 0 {
		t.Fatal("built pack has no provenance index")
	}
	forged := MandatePack{SchemaVersion: pack.SchemaVersion, Mandate: pack.Mandate, Tools: pack.Tools, Profile: pack.Profile}
	if err := forged.Validate(); err == nil {
		t.Fatal("pack without provenance index accepted")
	}
	forged.ProvenanceIndex = ProvenanceIndex{"delegations.jsonl#/0/expires_at": "/allow"}
	if err := forged.Validate(); err == nil {
		t.Fatal("pack with a forged provenance index accepted")
	}
}

func TestPackApplyRecordsProjectionLineage(t *testing.T) {
	pack := packFixture(t)
	version, digest, index, err := pack.mandateLineage()
	if err != nil {
		t.Fatal(err)
	}
	pack.Projections = map[string]PackProjection{
		"h": {Entry: "hook", MandateVersion: version, MandateDigest: digest, ProvenanceIndex: index},
	}
	outDir := t.TempDir()
	if _, err := ApplyMandatePack(pack, "h", outDir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "harness.json"))
	if err != nil {
		t.Fatal(err)
	}
	var harness map[string]any
	if err := json.Unmarshal(data, &harness); err != nil {
		t.Fatal(err)
	}
	if intValue(harness["mandate_version"]) != version || stringField(harness, "mandate_digest") != digest {
		t.Fatalf("harness.json lineage = %v", harness)
	}
	recorded := AsMap(harness["provenance_index"])
	if len(recorded) != len(index) {
		t.Fatalf("harness.json provenance = %v, want %v", recorded, index)
	}
	// A stale projection is refused before anything is written.
	pack.Projections = map[string]PackProjection{
		"h": {Entry: "hook", MandateVersion: version, MandateDigest: "deadbeef", ProvenanceIndex: index},
	}
	if _, err := ApplyMandatePack(pack, "h", t.TempDir()); err == nil {
		t.Fatal("stale projection applied")
	}
}

func TestPackProjectionRefusesUngrantedToolPair(t *testing.T) {
	pack := packFixture(t)
	// The same action name exists on a system the mandate does not grant.
	// An action-only filter must not select it: the pair is checked as one
	// tuple (P2-R02), never as an independent action list x system list.
	pack.Tools = append(pack.Tools, ToolMapping{
		Name: "admin_ads", Action: "ad.credit.purchase", System: "stripe",
		Stage: StageSideEffect, AllowedArgs: []string{"amount"},
	})
	pack.Projections = map[string]PackProjection{
		"pair": {Entry: "hook", ToolActions: []string{"ad.credit.purchase"}},
	}
	if err := pack.Validate(); err == nil {
		t.Fatal("projection selecting an ungranted (action, system) pair accepted")
	}
}

func TestPackApply(t *testing.T) {
	pack := packFixture(t)
	pack.Projections = map[string]PackProjection{
		"claude-code": withLineage(t, pack, PackProjection{Entry: "hook", SettingsFragment: map[string]any{"hooks": map[string]any{"PreToolUse": []any{}}}}),
	}
	signer, pub := newSigner(t, "pack_signer")
	if err := SignMandatePack(&pack, signer); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(t.TempDir(), "pack.pub.pem")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(t.TempDir(), "pack.json")
	data, _ := json.Marshal(pack)
	if err := os.WriteFile(packPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(t.TempDir(), "claude")
	stdout, errOut, code := runCLI(t, "pack", "apply", "--file", packPath, "--harness", "claude-code", "--trusted-signer", pubPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("pack apply exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	digest, _ := pack.Digest()
	for _, name := range []string{"pack.signed.json", "mandate.json", "tools.json", "harness.json", "PACK-DIGEST"} {
		if _, err := os.Stat(filepath.Join(outDir, name)); err != nil {
			t.Fatalf("%s not written: %v", name, err)
		}
	}
	stamp, err := os.ReadFile(filepath.Join(outDir, "PACK-DIGEST"))
	if err != nil || strings.TrimSpace(string(stamp)) != digest {
		t.Fatalf("PACK-DIGEST = %q want %q", stamp, digest)
	}
	harnessData, err := os.ReadFile(filepath.Join(outDir, "harness.json"))
	if err != nil {
		t.Fatal(err)
	}
	var harness map[string]any
	if err := json.Unmarshal(harnessData, &harness); err != nil {
		t.Fatal(err)
	}
	if stringField(harness, "harness") != "claude-code" || stringField(harness, "pack_digest") != digest {
		t.Fatalf("harness.json = %v", harness)
	}
	// Unknown harness and untrusted pack are refused.
	if _, _, code := runCLI(t, "pack", "apply", "--file", packPath, "--harness", "nope", "--trusted-signer", pubPath, "--out", t.TempDir()); code != 1 {
		t.Fatalf("unknown harness exit=%d want 1", code)
	}
	_, otherPub := newSigner(t, "other")
	otherPath := filepath.Join(t.TempDir(), "other.pem")
	os.WriteFile(otherPath, otherPub, 0o644)
	if _, _, code := runCLI(t, "pack", "apply", "--file", packPath, "--harness", "claude-code", "--trusted-signer", otherPath, "--out", t.TempDir()); code != 1 {
		t.Fatalf("untrusted pack exit=%d want 1", code)
	}
	// verify subcommand
	if _, _, code := runCLI(t, "pack", "verify", "--file", packPath, "--trusted-signer", pubPath); code != 0 {
		t.Fatalf("pack verify exit %d", code)
	}
}

func TestPackBuildCLI(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19999/")
	dir := t.TempDir()
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	signerPath := filepath.Join(dir, "signer.pem")
	pubPath := filepath.Join(dir, "signer.pub.pem")
	os.WriteFile(signerPath, priv, 0o600)
	os.WriteFile(pubPath, pub, 0o644)
	packPath := filepath.Join(dir, "pack.json")
	stdout, errOut, code := runCLI(t, "pack", "build", "--mandate", mandatePath, "--tools", toolsPath, "--signer", signerPath, "--kid", "pack_signer", "--out", packPath)
	if code != 0 {
		t.Fatalf("pack build exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if _, _, code := runCLI(t, "pack", "verify", "--file", packPath, "--trusted-signer", pubPath); code != 0 {
		t.Fatalf("built pack does not verify")
	}
	if _, _, code := runCLI(t, "pack", "build", "--tools", toolsPath); code != 2 {
		t.Fatalf("missing mandate exit=%d want 2", code)
	}
}

func TestPackApplyNarrowsProjection(t *testing.T) {
	pack := packFixture(t)
	pack.Projections = map[string]PackProjection{
		"narrow": withLineage(t, pack, PackProjection{
			Entry: "wrap", Systems: []string{"zendesk"},
			ToolActions:  []string{"support.ticket.lookup"},
			AllowedArgs:  map[string][]string{"lookup_ticket": {"ticket_id"}},
			CeilingStage: StageSideEffect,
		}),
	}
	signer, pub := newSigner(t, "pack_signer")
	if err := SignMandatePack(&pack, signer); err != nil {
		t.Fatal(err)
	}
	outDir := t.TempDir()
	if _, err := ApplyMandatePack(pack, "narrow", outDir); err != nil {
		t.Fatal(err)
	}
	mandateData, err := os.ReadFile(filepath.Join(outDir, "mandate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mandate map[string]any
	if err := json.Unmarshal(mandateData, &mandate); err != nil {
		t.Fatal(err)
	}
	var systems []string
	for _, raw := range AsSlice(AsMap(mandate["allow"])["permissions"]) {
		systems = append(systems, stringField(AsMap(raw), "system"))
	}
	if len(systems) == 0 {
		t.Fatal("projected mandate has no permissions")
	}
	for _, system := range systems {
		if system != "zendesk" {
			t.Fatalf("projected mandate systems = %v, want only zendesk", systems)
		}
	}
	toolsData, err := os.ReadFile(filepath.Join(outDir, "tools.json"))
	if err != nil {
		t.Fatal(err)
	}
	var tools []ToolMapping
	if err := json.Unmarshal(toolsData, &tools); err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || tools[0].Name != "lookup_ticket" {
		t.Fatalf("projected tools = %+v, want only lookup_ticket", tools)
	}
	if len(tools[0].AllowedArgs) != 1 || tools[0].AllowedArgs[0] != "ticket_id" {
		t.Fatalf("projected args = %v, want [ticket_id]", tools[0].AllowedArgs)
	}
	_ = pub
}

func TestPackCeilingStageEnforced(t *testing.T) {
	pack := packFixture(t)
	pack.Projections = map[string]PackProjection{
		"too-low": withLineage(t, pack, PackProjection{Entry: "hook", CeilingStage: StageRead}),
	}
	if err := pack.Validate(); err == nil {
		t.Fatal("ceiling below a tool's stage accepted (purchase_ads is side_effect)")
	}
	pack.Projections = map[string]PackProjection{
		"ok": withLineage(t, pack, PackProjection{Entry: "hook", CeilingStage: StageSideEffect}),
	}
	if err := pack.Validate(); err != nil {
		t.Fatalf("valid ceiling rejected: %v", err)
	}
	pack.Projections = map[string]PackProjection{
		"bad": withLineage(t, pack, PackProjection{Entry: "hook", CeilingStage: "magic"}),
	}
	if err := pack.Validate(); err == nil {
		t.Fatal("invalid ceiling stage accepted")
	}
}

func TestPackProjectionResiduals(t *testing.T) {
	pack := packFixture(t)
	// Effects narrow like systems (and widen-checked).
	pack.Projections = map[string]PackProjection{
		"fx": withLineage(t, pack, PackProjection{Entry: "hook", Effects: []string{"read"}}),
	}
	if err := pack.Validate(); err != nil {
		t.Fatalf("narrowing effects rejected: %v", err)
	}
	outDir := t.TempDir()
	if _, err := ApplyMandatePack(pack, "fx", outDir); err != nil {
		t.Fatal(err)
	}
	mandateData, err := os.ReadFile(filepath.Join(outDir, "mandate.json"))
	if err != nil {
		t.Fatal(err)
	}
	var mandate map[string]any
	if err := json.Unmarshal(mandateData, &mandate); err != nil {
		t.Fatal(err)
	}
	var effects []string
	for _, raw := range AsSlice(AsMap(mandate["allow"])["permissions"]) {
		effects = append(effects, stringField(AsMap(raw), "effect"))
	}
	if len(effects) == 0 {
		t.Fatal("projected mandate has no permissions")
	}
	for _, effect := range effects {
		if effect != "read" {
			t.Fatalf("projected effects = %v, want only read", effects)
		}
	}
	pack.Projections = map[string]PackProjection{
		"fx": withLineage(t, pack, PackProjection{Entry: "hook", Effects: []string{"admin"}}),
	}
	if err := pack.Validate(); err == nil {
		t.Fatal("widening effects accepted")
	}
	// A projection that selects no tool is a build error, not an empty gate.
	pack.Projections = map[string]PackProjection{
		"empty": withLineage(t, pack, PackProjection{Entry: "hook", Systems: []string{"zendesk"}, ToolActions: []string{"ad.credit.purchase"}}),
	}
	if err := pack.Validate(); err == nil {
		t.Fatal("zero-tool projection accepted (would write an empty registry)")
	}
	// The signed pack in the applied dir is explicitly named as the authority
	// source, not an ambiguous pack.json.
	pack = packFixture(t)
	pack.Projections = map[string]PackProjection{"ok": withLineage(t, pack, PackProjection{Entry: "hook"})}
	outDir = t.TempDir()
	if _, err := ApplyMandatePack(pack, "ok", outDir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "pack.signed.json")); err != nil {
		t.Fatalf("pack.signed.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "pack.json")); !os.IsNotExist(err) {
		t.Fatal("ambiguous pack.json still written")
	}
}
