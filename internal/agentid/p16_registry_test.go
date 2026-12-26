package agentid

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P16-R01/R06/R09: registration store lifecycle — idempotent same-digest,
// drift blocks, stable re-registration reclassifies, removal tombstones,
// reappearance is a new registration.
func TestP16RegistrationStoreLifecycle(t *testing.T) {
	dir := t.TempDir()
	store := NewRegistrationStore(dir)
	rec := ToolRegistration{
		HarnessID: "wrap", Server: "srv", ToolName: "lookup",
		SchemaDigest: "sha256:aaa", ManifestDigest: "sha256:m1",
		Effect: "read", Stage: StageRead, Source: "auto", Provenance: ProvenanceUntrusted,
		DiscoveredAt: time.Now().UTC().Format(timeLayout),
	}
	if err := store.Apply(rec, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Apply(rec, nil); err != nil {
		t.Fatal(err)
	}
	if got := len(store.Active()); got != 1 {
		t.Fatalf("idempotent re-register: active=%d want 1", got)
	}
	// Drift: new digest blocks.
	driftedRec := rec
	driftedRec.SchemaDigest = "sha256:bbb"
	if err := store.Apply(driftedRec, nil); err != nil {
		t.Fatal(err)
	}
	if !store.IsDrifted("wrap", "srv", "lookup") {
		t.Fatal("digest change did not drift")
	}
	if got := len(store.Active()); got != 0 {
		t.Fatalf("drifted tool still active: %d", got)
	}
	// Stable re-registration at new digest reclassifies.
	if err := store.Apply(driftedRec, nil); err != nil {
		t.Fatal(err)
	}
	if store.IsDrifted("wrap", "srv", "lookup") || len(store.Active()) != 1 {
		t.Fatal("stable re-registration did not reclassify to active")
	}
	// Removal tombstones; inventory retains history.
	if err := store.Tombstone("wrap", "srv", "lookup", time.Now().UTC().Format(timeLayout)); err != nil {
		t.Fatal(err)
	}
	if len(store.Active()) != 0 {
		t.Fatal("tombstoned tool still active")
	}
	tombstoned := 0
	for _, record := range store.Inventory() {
		if record.TombstonedAt != "" {
			tombstoned++
		}
	}
	if tombstoned != 1 {
		t.Fatalf("inventory tombstones=%d want 1 (history retained)", tombstoned)
	}
	// Reappearance = new registration, tombstone history retained.
	if err := store.Apply(rec, nil); err != nil {
		t.Fatal(err)
	}
	if len(store.Active()) != 1 {
		t.Fatal("reappearing tool not active")
	}
	// Persistence: fresh store over same dir reloads inventory.
	reloaded := NewRegistrationStore(dir)
	if len(reloaded.Inventory()) == 0 {
		t.Fatal("persisted registrations not reloaded")
	}
	_ = filepath.Separator
}

// P16-R08: signed registrations verify against trusted keys (TL-E004).
func TestP16SignedRegistrationVerification(t *testing.T) {
	store := NewRegistrationStore("")
	signer, pub := newSigner(t, "p16_reg_signer")
	rec := ToolRegistration{
		HarnessID: "wrap", Server: "srv", ToolName: "signed_tool",
		SchemaDigest: "sha256:aaa", ManifestDigest: "sha256:m1",
		Effect: "read", Stage: StageRead, Source: "operator",
	}
	sig, err := signer.Sign(rec.registrationBody())
	if err != nil {
		t.Fatal(err)
	}
	rec.Signature = &sig
	keys := signer.PublicKeys()
	if err := store.Apply(rec, keys); err != nil {
		t.Fatalf("valid signed registration refused: %v", err)
	}
	if len(store.Active()) != 1 {
		t.Fatal("signed registration not active")
	}
	// Tampered body under original signature: refused.
	tampered := rec
	tampered.Effect = "delete"
	tampered.ToolName = "signed_tool2"
	if err := store.Apply(tampered, keys); err == nil || !strings.Contains(err.Error(), "TL-E004") {
		t.Fatalf("tampered registration err=%v want TL-E004", err)
	}
	// Untrusted key: refused.
	other, _ := newSigner(t, "p16_reg_other")
	sig2, err := other.Sign(rec.registrationBody())
	if err != nil {
		t.Fatal(err)
	}
	forged := rec
	forged.ToolName = "forged_tool"
	forged.Signature = &sig2
	if err := store.Apply(forged, keys); err == nil || !strings.Contains(err.Error(), "TL-E004") {
		t.Fatalf("untrusted-key registration err=%v want TL-E004", err)
	}
	_ = pub
}

// P16-R06/R09 (proxy): schema drift blocks calls TL-E003 until stable
// re-registration; removal tombstones in inventory.
func TestP16ProxyDriftBlocksAndReclassifies(t *testing.T) {
	proxy := autoRegisterProxy(t, true)
	schemaV1 := map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}}
	schemaV2 := map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}, "limit": map[string]any{"type": "integer"}}}
	feedToolsList(t, proxy, []any{map[string]any{"name": "lookup", "inputSchema": schemaV1}})
	if _, ok := proxy.wrapper.tool("lookup"); !ok {
		t.Fatal("tool not registered at v1")
	}
	// Schema change: drift blocks.
	feedToolsList(t, proxy, []any{map[string]any{"name": "lookup", "inputSchema": schemaV2}})
	if !proxy.registrations.IsDrifted("wrap", "srv", "lookup") {
		t.Fatal("schema change did not drift registration")
	}
	forward, response := proxy.ProcessClient(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"lookup","arguments":{"q":"x"}}}`))
	if forward || !strings.Contains(string(response), "TL-E003") {
		t.Fatalf("drifted call not blocked TL-E003: forward=%v resp=%s", forward, response)
	}
	// Stable at v2: reclassified, callable again.
	feedToolsList(t, proxy, []any{map[string]any{"name": "lookup", "inputSchema": schemaV2}})
	if proxy.registrations.IsDrifted("wrap", "srv", "lookup") {
		t.Fatal("stable v2 list did not reclassify")
	}
	if _, ok := proxy.wrapper.tool("lookup"); !ok {
		t.Fatal("reclassified tool not in snapshot")
	}
	// Removal tombstones inventory.
	feedToolsList(t, proxy, []any{map[string]any{"name": "other"}})
	found := false
	for _, record := range proxy.registrations.Inventory() {
		if record.ToolName == "lookup" && record.TombstonedAt != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("removed tool has no tombstone record")
	}
}

// P16-R02 (mandate side): deny/require_approval effect selectors validate
// against the closed set at compile.
func TestP16MandateEffectSelectorsValidated(t *testing.T) {
	mandateMap := validV1Mandate()
	mandateMap["deny"] = []any{map[string]any{"effect": "obliterate", "action": "x.y"}}
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	doc := readJSONDoc(t, mandatePath)
	for k, v := range mandateMap {
		doc[k] = v
	}
	writeJSONDoc(t, mandatePath, doc)
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", t.TempDir()); code == 0 || !strings.Contains(errOut, "closed effect set") {
		t.Fatalf("deny selector compile code=%d err=%s, want closed-set refusal", code, errOut)
	}
}
