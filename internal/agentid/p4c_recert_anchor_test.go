package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func readMCPJSON(t *testing.T, dir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func writeMCPJSON(t *testing.T, dir string, doc map[string]any) {
	t.Helper()
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mcp.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// P4-C (adversarial P1/F5): the recertification anchor is the mandate's own
// issuance stamp carried into mcp.json, separate from the bundle freshness
// window. Recompiling the same mandate into the same output directory must not
// move the anchor.
func TestP4CRecompileSameMandateDoesNotResetRecertAnchor(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	doc := readMCPJSON(t, out)
	if stringValue(doc["mandate_issued_at"]) == "" {
		t.Fatal("compile did not stamp mandate_issued_at in mcp.json")
	}
	const pinned = "2020-01-01T00:00:00Z"
	doc["mandate_issued_at"] = pinned
	writeMCPJSON(t, out, doc)

	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("recompile exit %d stderr=%s", code, errOut)
	}
	after := readMCPJSON(t, out)
	if got := stringValue(after["mandate_issued_at"]); got != pinned {
		t.Fatalf("recompile of same mandate reset mandate_issued_at: got %q want %q", got, pinned)
	}
}

// P4-C (adversarial P1/F5): the gate anchors recertification on
// mandate_issued_at, not on the bundle freshness window. A fresh bundle with
// an old mandate issuance is recert_due; a recompile only moves bundle
// issuance.
func TestP4CRecertAnchorsOnMandateIssuedAtNotBundleIssuedAt(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	doc := readMCPJSON(t, out)
	now := time.Now().UTC()
	doc["mandate_issued_at"] = now.Add(-48 * time.Hour).Format(time.RFC3339)
	doc["bundle_issued_at"] = now.Format(time.RFC3339)
	doc["recertify_every"] = "24h"
	delete(doc, "config_digest_pin") // P8: post-compile edits invalidate the stamp
	writeMCPJSON(t, out, doc)

	w, err := LoadMCPWrapper(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !w.recertificationDue() {
		t.Fatal("gate used bundle_issued_at instead of mandate_issued_at for the recertification anchor")
	}
}
