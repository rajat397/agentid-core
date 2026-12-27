package agentid

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R8 falsifier: the stdlib-only Python second verifier reproduces the
// Go verdicts on the published P20 vectors (exit 3 = pending-pq
// reported, no mismatches), and a tampered copy fails with exit 1.
// Skipped only where python3 is unavailable (CI hosts have it).
func TestSecondVerifierPythonVectors(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	script := filepath.Join("..", "..", "tools", "second-verifier", "verify.py")
	vectors := filepath.Join("..", "..", "testdata", "p20-receipt-vectors.json")
	out, runErr := exec.Command(python, script, vectors).CombinedOutput()
	code := 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if runErr != nil {
		t.Fatal(runErr)
	}
	if code != 3 {
		t.Fatalf("second verifier exit = %d, want 3 (pending-pq reported, no mismatches):\n%s", code, out)
	}
	for _, want := range []string{"OK allow-valid", "OK deny-valid",
		"OK pending-pq", "OK tampered-reason-code", "0 mismatches"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("second verifier output missing %q:\n%s", want, out)
		}
	}
	// Negative control: flip a signed field; verifier must exit 1.
	data, err := os.ReadFile(vectors)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	entries := doc["entries"].([]any)
	first := entries[0].(map[string]any)
	receipt := first["receipt"].(map[string]any)
	receipt["fleet"] = "tampered-fleet"
	tampered, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	tamperPath := filepath.Join(t.TempDir(), "vectors.json")
	if err := os.WriteFile(tamperPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	out, runErr = exec.Command(python, script, tamperPath).CombinedOutput()
	code = 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	}
	if code != 1 {
		t.Fatalf("tampered vectors exit = %d, want 1:\n%s", code, out)
	}
}

// R8 slice (b) falsifier: live receipt and bundle modes verify
// without expected-verdict fixtures; broken chain linkage fails.
func TestSecondVerifierLiveModes(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	script := filepath.Join("..", "..", "tools", "second-verifier", "verify.py")
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "p20-receipt-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	entries := doc["entries"].([]any)
	receiptOf := func(i int) map[string]any { return entries[i].(map[string]any)["receipt"].(map[string]any) }
	dir := t.TempDir()
	onePath := filepath.Join(dir, "one.json")
	one, _ := json.Marshal(receiptOf(0))
	if err := os.WriteFile(onePath, one, 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, int) {
		out, runErr := exec.Command(python, append([]string{script}, args...)...).CombinedOutput()
		code := 0
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		}
		return string(out), code
	}
	out, code := run("--receipt", onePath)
	if code != 0 || !strings.Contains(out, "verdict=valid") {
		t.Fatalf("live receipt mode: exit=%d out=%s", code, out)
	}
	bundleDir := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	r2, _ := json.Marshal(receiptOf(1))
	if err := os.WriteFile(filepath.Join(bundleDir, "receipts.jsonl"),
		append(one, append([]byte("\n"), r2...)...), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = run("--bundle", bundleDir)
	if code != 1 || !strings.Contains(out, "linkage mismatch") {
		t.Fatalf("broken-linkage bundle: exit=%d out=%s, want exit1 linkage mismatch", code, out)
	}
	singleDir := filepath.Join(dir, "single")
	if err := os.MkdirAll(singleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(singleDir, "receipts.jsonl"), append(one, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code = run("--bundle", singleDir)
	if code != 0 {
		t.Fatalf("single-receipt bundle: exit=%d out=%s, want 0", code, out)
	}
}

// R8 P1 falsifier: a genuinely chained 2-receipt bundle (Go chain
// semantics: genesis zeros, prev_hash = previous bare hash) verifies
// exit 0 in live bundle mode.
func TestSecondVerifierValidChainBundle(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	signer, pub := newSigner(t, "chainkey")
	mkReceipt := func(prev, action string) *Receipt {
		r := &Receipt{
			SchemaVersion: 1, IssuedAt: "2026-12-27T00:00:00Z", Fleet: "test",
			Actor:        map[string]any{"agent_id": "agent"},
			DelegationID: "dlg_chain",
			Action:       action,
			Resource:     map[string]any{"system": "sys", "id": "x1"},
			Decision:     map[string]any{"result": "allowed", "outcome": "valid"},
			Outcome:      map[string]any{"status": "succeeded", "executed": true},
			ActionType:   "observed",
			PrevHash:     prev,
			SignatureAlg: "ES256",
		}
		hash, err := r.Hash()
		if err != nil {
			t.Fatal(err)
		}
		r.ID = "rcp_" + hash
		sig, err := signer.Sign(r.Body())
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = &sig
		return r
	}
	r1 := mkReceipt(stringsRepeatedZero, "sys.act1")
	r2 := mkReceipt(strings.TrimPrefix(r1.ID, "rcp_"), "sys.act2")
	dir := t.TempDir()
	line1, _ := json.Marshal(r1.ToMap())
	line2, _ := json.Marshal(r2.ToMap())
	bundleDir := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bundleDir, "receipts.jsonl"),
		append(append(line1, '\n'), append(line2, '\n')...), 0o600); err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "keys.json")
	keysDoc, _ := json.Marshal(map[string]any{"keys": map[string]string{signer.Kid(): string(pub)}})
	if err := os.WriteFile(keysPath, keysDoc, 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join("..", "..", "tools", "second-verifier", "verify.py")
	out, runErr := exec.Command(python, script, "--bundle", bundleDir, "--keys", keysPath).CombinedOutput()
	code := 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	}
	if code != 0 {
		t.Fatalf("valid chained bundle exit=%d, want 0:\n%s", code, out)
	}
	// Empty bundle is invalid.
	emptyDir := filepath.Join(dir, "empty")
	if err := os.MkdirAll(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(emptyDir, "receipts.jsonl"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, runErr = exec.Command(python, script, "--bundle", emptyDir, "--keys", keysPath).CombinedOutput()
	code = 0
	if exitErr, ok := runErr.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	}
	if code != 1 {
		t.Fatalf("empty bundle exit=%d, want 1:\n%s", code, out)
	}
}
