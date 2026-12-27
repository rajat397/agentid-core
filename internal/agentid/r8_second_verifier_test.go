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
