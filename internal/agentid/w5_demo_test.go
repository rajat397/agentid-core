package agentid

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestW5DemoCLIProducesVerifiableArtifact(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "w5-artifact")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"w5-demo", "--out", outDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("w5-demo exit %d: %s", code, stderr.String())
	}
	for _, want := range []string{
		"W5 schema-drift proof",
		"approval=",
		"schema_digest=",
		"manifest_digest=",
		"denied_receipt=",
		"offline_verify=true",
		"bundle=",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("missing %q in output: %s", want, stdout.String())
		}
	}
	for _, name := range []string{"evidence-bundle.json", "receipt.json"} {
		path := filepath.Join(outDir, name)
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("missing artifact %s: %v", path, err)
		}
		if info.Size() == 0 {
			t.Fatalf("empty artifact %s", path)
		}
	}

	verified, problems := VerifyEvidenceBundleFile(filepath.Join(outDir, "evidence-bundle.json"))
	if !verified {
		t.Fatalf("on-disk bundle failed verification: %v", problems)
	}
}

func TestW5DemoDoesNotMutateProcessEnvironment(t *testing.T) {
	t.Setenv("AGENTID_W5_DEMO_TOKEN", "")
	outDir := filepath.Join(t.TempDir(), "w5-env")
	var stdout, stderr bytes.Buffer
	code := Run([]string{"w5-demo", "--out", outDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("w5-demo exit %d: %s", code, stderr.String())
	}
	if got := os.Getenv("AGENTID_W5_DEMO_TOKEN"); got != "" {
		t.Fatalf("w5-demo mutated process environment: %q", got)
	}
}
