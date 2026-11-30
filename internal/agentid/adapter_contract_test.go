package agentid

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAdapterContractCredentialHygieneChecksManifest(t *testing.T) {
	var downstreamCalls int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&downstreamCalls, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer downstream.Close()

	const credentialEnv = "AGENTID_ADAPTER_HYGIENE_TEST_TOKEN"
	const credentialValue = "adapter-hygiene-local-token"
	t.Setenv(credentialEnv, credentialValue)

	manifestPath := filepath.Join("..", "..", "adapters", "manifest.example.json")
	results, err := RunAdapterContractScenariosWithManifest(downstream.URL, credentialEnv,
		credentialValue, manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	result, ok := results["credential hygiene"]
	if !ok || !result.Pass {
		t.Fatalf("credential hygiene failed: %+v", result)
	}
}

func TestAdapterContractCredentialHygieneRejectsDirtyManifest(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer downstream.Close()

	const credentialEnv = "AGENTID_ADAPTER_HYGIENE_DIRTY_TOKEN"
	const credentialValue = "adapter-hygiene-dirty-token"
	t.Setenv(credentialEnv, credentialValue)
	manifestPath := filepath.Join(t.TempDir(), "manifest.json")
	dirtyManifest := `{"credential_value":"` + credentialValue + `"}`
	if err := os.WriteFile(manifestPath, []byte(dirtyManifest), 0600); err != nil {
		t.Fatal(err)
	}

	results, err := RunAdapterContractScenariosWithManifest(downstream.URL, credentialEnv,
		credentialValue, manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	result := results["credential hygiene"]
	if result.Pass || result.Reason != "credential value appears in adapter manifest" {
		t.Fatalf("dirty manifest was not rejected: %+v", result)
	}
}

func TestAdapterContractReferenceScenarios(t *testing.T) {
	var downstreamCalls int64
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&downstreamCalls, 1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	}))
	defer downstream.Close()

	const credentialEnv = "AGENTID_ADAPTER_CONTRACT_TEST_TOKEN"
	const credentialValue = "adapter-contract-local-token"
	t.Setenv(credentialEnv, credentialValue)

	results, err := RunAdapterContractScenarios(downstream.URL, credentialEnv, credentialValue)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"allow", "over-cap denial", "wrong audience", "revoked identity",
		"injected tool output", "schema drift", "offline verify", "credential hygiene",
	}
	if len(results) != len(want) {
		t.Fatalf("scenario count = %d, want %d: %+v", len(results), len(want), results)
	}
	for _, name := range want {
		result, ok := results[name]
		if !ok {
			t.Fatalf("missing scenario %q", name)
		}
		if !result.Pass {
			t.Fatalf("scenario %q failed: %s", name, result.Reason)
		}
	}
	if got := results["injected tool output"].Reason; !strings.Contains(got, "cannot override") || !strings.Contains(got, "trusted provenance preserved") {
		t.Fatalf("injected tool output scenario did not prove authority boundary: %s", got)
	}
	if got := atomic.LoadInt64(&downstreamCalls); got != 1 {
		t.Fatalf("downstream calls = %d, want 1 (allow only)", got)
	}
}
