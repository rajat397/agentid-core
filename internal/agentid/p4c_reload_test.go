package agentid

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// P4-C (adversarial P1/F4): after a successful reload advances the status pin,
// an older list/token must still be refused (LC-E003) so revocations cannot be
// resurrected by reload-forward-then-replay.
func TestP4CReloadAdvancesStatusPin(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)

	statusSigner, _ := newSigner(t, "p4c_reload_status")
	now := int(dateTimeNow().Unix())
	v2 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now, 2)
	if err := w.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatalf("seed revocation pin refused: %v", err)
	}
	if w.statusVersion != 2 {
		t.Fatalf("pin = %d want 2", w.statusVersion)
	}

	writeStatusConfig := func(token string) {
		tokenPath := filepath.Join(dir, "status.jwt")
		if err := os.WriteFile(tokenPath, []byte(token), 0o644); err != nil {
			t.Fatal(err)
		}
		keysPath := filepath.Join(dir, "status-keys.json")
		keysJSON, _ := json.Marshal(statusSigner.PublicKeys())
		if err := os.WriteFile(keysPath, keysJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "mcp.json")
		doc := readJSONDoc(t, configPath)
		doc["status_token"] = tokenPath
		doc["status_keys"] = keysPath
		writeJSONDoc(t, configPath, doc)
	}

	v3 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked}, now, 3)
	writeStatusConfig(v3)
	if err := w.Reload(); err != nil {
		t.Fatalf("reload to v3 refused: %v", err)
	}
	if w.statusVersion != 3 {
		t.Fatalf("reload did not advance serving pin: got %d want 3", w.statusVersion)
	}

	// Replay older v2 after forward reload must fail.
	v1 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 2) // same version as old pin, different content
	_ = v1
	v2Replay := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid}, now, 2)
	writeStatusConfig(v2Replay)
	if err := w.Reload(); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("reload replay to v2 accepted after v3: %v", err)
	}
	if w.statusVersion != 3 {
		t.Fatalf("serving pin regressed/changed after refused reload: %d", w.statusVersion)
	}
	if err := w.RefreshStatus(v2Replay, statusSigner.PublicKeys(), 300); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("RefreshStatus replay to v2 accepted after v3 reload: %v", err)
	}
	// Same-version fork of the reloaded v3 must also be refused.
	v3Fork := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid, StatusValid}, now, 3)
	if err := w.RefreshStatus(v3Fork, statusSigner.PublicKeys(), 300); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("same-version v3 fork accepted after reload: %v", err)
	}
}

// P4-C (adversarial review finding 1): the status-pin check and swap must be
// atomic with RefreshStatus. A status refresh that advances the serving pin
// after the candidate was loaded must make applyReload refuse (LC-E003), never
// overwrite the newer pin/lookup with the older candidate.
func TestP4CApplyReloadRefusesStaleCandidateAfterStatusAdvance(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)

	statusSigner, _ := newSigner(t, "p4c_reload_race")
	now := int(dateTimeNow().Unix())
	v2 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now, 2)
	if err := w.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatalf("seed v2 pin: %v", err)
	}

	// Candidate config carries v3.
	tokenPath := filepath.Join(dir, "status.jwt")
	if err := os.WriteFile(tokenPath, []byte(mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked}, now, 3)), 0o644); err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "status-keys.json")
	keysJSON, _ := json.Marshal(statusSigner.PublicKeys())
	if err := os.WriteFile(keysPath, keysJSON, 0o644); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "mcp.json")
	doc := readJSONDoc(t, configPath)
	doc["status_token"] = tokenPath
	doc["status_keys"] = keysPath
	writeJSONDoc(t, configPath, doc)
	candidate, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatalf("load candidate v3: %v", err)
	}

	// A concurrent refresh advances the serving pin to v4 (revoked) between
	// the candidate load and the apply.
	v4 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked, StatusRevoked}, now, 4)
	if err := w.RefreshStatus(v4, statusSigner.PublicKeys(), 300); err != nil {
		t.Fatalf("advance to v4: %v", err)
	}

	if err := w.applyReload(candidate); err == nil || !strings.Contains(err.Error(), "LC-E003") {
		t.Fatalf("applyReload accepted a candidate older than the advanced serving pin: %v", err)
	}
	if w.statusVersion != 4 {
		t.Fatalf("serving pin rolled back to %d after refused applyReload (want 4)", w.statusVersion)
	}
	// The newer list still serves: a v3-configured refresh is refused.
	v3 := mustStatusToken(t, statusSigner, []int{StatusValid, StatusValid, StatusValid}, now, 3)
	if err := w.RefreshStatus(v3, statusSigner.PublicKeys(), 300); err == nil {
		t.Fatal("v3 refresh accepted after serving pin advanced to v4")
	}
}

// P4-C (adversarial re-review finding 1): Reload and RefreshStatus racing must
// not trip the race detector and must never end with a pin older than the
// concurrently accepted refresh.
func TestP4CReloadAndStatusRefreshConcurrent(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	statusSigner, _ := newSigner(t, "p4c_race_status")
	now := int(dateTimeNow().Unix())
	for i := 0; i < 5; i++ {
		dir := t.TempDir()
		w := compileAndLoad(t, mandatePath, toolsPath, dir)
		v2 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked}, now, 2)
		if err := w.RefreshStatus(v2, statusSigner.PublicKeys(), 300); err != nil {
			t.Fatalf("iteration %d seed v2: %v", i, err)
		}
		tokenPath := filepath.Join(dir, "status.jwt")
		if err := os.WriteFile(tokenPath, []byte(mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked}, now, 3)), 0o644); err != nil {
			t.Fatal(err)
		}
		keysPath := filepath.Join(dir, "status-keys.json")
		keysJSON, _ := json.Marshal(statusSigner.PublicKeys())
		if err := os.WriteFile(keysPath, keysJSON, 0o644); err != nil {
			t.Fatal(err)
		}
		configPath := filepath.Join(dir, "mcp.json")
		doc := readJSONDoc(t, configPath)
		doc["status_token"] = tokenPath
		doc["status_keys"] = keysPath
		writeJSONDoc(t, configPath, doc)

		v4 := mustStatusToken(t, statusSigner, []int{StatusRevoked, StatusRevoked, StatusRevoked, StatusRevoked}, now, 4)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = w.Reload()
		}()
		go func() {
			defer wg.Done()
			_ = w.RefreshStatus(v4, statusSigner.PublicKeys(), 300)
		}()
		wg.Wait()
		w.mu.RLock()
		version := w.statusVersion
		w.mu.RUnlock()
		if version != 4 {
			t.Fatalf("iteration %d: final status pin = %d, want 4 (concurrent reload rolled back refresh)", i, version)
		}
	}
}

// P4-C (adversarial confirmation): HandleRPC (with OTel exporter) and
// RevocationBound racing with Reload must be race-free.
func TestP4CReloadConcurrentWithHandleRPCAndRevocationBound(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", dir); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	configPath := filepath.Join(dir, "mcp.json")
	doc := readJSONDoc(t, configPath)
	doc["otel_endpoint"] = server.URL
	writeJSONDoc(t, configPath, doc)
	w, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := 0; i < 5; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			if err := w.Reload(); err != nil {
				errCh <- err
			}
		}()
		go func() {
			defer wg.Done()
			if bound := w.RevocationBound(); bound <= 0 {
				errCh <- fmt.Errorf("RevocationBound() = %v, want > 0", bound)
			}
		}()
		go func() {
			defer wg.Done()
			resp := w.HandleRPC(context.Background(), map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
			if AsMap(resp["error"]) != nil {
				errCh <- fmt.Errorf("tools/list failed: %v", resp["error"])
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
