package agentid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// The reload slice is P1-R12's refresh half: a running gate re-reads its
// configuration and the bundle artifacts it names and swaps them atomically,
// but only after the new configuration passes the exact same gates as startup
// (plus freshness). A refused reload never replaces the serving one.

// reloadDownstream is a live downstream so an allowed call returns a clean
// success instead of a transport failure (which would blur the
// allow/deny classification the concurrency test relies on).
func reloadDownstream(t *testing.T) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(server.Close)
	return server.URL
}

func callTool(t *testing.T, w *MCPWrapper, name string, args map[string]any) map[string]any {
	t.Helper()
	return w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args},
	})
}

// errorMessage returns the JSON-RPC error message of a response, or "".
func errorMessage(response map[string]any) string {
	return stringField(AsMap(response["error"]), "message")
}

// readJSONValue reads any JSON document (the tools registry is an array).
func readJSONValue(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return value
}

func writeJSONValue(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// recompile rewrites a deployment directory from a mandate file with one
// change applied through patch. The tools registry and the output directory
// stay the same, so the reload reads the same paths with new content.
func recompile(t *testing.T, mandatePath, toolsPath, out string, patch func(map[string]any)) {
	t.Helper()
	doc := readJSONDoc(t, mandatePath)
	patch(doc)
	patched := filepath.Join(t.TempDir(), "mandate.json")
	writeJSONDoc(t, patched, doc)
	if _, errOut, code := runCLI(t, "compile", "--mandate", patched, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("recompile exit %d stderr=%s", code, errOut)
	}
}

func denyLookup(doc map[string]any) {
	doc["deny"] = append(doc["deny"].([]any), map[string]any{
		"action": "support.ticket.lookup", "system": "zendesk",
	})
}

// TestReloadPicksUpValidatedConfig is the positive half: after a reload the
// gate enforces the new policy, not the one it started with.
func TestReloadPicksUpValidatedConfig(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)

	args := map[string]any{"ticket_id": "T1"}
	if resp := callTool(t, w, "lookup_ticket", args); AsMap(resp["error"]) != nil {
		t.Fatalf("lookup denied before reload: %v", resp["error"])
	}
	// The receipt chain is process state: a reload must continue it, never
	// replace the ledger with the freshly constructed one.
	before := len(w.Ledger().Receipts)
	recompile(t, mandatePath, toolsPath, dir, denyLookup)
	if err := w.Reload(); err != nil {
		t.Fatalf("reload of a valid new configuration refused: %v", err)
	}
	resp := callTool(t, w, "lookup_ticket", args)
	if AsMap(resp["error"]) == nil {
		t.Fatalf("lookup still allowed after reload, want the deny clause enforced: %v", resp)
	}
	if strings.Contains(errorMessage(resp), "unknown tool") {
		t.Fatalf("reloaded config lost the tool mapping: %v", resp["error"])
	}
	if after := len(w.Ledger().Receipts); after <= before {
		t.Fatalf("receipt chain reset by reload: %d receipts before, %d after", before, after)
	}
}

// TestReloadRefusesInvalidConfiguration is the fail-closed half: every gate
// that guards startup also guards a reload, and a refused reload leaves the
// last validated configuration serving.
func TestReloadRefusesInvalidConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(t *testing.T, dir string)
		want   string
	}{
		{"bad signature", func(t *testing.T, dir string) {
			bundlePath := filepath.Join(dir, "bundle.json")
			doc := readJSONDoc(t, bundlePath)
			signatures := signaturesFromMap(doc["signatures"])
			if len(signatures) == 0 {
				t.Fatal("compiled bundle carries no signatures")
			}
			raw, err := base64.RawURLEncoding.DecodeString(signatures[0].Value)
			if err != nil {
				t.Fatal(err)
			}
			raw[0] ^= 0x01
			signatures[0].Value = base64.RawURLEncoding.EncodeToString(raw)
			doc["signatures"] = signaturesToMap(signatures)
			writeJSONDoc(t, bundlePath, doc)
		}, "does not verify"},
		{"below floor", func(t *testing.T, dir string) {
			patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["mandate_floor_version"] = 9 })
		}, "below the configured floor"},
		{"stale lineage", func(t *testing.T, dir string) {
			// provenance_index is the deployed lineage copy; it is not part
			// of the rebuilt signed body, so this reaches the lineage gate
			// itself instead of failing earlier as a bundle digest mismatch.
			patchMCPConfig(t, dir, func(cfg map[string]any) {
				cfg["provenance_index"] = map[string]any{"delegations.jsonl#/0/constraints/permissions/0": "/mandate/nowhere"}
			})
		}, "lineage"},
		{"missing registry pin", func(t *testing.T, dir string) {
			registry := writeRegistryFile(t, approverRegistryDoc(1, "mallory"))
			patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["approver_registry_source"] = registry })
		}, "approver registry"},
		{"expired ttl", func(t *testing.T, dir string) {
			patchMCPConfig(t, dir, func(cfg map[string]any) {
				cfg["bundle_issued_at"] = time.Now().Add(-DefaultBundleTTL - time.Hour).UTC().Format(time.RFC3339)
			})
		}, "stale beyond its TTL"},
		{"process-owned resource change", func(t *testing.T, dir string) {
			// The running receipt chain cannot move its evidence wiring; a
			// reload applies all or nothing, so this is refused.
			patchMCPConfig(t, dir, func(cfg map[string]any) { cfg["evidence_dir"] = t.TempDir() })
		}, "evidence sink"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("TEST_TOKEN", "test-secret")
			mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
			dir := t.TempDir()
			w := compileAndLoad(t, mandatePath, toolsPath, dir)
			// The new content would change behavior if it were applied (the
			// lookup permission becomes deny-listed), so "still serves the
			// old config" is observable, not just an error-string check.
			recompile(t, mandatePath, toolsPath, dir, denyLookup)
			c.mutate(t, dir)
			err := w.Reload()
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("reload error = %v, want a refusal containing %q", err, c.want)
			}
			if resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "T1"}); AsMap(resp["error"]) != nil {
				t.Fatalf("refused reload replaced the serving configuration: lookup now denied: %v", resp["error"])
			}
			if got := renderMetric(t, w, `agentid_config_reloads_total{result="failure"}`); got != 1 {
				t.Fatalf("reload failure metric = %d, want 1", got)
			}
		})
	}
}

// renderMetric reads one rendered metric value from the wrapper's surface.
func renderMetric(t *testing.T, w *MCPWrapper, name string) int {
	t.Helper()
	if w.metrics == nil {
		t.Fatalf("wrapper has no metrics surface")
	}
	for _, line := range strings.Split(string(w.metrics.Render()), "\n") {
		if strings.HasPrefix(line, name+" ") {
			var value int
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, name+" "), "%d", &value); err != nil {
				t.Fatalf("metric line %q: %v", line, err)
			}
			return value
		}
	}
	return 0
}

// TestReloadKeepsTheConfigurationPath: the configuration path is an authority
// anchor fixed at load. Reload re-reads the same file (replace it atomically
// or via symlink); re-pointing a running gate at another file is refused.
func TestReloadKeepsTheConfigurationPath(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)
	other := filepath.Join(t.TempDir(), "mcp.json")
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", filepath.Dir(other)); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	err := w.ReloadFrom(other)
	if err == nil || !strings.Contains(err.Error(), "path") {
		t.Fatalf("reload from a different path error = %v, want an explicit path refusal", err)
	}
	if err := w.ReloadFrom(filepath.Join(dir, "mcp.json")); err != nil {
		t.Fatalf("reload from the load path refused: %v", err)
	}
}

// snapshotDir captures every file of a deployment directory in memory.
func snapshotDir(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	snap := map[string][]byte{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		snap[entry.Name()] = data
	}
	return snap
}

// restoreDir puts a snapshot back, removing files the snapshot does not have.
func restoreDir(t *testing.T, dir string, snap map[string][]byte) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if _, ok := snap[entry.Name()]; !ok && !entry.IsDir() {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, data := range snap {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestConcurrentCallsSeeOneConfigurationDuringReload hammers the gate while
// the configuration flips. Config A allows lookup_ticket; config B removes the
// tool AND deny-lists the action. A torn swap (B's chain with A's tools) would
// deny the lookup with a policy reason, which neither whole configuration
// produces: A allows, B says "unknown tool". Every response must be one of
// those two.
func TestConcurrentCallsSeeOneConfigurationDuringReload(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)
	snapA := snapshotDir(t, dir)

	// B: the action is deny-listed and the tool is gone from the registry.
	toolsDoc := readJSONValue(t, toolsPath)
	var kept []any
	for _, raw := range toolsDoc.([]any) {
		if stringField(AsMap(raw), "name") != "lookup_ticket" {
			kept = append(kept, raw)
		}
	}
	writeJSONValue(t, toolsPath, kept)
	recompile(t, mandatePath, toolsPath, dir, denyLookup)
	snapB := snapshotDir(t, dir)
	restoreDir(t, dir, snapA)

	var allowCount, denyCount int
	var counts sync.Mutex
	record := func(resp map[string]any) {
		counts.Lock()
		defer counts.Unlock()
		if errorMessage(resp) == "" {
			allowCount++
		} else {
			denyCount++
		}
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				resp := callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "T1"})
				msg := errorMessage(resp)
				if msg != "" && !strings.Contains(msg, "unknown tool") && !strings.Contains(msg, "denied_unknown_tool") {
					t.Errorf("torn configuration: %q (A allows, B says unknown tool)", msg)
					return
				}
				record(resp)
			}
		}()
	}
	// Alternate the on-disk deployment while the calls run, ending on B so
	// both whole-configuration outcomes are provably reachable in this run.
	for i := 0; i < 6; i++ {
		restoreDir(t, dir, snapB)
		if err := w.Reload(); err != nil {
			t.Fatalf("flip %d to B: %v", i, err)
		}
		restoreDir(t, dir, snapA)
		if err := w.Reload(); err != nil {
			t.Fatalf("flip %d to A: %v", i, err)
		}
	}
	restoreDir(t, dir, snapB)
	if err := w.Reload(); err != nil {
		t.Fatalf("final flip to B: %v", err)
	}
	record(callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "T1"}))
	close(stop)
	wg.Wait()
	counts.Lock()
	defer counts.Unlock()
	if allowCount == 0 || denyCount == 0 {
		t.Fatalf("run did not observe both configurations (allow=%d deny=%d)", allowCount, denyCount)
	}
}

// TestReloadMetrics: a reload outcome is observable on the metrics surface,
// next to the bundle staleness gauge.
func TestReloadMetrics(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)
	if err := w.Reload(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := renderMetric(t, w, `agentid_config_reloads_total{result="success"}`); got != 1 {
		t.Fatalf("reload success metric = %d, want 1", got)
	}
	os.Remove(filepath.Join(dir, "bundle.json"))
	if err := w.Reload(); err == nil {
		t.Fatal("reload with a missing bundle succeeded")
	}
	if got := renderMetric(t, w, `agentid_config_reloads_total{result="failure"}`); got != 1 {
		t.Fatalf("reload failure metric = %d, want 1", got)
	}
}

// TestWatchReloadSignal pins the SIGHUP trigger: one signal reloads, a refused
// reload keeps serving and is reported.
func TestWatchReloadSignal(t *testing.T) {
	t.Setenv("TEST_TOKEN", "test-secret")
	mandatePath, toolsPath := compileFixtures(t, reloadDownstream(t))
	dir := t.TempDir()
	w := compileAndLoad(t, mandatePath, toolsPath, dir)
	hup := make(chan os.Signal, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchReloadSignal(w, hup, io.Discard)
	}()
	recompile(t, mandatePath, toolsPath, dir, denyLookup)
	hup <- os.Interrupt // any value: the channel carries the trigger, kind is the OS's
	waitFor(t, func() bool {
		return AsMap(callTool(t, w, "lookup_ticket", map[string]any{"ticket_id": "T1"})["error"]) != nil
	})
	close(hup)
	<-done
}

// waitFor polls cond with a deadline, failing the test on timeout.
func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5s")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
