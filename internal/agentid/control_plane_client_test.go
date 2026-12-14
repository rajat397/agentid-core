package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func signedPackForTest(t *testing.T) (MandatePack, []byte) {
	t.Helper()
	pack := packFixture(t)
	signer, pub := newSigner(t, "pack_signer")
	if err := SignMandatePack(&pack, signer); err != nil {
		t.Fatal(err)
	}
	return pack, pub
}

func packServer(t *testing.T, pack MandatePack, requests *atomic.Int64, fail *atomic.Bool) *httptest.Server {
	t.Helper()
	data, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Write(data)
	}))
}

func TestControlPlaneClientStaleness(t *testing.T) {
	pack, pub := signedPackForTest(t)
	var requests atomic.Int64
	var fail atomic.Bool
	server := packServer(t, pack, &requests, &fail)
	defer server.Close()
	client, err := NewControlPlaneClient(server.URL, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	client.MaxAge = 50 * time.Millisecond
	client.now = func() time.Time { return time.Now() }

	got, err := client.Pack(context.Background(), "agent-1")
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if got.SchemaVersion != 1 {
		t.Fatalf("pack = %+v", got)
	}
	// Cached within max age: no second request.
	if _, err := client.Pack(context.Background(), "agent-1"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1 while cached", requests.Load())
	}
	// Past max age: conditional refresh; 304 keeps the last-good pack.
	time.Sleep(60 * time.Millisecond)
	if _, err := client.Pack(context.Background(), "agent-1"); err != nil {
		t.Fatalf("refresh after 304: %v", err)
	}
	if requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2 after refresh", requests.Load())
	}
	// Fetch failure inside max age: last-good still served.
	fail.Store(true)
	if _, err := client.Pack(context.Background(), "agent-1"); err != nil {
		t.Fatalf("failure inside max age must serve last-good: %v", err)
	}
	// Fetch failure past max age: fail closed (policy unavailable).
	time.Sleep(60 * time.Millisecond)
	if _, err := client.Pack(context.Background(), "agent-1"); err == nil {
		t.Fatal("stale pack served after max age with a failing control plane")
	}
}

func TestControlPlaneClientRejectsBadPack(t *testing.T) {
	pack, _ := signedPackForTest(t)
	_, otherPub := newSigner(t, "other")
	var requests atomic.Int64
	var fail atomic.Bool
	server := packServer(t, pack, &requests, &fail)
	defer server.Close()
	client, err := NewControlPlaneClient(server.URL, string(otherPub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Pack(context.Background(), "agent-1"); err == nil {
		t.Fatal("pack with an untrusted signature accepted")
	}
	if _, err := NewControlPlaneClient("http://cp.example.com", string(otherPub)); err == nil {
		t.Fatal("plaintext non-loopback control plane accepted")
	}
	if _, err := NewControlPlaneClient("", string(otherPub)); err == nil {
		t.Fatal("empty base url accepted")
	}
}

func TestPackFetchCLI(t *testing.T) {
	pack, pub := signedPackForTest(t)
	var requests atomic.Int64
	var fail atomic.Bool
	server := packServer(t, pack, &requests, &fail)
	defer server.Close()
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "pack.pub.pem")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "pack.json")
	stdout, errOut, code := runCLI(t, "pack", "fetch", "--control-plane", server.URL, "--agent", "agent-1", "--trusted-signer", pubPath, "--out", outPath)
	if code != 0 {
		t.Fatalf("pack fetch exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var fetched MandatePack
	if err := json.Unmarshal(data, &fetched); err != nil {
		t.Fatal(err)
	}
	if err := VerifyMandatePack(fetched, string(pub)); err != nil {
		t.Fatalf("fetched pack does not verify: %v", err)
	}
	if _, _, code := runCLI(t, "pack", "fetch", "--agent", "agent-1", "--out", outPath); code != 2 {
		t.Fatalf("missing control plane exit=%d want 2", code)
	}
	if !strings.Contains(stdout, "agent-1") {
		t.Fatalf("fetch output must name the agent:\n%s", stdout)
	}
}
