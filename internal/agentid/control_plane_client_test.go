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

	got, err := client.Pack(context.Background(), "support-refund-agent")
	if err != nil {
		t.Fatalf("first fetch: %v", err)
	}
	if got.SchemaVersion != 1 {
		t.Fatalf("pack = %+v", got)
	}
	// Cached within max age: no second request.
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1 while cached", requests.Load())
	}
	// Past max age: conditional refresh; 304 keeps the last-good pack.
	time.Sleep(60 * time.Millisecond)
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err != nil {
		t.Fatalf("refresh after 304: %v", err)
	}
	if requests.Load() != 2 {
		t.Fatalf("requests = %d, want 2 after refresh", requests.Load())
	}
	// Fetch failure inside max age: last-good still served.
	fail.Store(true)
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err != nil {
		t.Fatalf("failure inside max age must serve last-good: %v", err)
	}
	// Fetch failure past max age: fail closed (policy unavailable).
	time.Sleep(60 * time.Millisecond)
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err == nil {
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
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err == nil {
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
	stdout, errOut, code := runCLI(t, "pack", "fetch", "--control-plane", server.URL, "--agent", "support-refund-agent", "--trusted-signer", pubPath, "--out", outPath)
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
	if _, _, code := runCLI(t, "pack", "fetch", "--agent", "support-refund-agent", "--out", outPath); code != 2 {
		t.Fatalf("missing control plane exit=%d want 2", code)
	}
	if !strings.Contains(stdout, "support-refund-agent") {
		t.Fatalf("fetch output must name the agent:\n%s", stdout)
	}
}

func TestControlPlaneClientAgentBinding(t *testing.T) {
	signer, pub := newSigner(t, "pack_signer")
	makePack := func(agentID string) MandatePack {
		pack := packFixture(t)
		pack.Mandate = map[string]any{}
		for k, v := range packFixture(t).Mandate {
			pack.Mandate[k] = v
		}
		pack.Mandate["agent_id"] = agentID
		if err := SignMandatePack(&pack, signer); err != nil {
			t.Fatal(err)
		}
		return pack
	}
	packA := makePack("agent-A")
	packB := makePack("agent-B")
	var misbind atomic.Bool
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch {
		case strings.HasSuffix(r.URL.Path, "/agent-A/latest"):
			json.NewEncoder(w).Encode(packA)
		case strings.HasSuffix(r.URL.Path, "/agent-B/latest") && misbind.Load():
			json.NewEncoder(w).Encode(packA) // wrong pack for B
		case strings.HasSuffix(r.URL.Path, "/agent-B/latest"):
			json.NewEncoder(w).Encode(packB)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := NewControlPlaneClient(server.URL, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	gotA, err := client.Pack(context.Background(), "agent-A")
	if err != nil || stringField(gotA.Mandate, "agent_id") != "agent-A" {
		t.Fatalf("A pack = %v, %v", gotA.Mandate["agent_id"], err)
	}
	gotB, err := client.Pack(context.Background(), "agent-B")
	if err != nil {
		t.Fatal(err)
	}
	if stringField(gotB.Mandate, "agent_id") != "agent-B" {
		t.Fatalf("cache served %q for agent-B", stringField(gotB.Mandate, "agent_id"))
	}
	// A pack that names another agent is refused.
	misbind.Store(true)
	fresh, err := NewControlPlaneClient(server.URL, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Pack(context.Background(), "agent-B"); err == nil {
		t.Fatal("pack bound to another agent accepted")
	}
}

func TestControlPlaneClientEdgeCases(t *testing.T) {
	pack, pub := signedPackForTest(t)
	goodDigest, err := pack.Digest()
	if err != nil {
		t.Fatal(err)
	}
	otherSigner, _ := newSigner(t, "other_signer")
	badPack := pack
	badPack.Signature = nil
	if err := SignMandatePack(&badPack, otherSigner); err != nil {
		t.Fatal(err)
	}
	var mode atomic.Value
	mode.Store("good")
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch mode.Load() {
		case "good":
			json.NewEncoder(w).Encode(pack)
		case "other":
			json.NewEncoder(w).Encode(badPack)
		case "304":
			w.WriteHeader(http.StatusNotModified)
		}
	}))
	defer server.Close()
	client, err := NewControlPlaneClient(server.URL, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	client.now = func() time.Time { return clock }
	// MaxAge 0: nothing is cached as fresh; every call refetches.
	client.MaxAge = 0
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err != nil {
		t.Fatal(err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests with MaxAge=0 = %d, want 2", got)
	}
	// A rejected pack never replaces the last-good one.
	mode.Store("other")
	clock = clock.Add(time.Minute)
	if _, err := client.Pack(context.Background(), "support-refund-agent"); err == nil {
		t.Fatal("pack signed by an untrusted key served")
	}
	cached := client.cache["support-refund-agent"].pack
	cachedDigest, err := cached.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if cachedDigest != goodDigest {
		t.Fatalf("cache was replaced by the rejected pack: %s != %s", cachedDigest, goodDigest)
	}
	// 304 with no cached pack is an error, never an empty pack.
	fresh, err := NewControlPlaneClient(server.URL, string(pub))
	if err != nil {
		t.Fatal(err)
	}
	mode.Store("304")
	if _, err := fresh.Pack(context.Background(), "support-refund-agent"); err == nil {
		t.Fatal("304 without a cached pack accepted")
	}
}
