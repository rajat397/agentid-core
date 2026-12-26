package agentid

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestBundleExpired(t *testing.T) {
	issued := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		now    time.Time
		issued time.Time
		ttl    time.Duration
		want   bool
	}{
		{"within ttl", issued.Add(time.Hour), issued, 2 * time.Hour, false},
		{"exactly at ttl", issued.Add(2 * time.Hour), issued, 2 * time.Hour, false},
		{"past ttl", issued.Add(2*time.Hour + time.Second), issued, 2 * time.Hour, true},
		{"no ttl disables the check", issued.Add(1000 * time.Hour), issued, 0, false},
		{"no issue time disables the check", issued.Add(1000 * time.Hour), time.Time{}, 2 * time.Hour, false},
	}
	for _, c := range cases {
		if got := bundleExpired(c.now, c.issued, c.ttl); got != c.want {
			t.Errorf("%s: bundleExpired = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseBundleWindow(t *testing.T) {
	issued, ttl, err := parseBundleWindow("2030-01-01T00:00:00Z", "")
	if err != nil || !issued.Equal(time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)) || ttl != DefaultBundleTTL {
		t.Fatalf("default ttl: issued=%v ttl=%v err=%v", issued, ttl, err)
	}
	if _, _, err := parseBundleWindow("not-a-time", ""); err == nil {
		t.Error("bad bundle_issued_at accepted, want error")
	}
	if _, _, err := parseBundleWindow("2030-01-01T00:00:00Z", "nope"); err == nil {
		t.Error("bad bundle_ttl accepted, want error")
	}
	if _, _, err := parseBundleWindow("2030-01-01T00:00:00Z", "0s"); err == nil {
		t.Error("zero bundle_ttl accepted, want error")
	}
	if i, d, err := parseBundleWindow("", "1h"); err != nil || !i.IsZero() || d != 0 {
		t.Errorf("empty issued_at should disable the check: issued=%v ttl=%v err=%v", i, d, err)
	}
}

func TestStaleBundleDeniesBeforeValidation(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	w := compileAndLoad(t, mandatePath, toolsPath, t.TempDir())
	w.config.BundleIssuedAt = time.Now().Add(-DefaultBundleTTL - time.Hour)
	w.config.BundleTTL = DefaultBundleTTL
	request := func() map[string]any {
		return map[string]any{"jsonrpc": "2.0", "id": float64(1), "method": "tools/call",
			"params": map[string]any{"name": "lookup_ticket", "arguments": map[string]any{"ticket_id": "T1"}}}
	}
	resp := w.HandleRPC(context.Background(), request())
	errObj := AsMap(resp["error"])
	if errObj == nil || !strings.Contains(stringField(errObj, "message"), "denied_policy_unavailable") {
		t.Fatalf("stale bundle response = %v, want a stale-bundle deny", resp)
	}
	w.config.BundleIssuedAt = time.Now()
	resp = w.HandleRPC(context.Background(), request())
	if errObj := AsMap(resp["error"]); errObj != nil && strings.Contains(stringField(errObj, "message"), "denied_policy_unavailable") {
		t.Fatalf("fresh bundle still reports stale: %v", resp)
	}
}
