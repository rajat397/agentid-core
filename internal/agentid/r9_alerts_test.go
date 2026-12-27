package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// R9 slice (a): drift + expired mandate + recert-due become named-role
// alert events from data the gate already records.
func TestDoctorAlertsFireOnDriftExpiryRecert(t *testing.T) {
	dir := t.TempDir()
	regs := `[
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:aaa","manifest_digest":"m1","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-20T00:00:00Z"},
  {"harness_id":"h","server":"s","tool_name":"T","schema_digest":"sha256:bbb","manifest_digest":"m2","effect_class":"read","stage":"read","source":"discovery","provenance":"untrusted","discovered_at":"2026-12-27T00:00:00Z"}
]`
	if err := os.WriteFile(filepath.Join(dir, "registrations.json"), []byte(regs), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	report := BuildStewardReport(NewRegistrationStore(dir), nil,
		&Mandate{ExpiresAt: "2026-12-01T00:00:00Z", Version: 2}, now)
	events := ComputeAlerts(report, true, "policy-owner", now)
	kinds := map[string]bool{}
	for _, e := range events {
		kinds[e.Kind] = true
		if e.Role != "policy-owner" {
			t.Fatalf("alert role = %q, want policy-owner: %+v", e.Role, e)
		}
		if e.EvidenceDigest == "" {
			t.Fatalf("alert missing evidence digest: %+v", e)
		}
	}
	for _, want := range []string{"tool_drift", "mandate_expired", "recertification_due"} {
		if !kinds[want] {
			t.Fatalf("missing alert kind %q in %+v", want, events)
		}
	}
	// Quiet state: no signals -> no events.
	quiet := StewardReport{SchemaVersion: 1}
	if got := ComputeAlerts(quiet, false, "policy-owner", now); len(got) != 0 {
		t.Fatalf("quiet state must emit no alerts, got %+v", got)
	}
}

// R9 slice (b): deny-spike over the sink tail fires only at/above an
// operator-supplied threshold; below it stays silent.
func TestDenySpikeThreshold(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	mk := func(denied, allowed int) *Ledger {
		l := &Ledger{}
		for i := 0; i < denied; i++ {
			l.Receipts = append(l.Receipts, &Receipt{Decision: map[string]any{"result": "denied"}})
		}
		for i := 0; i < allowed; i++ {
			l.Receipts = append(l.Receipts, &Receipt{Decision: map[string]any{"result": "allowed"}})
		}
		return l
	}
	if _, fired := DenySpikeEvent(mk(3, 7), 10, 5, "policy-owner", now); fired {
		t.Fatal("3 denied in tail of 10 must not fire at threshold 5")
	}
	event, fired := DenySpikeEvent(mk(5, 5), 10, 5, "policy-owner", now)
	if !fired || event.Kind != "deny_spike" {
		t.Fatalf("5 denied in tail of 10 must fire deny_spike: %+v fired=%v", event, fired)
	}
	if event.EvidenceDigest == "" || event.Role != "policy-owner" {
		t.Fatalf("spike event incomplete: %+v", event)
	}
	// Old denials outside the tail window do not count.
	l := mk(0, 5)
	for i := 0; i < 5; i++ {
		l.Receipts = append([]*Receipt{{Decision: map[string]any{"result": "denied"}}}, l.Receipts...)
	}
	if _, fired := DenySpikeEvent(l, 5, 5, "policy-owner", now); fired {
		t.Fatal("denials outside the tail window must not fire")
	}
	// Threshold 0 disables (operator choice not yet made).
	if _, fired := DenySpikeEvent(mk(9, 1), 10, 0, "policy-owner", now); fired {
		t.Fatal("threshold 0 must disable deny-spike")
	}
}

// R9 slice (c): dedupe state suppresses repeats; a corrupt state file
// re-emits (never suppresses silently).
func TestAlertDedupeState(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	events := []AlertEvent{alertEvent("tool_drift", "policy-owner", "T", "active=a drifted=b", now)}
	dir := t.TempDir()
	state, corrupt := LoadAlertState(dir)
	if corrupt {
		t.Fatal("missing state file must be fresh, not corrupt")
	}
	fresh := FilterNewAlerts(events, state)
	if len(fresh) != 1 {
		t.Fatalf("first run must emit, got %d", len(fresh))
	}
	if err := state.Save(dir); err != nil {
		t.Fatal(err)
	}
	state2, corrupt := LoadAlertState(dir)
	if corrupt {
		t.Fatal("saved state must load clean")
	}
	if again := FilterNewAlerts(events, state2); len(again) != 0 {
		t.Fatalf("second run must dedupe, got %d", len(again))
	}
	// Corrupt state re-emits.
	if err := os.WriteFile(filepath.Join(dir, "alert-state.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	state3, corrupt := LoadAlertState(dir)
	if !corrupt {
		t.Fatal("corrupt state file must report corrupt")
	}
	if again := FilterNewAlerts(events, state3); len(again) != 1 {
		t.Fatalf("corrupt state must re-emit, got %d", len(again))
	}
}

// R9 slice (c): push notifier posts title/body to the webhook.
func TestSlackAlertNotifier(t *testing.T) {
	var body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		body = string(data)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	notifier := &SlackAlertNotifier{URL: server.URL}
	if err := notifier.NotifyAlert("agentid alert: tool_drift", "T drifted *today*"); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(body), &decoded); err != nil {
		t.Fatal(err)
	}
	text := stringValue(decoded["text"])
	if !strings.Contains(text, `tool\_drift`) || !strings.Contains(text, `\*today\*`) {
		t.Fatalf("mrkdwn must be escaped in webhook text: %s", text)
	}
}

type spyAlertNotifier struct{ titles []string }

func (s *spyAlertNotifier) NotifyAlert(title, body string) error {
	s.titles = append(s.titles, title+" :: "+body)
	return nil
}

// R3 slice (d): a pending approval older than its role TTL escalates
// to the deputy role; fresh pendings and unruled roles stay silent.
func TestApprovalEscalationReachesDeputy(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	requests := []ApprovalRequest{
		{ID: "apr_old", Status: "pending", ApproverRole: "sec-lead",
			CreatedAt: now.Add(-2 * time.Hour).Format(timeLayout)},
		{ID: "apr_fresh", Status: "pending", ApproverRole: "sec-lead",
			CreatedAt: now.Add(-10 * time.Minute).Format(timeLayout)},
		{ID: "apr_norule", Status: "pending", ApproverRole: "other",
			CreatedAt: now.Add(-3 * time.Hour).Format(timeLayout)},
		{ID: "apr_done", Status: "approved", ApproverRole: "sec-lead",
			CreatedAt: now.Add(-3 * time.Hour).Format(timeLayout)},
	}
	rules := map[string]ApprovalEscalationRule{
		"sec-lead": {TTL: time.Hour, DeputyRole: "ciso"},
	}
	events := AgedPendingAlerts(requests, rules, now)
	if len(events) != 1 || events[0].Kind != "approval_aged" || events[0].Subject != "apr_old" {
		t.Fatalf("aged events = %+v, want one approval_aged for apr_old", events)
	}
	if !strings.Contains(events[0].Detail, "ciso") {
		t.Fatalf("aged event must name deputy role: %+v", events[0])
	}
	spy := &spyAlertNotifier{}
	if err := NotifyAlerts(spy, events); err != nil {
		t.Fatal(err)
	}
	if len(spy.titles) != 1 || !strings.Contains(spy.titles[0], "ciso") {
		t.Fatalf("deputy notification missing: %+v", spy.titles)
	}
}

// P1-2 falsifier: aged-alert digests are stable across runs (age is
// volatile and excluded), so dedupe suppresses run 2.
func TestApprovalAgedDedupeStableAcrossRuns(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	requests := []ApprovalRequest{{ID: "apr_old", Status: "pending", ApproverRole: "sec-lead",
		CreatedAt: now.Add(-2 * time.Hour).Format(timeLayout)}}
	rules := map[string]ApprovalEscalationRule{"sec-lead": {TTL: time.Hour, DeputyRole: "ciso"}}
	first := AgedPendingAlerts(requests, rules, now)
	second := AgedPendingAlerts(requests, rules, now.Add(90*time.Second))
	if len(first) != 1 || len(second) != 1 {
		t.Fatalf("aged events: %v / %v", first, second)
	}
	if first[0].EvidenceDigest != second[0].EvidenceDigest {
		t.Fatalf("aged digest must be stable across runs: %s vs %s", first[0].EvidenceDigest, second[0].EvidenceDigest)
	}
	state := &AlertState{Seen: map[string]string{}}
	if got := FilterNewAlerts(first, state); len(got) != 1 {
		t.Fatalf("run1 must emit, got %d", len(got))
	}
	if got := FilterNewAlerts(second, state); len(got) != 0 {
		t.Fatalf("run2 must dedupe, got %d", len(got))
	}
}
