package agentid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// AlertEvent is one pull-first owner alert (R9 slice a): kind, the
// role it routes to, the subject it concerns, and a digest over the
// event content so an operator's scheduler can dedupe downstream.
type AlertEvent struct {
	Kind           string `json:"kind"`
	Role           string `json:"role"`
	Subject        string `json:"subject"`
	Detail         string `json:"detail,omitempty"`
	DetectedAt     string `json:"detected_at"`
	EvidenceDigest string `json:"evidence_digest"`
}

func alertEvent(kind, role, subject, detail string, now time.Time) AlertEvent {
	return alertEventWithDigest(kind, role, subject, detail, detail, now)
}

// alertEventWithDigest digests digestDetail instead of detail, for
// events whose human detail carries volatile values (e.g. age) that
// must not defeat dedupe across runs.
func alertEventWithDigest(kind, role, subject, detail, digestDetail string, now time.Time) AlertEvent {
	e := AlertEvent{
		Kind: kind, Role: role, Subject: subject, Detail: detail,
		DetectedAt: now.UTC().Format(timeLayout),
	}
	e.EvidenceDigest = DigestSHA256([]byte(kind + "|" + role + "|" + subject + "|" + digestDetail))
	return e
}

// ComputeAlerts derives alert events from signals the gate already
// records: steward drift/unmapped tools, mandate expiry, and the
// wrapper's recertification-due predicate. No thresholds are invented
// here (owner choice): expiry fires only once expired; deny-spike and
// dedupe state are later slices.
func ComputeAlerts(report StewardReport, recertDue bool, role string, now time.Time) []AlertEvent {
	if role == "" {
		role = "policy-owner"
	}
	var events []AlertEvent
	for _, d := range report.Drifted {
		events = append(events, alertEvent("tool_drift", role, d.ToolName,
			"active="+d.ActiveSchemaDigest+" drifted="+d.DriftedSchemaDigest, now))
	}
	for _, n := range report.NewTools {
		events = append(events, alertEvent("tool_unmapped", role, n.ToolName,
			"schema="+n.SchemaDigest+" effect="+n.EffectClass, now))
	}
	if report.MandateExpired {
		events = append(events, alertEvent("mandate_expired", role, "mandate",
			"expires_at="+report.MandateExpiresAt, now))
	}
	if recertDue {
		events = append(events, alertEvent("recertification_due", role, "mandate",
			"recertify_every="+report.RecertifyEvery, now))
	}
	sort.Slice(events, func(i, j int) bool {
		if events[i].Kind != events[j].Kind {
			return events[i].Kind < events[j].Kind
		}
		return events[i].Subject < events[j].Subject
	})
	return events
}

// DenySpikeEvent implements R9 slice (b): an operator-thresholded
// deny-spike over the sink tail. threshold <= 0 disables (no invented
// thresholds); tail <= 0 falls back to the whole ledger.
func DenySpikeEvent(ledger *Ledger, tail, threshold int, role string, now time.Time) (AlertEvent, bool) {
	if ledger == nil || threshold <= 0 {
		return AlertEvent{}, false
	}
	receipts := ledger.Receipts
	if tail > 0 && tail < len(receipts) {
		receipts = receipts[len(receipts)-tail:]
	}
	denied := 0
	for _, r := range receipts {
		if stringField(r.Decision, "result") == "denied" {
			denied++
		}
	}
	if denied < threshold {
		return AlertEvent{}, false
	}
	return alertEvent("deny_spike", role, "sink",
		fmt.Sprintf("%d denied in last %d receipts (threshold %d)", denied, len(receipts), threshold), now), true
}

// --- R9 slice (c): dedupe state + push notifier -----------------------

// AlertState records which alert evidence digests have already been
// emitted, in <sink>/alert-state.json. A corrupt file loads as empty
// with corrupt=true: callers re-emit everything (never suppress
// silently) and surface the corruption.
type AlertState struct {
	Seen map[string]string `json:"seen"`
}

func alertStatePath(sinkDir string) string {
	return filepath.Join(sinkDir, "alert-state.json")
}

func LoadAlertState(sinkDir string) (*AlertState, bool) {
	state := &AlertState{Seen: map[string]string{}}
	if sinkDir == "" {
		return state, false
	}
	data, err := readBoundedFile(alertStatePath(sinkDir), maxBundleBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return state, false
		}
		return state, true
	}
	var decoded AlertState
	if err := json.Unmarshal(data, &decoded); err != nil || decoded.Seen == nil {
		return &AlertState{Seen: map[string]string{}}, true
	}
	return &decoded, false
}

func (s *AlertState) Save(sinkDir string) error {
	if sinkDir == "" || s == nil {
		return nil
	}
	if s.Seen == nil {
		s.Seen = map[string]string{}
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(sinkDir, 0o700); err != nil {
		return err
	}
	path := alertStatePath(sinkDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// FilterNewAlerts returns the events whose digest is not yet in state
// and marks them seen (in memory; caller saves).
func FilterNewAlerts(events []AlertEvent, state *AlertState) []AlertEvent {
	if state == nil {
		return events
	}
	if state.Seen == nil {
		state.Seen = map[string]string{}
	}
	var fresh []AlertEvent
	for _, event := range events {
		if _, seen := state.Seen[event.EvidenceDigest]; seen {
			continue
		}
		state.Seen[event.EvidenceDigest] = event.DetectedAt
		fresh = append(fresh, event)
	}
	return fresh
}

// AlertNotifier is the push shape for serve-mode processes; the
// pull-first doctor CLI remains the primary surface.
type AlertNotifier interface {
	NotifyAlert(title, body string) error
}

// SlackAlertNotifier POSTs a Slack incoming-webhook alert message,
// mirroring SlackWebhookNotifier's escaping discipline.
type SlackAlertNotifier struct {
	URL    string
	Client *http.Client
}

func (n *SlackAlertNotifier) NotifyAlert(title, body string) error {
	if n == nil || n.URL == "" {
		return fmt.Errorf("slack alert notifier not configured")
	}
	text := escapeSlackMrkdwn(title) + "\n" + escapeSlackMrkdwn(body)
	payload, err := json.Marshal(map[string]any{"text": text})
	if err != nil {
		return err
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Post(n.URL, "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("slack alert webhook: %s", resp.Status)
	}
	return nil
}

// NotifyAlerts pushes every event best-effort, returning the first error.
func NotifyAlerts(notifier AlertNotifier, events []AlertEvent) error {
	if notifier == nil {
		return nil
	}
	var firstErr error
	for _, event := range events {
		title := "agentid alert: " + event.Kind
		body := event.Subject
		if event.Detail != "" {
			body += " — " + event.Detail
		}
		body += " (role: " + event.Role + ")"
		if err := notifier.NotifyAlert(title, body); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ApprovalEscalationRule is one role's aged-pending escalation policy
// (R3 slice d): a pending request older than TTL escalates to DeputyRole.
type ApprovalEscalationRule struct {
	TTL        time.Duration
	DeputyRole string
}

// AgedPendingAlerts emits one approval_aged event per pending request
// older than its role's TTL. Requests without a rule, fresh requests,
// malformed CreatedAt, and non-pending requests stay silent.
func AgedPendingAlerts(requests []ApprovalRequest, rules map[string]ApprovalEscalationRule, now time.Time) []AlertEvent {
	var events []AlertEvent
	for _, req := range requests {
		if req.Status != "pending" {
			continue
		}
		rule, ok := rules[req.ApproverRole]
		if !ok || rule.TTL <= 0 {
			continue
		}
		created, err := time.Parse(timeLayout, req.CreatedAt)
		if err != nil {
			continue
		}
		age := now.Sub(created)
		if age <= rule.TTL {
			continue
		}
		detail := fmt.Sprintf("role=%s deputy=%s age=%s ttl=%s", req.ApproverRole, rule.DeputyRole, age.Round(time.Second), rule.TTL)
		stableDetail := fmt.Sprintf("role=%s deputy=%s ttl=%s", req.ApproverRole, rule.DeputyRole, rule.TTL)
		events = append(events, alertEventWithDigest("approval_aged", rule.DeputyRole, req.ID, detail, stableDetail, now))
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Subject < events[j].Subject })
	return events
}
