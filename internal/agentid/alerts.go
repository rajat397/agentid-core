package agentid

import (
	"fmt"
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
	e := AlertEvent{
		Kind: kind, Role: role, Subject: subject, Detail: detail,
		DetectedAt: now.UTC().Format(timeLayout),
	}
	e.EvidenceDigest = DigestSHA256([]byte(kind + "|" + role + "|" + subject + "|" + detail))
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
