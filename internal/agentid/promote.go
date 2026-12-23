package agentid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Promotion evidence and shadow bounds (P1-R13, P8-R06, conflict C1).
//
// A mandate version is promoted only on a shadow report - an artifact diff
// plus a shadow verdict delta over a receipt window - whose receipt count
// matches the chain-verified sink inside a closed window. The promotion
// record references the report digest and the window/count. Shadow and
// promotion are forbidden on the irreversible effect classes: spend, delete,
// deploy, privilege, export.

// irreversibleEffectClasses are the effect classes the spec forbids
// shadowing (P8-R06, SPEC §S.2 "Irreversible effect class").
var irreversibleEffectClasses = map[string]bool{
	"spend": true, "delete": true, "deploy": true, "privilege": true, "export": true,
}

// ShadowReport is the P1-R13 evidence document: the mandate change's
// artifact diff plus the shadow verdict delta over one receipt window.
type ShadowReport struct {
	SchemaVersion int                 `json:"schema_version"`
	Stage         string              `json:"stage"`
	Window        ShadowWindow        `json:"window"`
	Receipts      int                 `json:"receipts"`
	ArtifactDiff  map[string]any      `json:"artifact_diff"`
	VerdictDelta  *ShadowVerdictDelta `json:"verdict_delta"`
}

// ShadowWindow is the closed receipt window the shadow verdicts cover.
type ShadowWindow struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// ShadowVerdictDelta is the would-deny diff against the window.
type ShadowVerdictDelta struct {
	Matched    int `json:"matched"`
	WouldDeny  int `json:"would_deny"`
	WouldAllow int `json:"would_allow"`
}

// promotionShadowEvidence is what a validated shadow report contributes to
// the PromotionRecord.
type promotionShadowEvidence struct {
	ReportSHA string
	Receipts  int
	From      string
	To        string
}

// parseShadowReport strictly decodes and shape-checks a shadow report:
// version 1, a known mandate stage, a non-empty artifact diff and
// non-negative verdict counts.
func parseShadowReport(data []byte) (*ShadowReport, error) {
	if _, err := DecodeJSON(data); err != nil {
		return nil, fmt.Errorf("shadow report: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var report ShadowReport
	if err := dec.Decode(&report); err != nil {
		return nil, fmt.Errorf("shadow report: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("shadow report: trailing data after the JSON document")
	}
	if report.SchemaVersion != 1 {
		return nil, fmt.Errorf("shadow report: schema_version %d is unsupported (want 1)", report.SchemaVersion)
	}
	if _, ok := mandateStageRank(report.Stage); !ok {
		return nil, fmt.Errorf("shadow report: stage %q is not a mandate stage (read|plan|side_effect)", report.Stage)
	}
	if len(report.ArtifactDiff) == 0 {
		return nil, errors.New("shadow report: artifact_diff is required (the mandate change diff the promotion references)")
	}
	if report.VerdictDelta == nil {
		return nil, errors.New("shadow report: verdict_delta is required (the would-deny diff over the window)")
	}
	if report.VerdictDelta.Matched < 0 || report.VerdictDelta.WouldDeny < 0 || report.VerdictDelta.WouldAllow < 0 {
		return nil, errors.New("shadow report: verdict_delta counts must be non-negative")
	}
	return &report, nil
}

// validateWindow returns the window bounds after proving they are closed
// (a window that is still open has no verdict delta yet), ordered, and
// backed by at least one declared receipt.
func (r *ShadowReport) validateWindow(now time.Time) (from, to time.Time, err error) {
	from, err = time.Parse(timeLayout, r.Window.From)
	if err != nil {
		return from, to, fmt.Errorf("shadow report: window.from %q is not a %s timestamp", r.Window.From, timeLayout)
	}
	to, err = time.Parse(timeLayout, r.Window.To)
	if err != nil {
		return from, to, fmt.Errorf("shadow report: window.to %q is not a %s timestamp", r.Window.To, timeLayout)
	}
	if !from.Before(to) {
		return from, to, fmt.Errorf("shadow report: window.from %s must be before window.to %s", r.Window.From, r.Window.To)
	}
	if to.After(now) {
		return from, to, fmt.Errorf("shadow report: window ends at %s, after now %s: an open window has no verdict delta yet", r.Window.To, now.Format(timeLayout))
	}
	if r.Receipts < 1 {
		return from, to, errors.New("shadow report: receipts must be positive (the window must cover at least one receipt)")
	}
	return from, to, nil
}

// checkShadowStageSupport requires the shadow evidence to cover the highest
// stage the mandate can authorize. A mandate with no declared ceiling could
// reach any stage, so only side_effect evidence supports it (fail closed).
func checkShadowStageSupport(reportStage, ceiling string) error {
	reportRank, ok := mandateStageRank(reportStage)
	if !ok {
		return fmt.Errorf("shadow report: stage %q is not a mandate stage (read|plan|side_effect)", reportStage)
	}
	if ceiling == "" {
		if reportStage != "side_effect" {
			return fmt.Errorf("mandate declares no stage_ceiling; shadow evidence must cover side_effect, got %q", reportStage)
		}
		return nil
	}
	ceilingRank, ok := mandateStageRank(ceiling)
	if !ok {
		return fmt.Errorf("mandate stage_ceiling %q is unknown", ceiling)
	}
	if reportRank < ceilingRank {
		return fmt.Errorf("shadow report stage %q does not support the mandate's stage_ceiling %q", reportStage, ceiling)
	}
	return nil
}

// countReceiptsInWindow counts the chain-verified sink receipts issued in
// [from, to]; an unparseable issued_at is an error, never skipped.
func countReceiptsInWindow(ledger *Ledger, from, to time.Time) (int, error) {
	count := 0
	for _, receipt := range ledger.Receipts {
		issued, err := time.Parse(timeLayout, receipt.IssuedAt)
		if err != nil {
			return 0, fmt.Errorf("receipt %s has an unparseable issued_at %q", receipt.ID, receipt.IssuedAt)
		}
		if !issued.Before(from) && !issued.After(to) {
			count++
		}
	}
	return count, nil
}

// validatePromotionShadow is the P1-R13 evidence gate: the report must be
// well formed, its window closed, its stage must support the mandate's stage
// ceiling, and its receipt count must equal the chain-verified sink receipts
// inside the window. It returns the record fields the report contributes.
func validatePromotionShadow(data []byte, mandate *Mandate, ledger *Ledger, now time.Time) (promotionShadowEvidence, error) {
	var evidence promotionShadowEvidence
	report, err := parseShadowReport(data)
	if err != nil {
		return evidence, err
	}
	from, to, err := report.validateWindow(now)
	if err != nil {
		return evidence, err
	}
	if err := checkShadowStageSupport(report.Stage, mandate.StageCeiling); err != nil {
		return evidence, err
	}
	sinkReceipts, err := countReceiptsInWindow(ledger, from, to)
	if err != nil {
		return evidence, err
	}
	if report.Receipts != sinkReceipts {
		return evidence, fmt.Errorf("shadow report declares %d receipts but the sink holds %d in [%s, %s]: the receipt count must match the chain-verified window",
			report.Receipts, sinkReceipts, report.Window.From, report.Window.To)
	}
	sum := sha256.Sum256(data)
	evidence.ReportSHA = hex.EncodeToString(sum[:])
	evidence.Receipts = sinkReceipts
	evidence.From = report.Window.From
	evidence.To = report.Window.To
	return evidence, nil
}

// irreversibleGrantedEffects lists the irreversible effect classes the
// mandate grants (v1 exact grants and the legacy effects list), sorted.
func irreversibleGrantedEffects(m *Mandate) []string {
	classes := map[string]bool{}
	for _, grant := range m.Allow.Permissions {
		if irreversibleEffectClasses[grant.Effect] {
			classes[grant.Effect] = true
		}
	}
	for _, effect := range m.Allow.Effects {
		if irreversibleEffectClasses[effect] {
			classes[effect] = true
		}
	}
	out := make([]string, 0, len(classes))
	for class := range classes {
		out = append(out, class)
	}
	sort.Strings(out)
	return out
}

// refuseIrreversibleShadow refuses a shadow trial or a shadow-evidenced
// promotion for any irreversible effect class the mandate grants.
func refuseIrreversibleShadow(m *Mandate, command string) error {
	effects := irreversibleGrantedEffects(m)
	if len(effects) == 0 {
		return nil
	}
	quoted := make([]string, len(effects))
	for i, effect := range effects {
		quoted[i] = fmt.Sprintf("%q", effect)
	}
	return fmt.Errorf("%s: effect class %s is irreversible; shadow and promotion are forbidden on irreversible effect classes (spend, delete, deploy, privilege, export; P8-R06, P1-R13)",
		command, strings.Join(quoted, ", "))
}

// checkPromotionCanary keeps the canary field honest: a canary window that
// has not elapsed blocks the next promotion, and an unparseable window is
// refused rather than ignored.
func checkPromotionCanary(m *Mandate, now time.Time) error {
	if m.Promoted == nil || m.Promoted.CanaryUntil == "" {
		return nil
	}
	until, err := time.Parse(timeLayout, m.Promoted.CanaryUntil)
	if err != nil {
		return fmt.Errorf("canary_until %q is unparseable: %v", m.Promoted.CanaryUntil, err)
	}
	promotedAt, err := time.Parse(timeLayout, m.Promoted.PromotedAt)
	if err != nil {
		return fmt.Errorf("promoted_at %q is unparseable next to canary_until: %v", m.Promoted.PromotedAt, err)
	}
	if !until.After(promotedAt) {
		return fmt.Errorf("canary_until %s is not after promoted_at %s: the window is not honest", m.Promoted.CanaryUntil, m.Promoted.PromotedAt)
	}
	if now.Before(until) {
		return fmt.Errorf("canary window is still open until %s; promotion is blocked until it elapses", m.Promoted.CanaryUntil)
	}
	return nil
}
