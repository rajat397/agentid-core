package agentid

import (
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"
)

// MandateDelta is the semantic authority diff between two mandate versions
// (P1-R07): Widens is true when next could exercise authority prev could not,
// and Reasons names each widening dimension (empty when Widens is false).
type MandateDelta struct {
	Widens  bool
	Reasons []string
}

// widen records one widening dimension.
func (d *MandateDelta) widen(format string, args ...any) {
	d.Widens = true
	d.Reasons = append(d.Reasons, fmt.Sprintf(format, args...))
}

// ClassifyMandateWidening decides whether next widens prev's compiled
// authority (P1-R07). The rule is deliberately conservative: an incomparable
// or unknown change counts as a widening, so a classifier bug costs an extra
// signature, never a silent widening.
//
// Per dimension:
//   - grants: next's exact (effect, action, system) tuples must be a subset
//     of prev's; the legacy systems/effects sets are subsets too.
//   - caps: every cap key present in prev must remain, with the same unit and
//     an amount no larger. A removed or raised cap widens; a new cap key only
//     adds a bound, so it narrows.
//   - windows: with prev windows present, every next window must sit inside
//     one prev window, and removing all windows widens. No prev window means
//     unbounded time, so adding one only narrows. Overlapping predecessor
//     windows are not unioned, which can only over-report a widening.
//   - deny: every prev clause must still be present (removing or altering a
//     deny widens).
//   - approvals: every prev rule must still be present exactly. This
//     deliberately flags even a stricter rule, because the comparison is
//     conservative (an altered rule is incomparable).
//   - stage_ceiling: read < plan < side_effect; a higher ceiling widens.
//   - expires_at: a later expiry widens.
//   - data_classes: next must be a subset of prev.
//   - session_scope: per_call < session < task; a longer scope widens.
//   - identity scope (id, agent_id, environment, principal): any change is a
//     different authority scope, so it widens.
//   - break_glass, unknown_effect_rule, approver_registry: any change is
//     incomparable and widens.
//   - recertify_every: a longer interval widens; evidence_retention and
//     retention_years: a shorter one widens.
//
// Not compared: descriptive fields (purpose, provenance), the promotion
// record, version/prev_version_hash (that is verifyMandateChain's job), and
// the tools registry (a compile input, not a mandate field).
func ClassifyMandateWidening(prev, next *Mandate) MandateDelta {
	var d MandateDelta
	if prev == nil || next == nil {
		d.widen("a missing mandate is incomparable")
		return d
	}

	if prev.ID != next.ID {
		d.widen("mandate id %q -> %q", prev.ID, next.ID)
	}
	if prev.AgentID != next.AgentID {
		d.widen("agent_id %q -> %q", prev.AgentID, next.AgentID)
	}
	if prev.Environment != next.Environment {
		d.widen("environment %q -> %q", prev.Environment, next.Environment)
	}
	if prev.Principal != next.Principal {
		d.widen("principal changed")
	}

	prevGrants := map[Grant]bool{}
	for _, g := range prev.Allow.Permissions {
		prevGrants[g] = true
	}
	for _, g := range next.Allow.Permissions {
		if !prevGrants[g] {
			d.widen("grant added (%s, %s, %s)", g.Effect, g.Action, g.System)
		}
	}
	widenIfNotSubset(&d, "allow.systems", prev.Allow.Systems, next.Allow.Systems)
	widenIfNotSubset(&d, "allow.effects", prev.Allow.Effects, next.Allow.Effects)

	prevCaps, nextCaps := mandateCapBounds(prev), mandateCapBounds(next)
	for _, key := range sortedCapKeys(prevCaps) {
		p := prevCaps[key]
		n, ok := nextCaps[key]
		if !ok {
			d.widen("cap %q removed", key)
			continue
		}
		if p.amount == nil || n.amount == nil || p.unit != n.unit {
			d.widen("cap %q is incomparable (unit %q -> %q)", key, p.unit, n.unit)
			continue
		}
		if n.amount.Cmp(p.amount) > 0 {
			d.widen("cap %q raised %s -> %s", key, p.amount.RatString(), n.amount.RatString())
		}
	}

	prevWindows, nextWindows := mandateWindows(prev), mandateWindows(next)
	if len(prevWindows) > 0 {
		if len(nextWindows) == 0 {
			d.widen("allow.windows removed")
		}
		for i, w := range nextWindows {
			if !w.ok {
				d.widen("allow.windows[%d] is unparseable", i)
				continue
			}
			contained := false
			for _, p := range prevWindows {
				if p.ok && !w.from.Before(p.from) && !w.until.After(p.until) {
					contained = true
					break
				}
			}
			if !contained {
				d.widen("allow.windows[%d] extends outside the predecessor's windows", i)
			}
		}
	}

	prevDeny := map[string]bool{}
	for _, c := range prev.Deny {
		prevDeny[mandateClauseKey(c)] = true
	}
	for _, c := range next.Deny {
		delete(prevDeny, mandateClauseKey(c))
	}
	for _, key := range sortedBoolKeys(prevDeny) {
		d.widen("deny clause removed or altered: %s", key)
	}

	prevApprovals := map[string]bool{}
	for _, a := range prev.RequireApproval {
		prevApprovals[mandateApprovalKey(a)] = true
	}
	for _, a := range next.RequireApproval {
		delete(prevApprovals, mandateApprovalKey(a))
	}
	for _, key := range sortedBoolKeys(prevApprovals) {
		d.widen("approval rule removed or altered: %s", key)
	}

	prevStage, prevStageOK := mandateStageRank(prev.StageCeiling)
	nextStage, nextStageOK := mandateStageRank(next.StageCeiling)
	if !prevStageOK || !nextStageOK {
		d.widen("stage_ceiling is unknown (%q -> %q)", prev.StageCeiling, next.StageCeiling)
	} else if nextStage > prevStage {
		d.widen("stage_ceiling raised %q -> %q", prev.StageCeiling, next.StageCeiling)
	}

	prevExpiry, prevExpiryErr := time.Parse(time.RFC3339, prev.ExpiresAt)
	nextExpiry, nextExpiryErr := time.Parse(time.RFC3339, next.ExpiresAt)
	if prevExpiryErr != nil || nextExpiryErr != nil {
		d.widen("expires_at is unparseable (%q -> %q)", prev.ExpiresAt, next.ExpiresAt)
	} else if nextExpiry.After(prevExpiry) {
		d.widen("expires_at extended %s -> %s", prev.ExpiresAt, next.ExpiresAt)
	}

	widenIfNotSubset(&d, "data_classes", prev.DataClasses, next.DataClasses)

	prevScope, prevScopeOK := mandateSessionRank(prev.SessionScope)
	nextScope, nextScopeOK := mandateSessionRank(next.SessionScope)
	if !prevScopeOK || !nextScopeOK {
		d.widen("session_scope is unknown (%q -> %q)", prev.SessionScope, next.SessionScope)
	} else if nextScope > prevScope {
		d.widen("session_scope lengthened %q -> %q", prev.SessionScope, next.SessionScope)
	}

	if !sameBreakGlass(prev.BreakGlass, next.BreakGlass) {
		d.widen("break_glass changed")
	}
	if !sameUnknownEffectRule(prev.UnknownEffectRule, next.UnknownEffectRule) {
		d.widen("unknown_effect_rule changed")
	}
	if !sameRegistryRef(prev.ApproverRegistry, next.ApproverRegistry) {
		d.widen("approver_registry changed")
	}

	if prev.RecertifyEvery != next.RecertifyEvery {
		p, errP := time.ParseDuration(prev.RecertifyEvery)
		n, errN := time.ParseDuration(next.RecertifyEvery)
		if errP != nil || errN != nil || n > p {
			d.widen("recertify_every %q -> %q", prev.RecertifyEvery, next.RecertifyEvery)
		}
	}
	if prev.EvidenceRetention != next.EvidenceRetention {
		p, errP := time.ParseDuration(prev.EvidenceRetention)
		n, errN := time.ParseDuration(next.EvidenceRetention)
		if errP != nil || errN != nil || n < p {
			d.widen("evidence_retention %q -> %q", prev.EvidenceRetention, next.EvidenceRetention)
		}
	}
	if next.RetentionYears < prev.RetentionYears {
		d.widen("retention_years %d -> %d", prev.RetentionYears, next.RetentionYears)
	}

	return d
}

// VerifyMandateChain checks that next is the immediate successor of prev: the
// same mandate id, version prev+1, and prev_version_hash equal to the
// canonical digest of prev (P1-R08, MD-E009). A skipped or rewritten version
// is rejected, never compared against the nearest available predecessor.
func VerifyMandateChain(prev, next *Mandate) error {
	if prev == nil || next == nil {
		return fmt.Errorf("mandate version chain: both versions are required (MD-E009)")
	}
	if next.ID != prev.ID {
		return fmt.Errorf("mandate version chain: id %q does not match predecessor id %q (MD-E009)", next.ID, prev.ID)
	}
	if next.Version != prev.Version+1 {
		return fmt.Errorf("mandate version chain: version %d does not directly follow predecessor version %d (MD-E009)", next.Version, prev.Version)
	}
	_, digest, err := canonicalMandateDigest(prev)
	if err != nil {
		return fmt.Errorf("mandate version chain: predecessor digest: %w", err)
	}
	if next.PrevVersionHash != digest {
		return fmt.Errorf("mandate version chain: prev_version_hash %q does not match predecessor digest %q (MD-E009)", next.PrevVersionHash, digest)
	}
	return nil
}

// widenIfNotSubset widens when next is not a subset of prev.
func widenIfNotSubset(d *MandateDelta, field string, prev, next []string) {
	prevSet := map[string]bool{}
	for _, v := range prev {
		prevSet[v] = true
	}
	for _, v := range next {
		if !prevSet[v] {
			d.widen("%s gained %q", field, v)
		}
	}
}

// capBound is one cap limit: an amount in minor units of unit. A nil amount
// is an unparseable value, which compares as incomparable.
type capBound struct {
	amount *big.Rat
	unit   string
}

// mandateCapBounds flattens the v1 caps list and the legacy object fields into
// one key -> bound map so both spellings are compared by the same rule.
func mandateCapBounds(m *Mandate) map[string]capBound {
	out := map[string]capBound{}
	for _, c := range m.Allow.Caps.List {
		out[c.Key] = capBound{amount: new(big.Rat).SetInt64(c.Amount), unit: c.Unit}
	}
	if c := m.Allow.Caps.MaxAmount; c != nil {
		out["max_amount"] = capBoundFromString(c.Value, c.Currency)
	}
	if m.Allow.Caps.MonthlySpendUSD != "" {
		out["monthly_spend_usd"] = capBoundFromString(m.Allow.Caps.MonthlySpendUSD, "USD")
	}
	return out
}

// capBoundFromString parses a decimal amount exactly; float parsing would lose
// a cent at the boundary.
func capBoundFromString(amount, unit string) capBound {
	if validateNumberBound(strings.TrimSpace(amount)) != nil {
		return capBound{unit: unit}
	}
	r, ok := new(big.Rat).SetString(strings.TrimSpace(amount))
	if !ok {
		return capBound{unit: unit}
	}
	return capBound{amount: r, unit: unit}
}

func sortedCapKeys(m map[string]capBound) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedBoolKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// mandateWindow is one parsed allow window; ok is false when unparseable.
type mandateWindow struct {
	from, until time.Time
	ok          bool
}

func mandateWindows(m *Mandate) []mandateWindow {
	out := make([]mandateWindow, 0, len(m.Allow.Windows))
	for _, w := range m.Allow.Windows {
		from, errFrom := time.Parse(time.RFC3339, w.From)
		until, errUntil := time.Parse(time.RFC3339, w.Until)
		out = append(out, mandateWindow{from: from, until: until, ok: errFrom == nil && errUntil == nil})
	}
	return out
}

// mandateClauseKey is a deterministic identity for a deny clause.
func mandateClauseKey(c Clause) string {
	data, err := json.Marshal(c)
	if err != nil {
		return fmt.Sprintf("%#v", c)
	}
	return string(data)
}

// mandateApprovalKey is a deterministic identity for an approval rule.
func mandateApprovalKey(a MandateApproval) string {
	data, err := json.Marshal(a)
	if err != nil {
		return fmt.Sprintf("%#v", a)
	}
	return string(data)
}

// mandateStageRank orders the stage ceiling read < plan < side_effect.
func mandateStageRank(stage string) (int, bool) {
	switch stage {
	case "read":
		return 0, true
	case "plan":
		return 1, true
	case "side_effect":
		return 2, true
	}
	return 0, false
}

// mandateSessionRank orders the session scope per_call < session < task.
func mandateSessionRank(scope string) (int, bool) {
	switch scope {
	case "per_call":
		return 0, true
	case "session":
		return 1, true
	case "task":
		return 2, true
	}
	return 0, false
}

func sameBreakGlass(a, b *BreakGlassRule) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameUnknownEffectRule(a, b *UnknownEffectRule) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameRegistryRef(a, b *RegistryRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
