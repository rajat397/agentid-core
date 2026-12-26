package agentid

import (
	"fmt"
	"strings"
)

// Mandate simulation (design §4.13): replay recent receipts against a
// draft mandate before enforcing it. A receipt is only simulated when its
// original action envelope can be reconstructed exactly (reconstructed
// digest == recorded envelope_digest); anything else is skipped, never
// guessed. Result receipts (downstream outcomes) are excluded: they repeat
// an authorization decision already replayed.

// SimulateSummary is the would-deny diff report.
type SimulateSummary struct {
	Receipts          int
	Replayed          int
	Skipped           int
	Excluded          int
	Matched           int
	WouldDeny         int // recorded allowed, draft denies (breaking)
	WouldDenyApproval int // recorded allowed via approval, draft denies for approval (expected)
	WouldAllow        int // recorded denied, draft allows (loosening)
	Diffs             []string
}

// actionFromReceipt reconstructs the original action request from a
// receipt. The receipt stores a projection of the envelope attributes
// (notably personal_data_refs is always present), so it tries a small
// ordered set of candidate reconstructions and accepts only one whose
// envelope digest equals the recorded envelope_digest; anything else is
// reported as not reconstructible rather than guessed.
func actionFromReceipt(receipt Receipt) (map[string]any, bool) {
	resource := receipt.Resource
	base := map[string]any{"action": receipt.Action}
	add := func(key string, value any) {
		if value == nil || stringValue(value) == "" {
			return
		}
		base[key] = value
	}
	add("system", resource["system"])
	add("stage", resource["stage"])
	add("resource_type", resource["type"])
	add("resource_id", resource["id"])
	add("nonce", resource["nonce"])
	// P10 retained operator fields (present on receipts minted since P10-A).
	add("actor", resource["actor"])
	add("delegation_id", resource["delegation_id"])
	add("policy_digest", resource["policy_digest"])
	add("tool_schema_digest", resource["tool_schema_digest"])
	add("tool_manifest_digest", resource["tool_manifest_digest"])
	if prov := stringListValue(resource["provenance"]); len(prov) > 0 {
		base["provenance"] = prov
	}
	attributes := AsMap(resource["attributes"])
	for key, value := range attributes {
		base[key] = value
	}
	var candidates []map[string]any
	// The receipt always records personal_data_refs; an empty list means
	// the action most likely had none.
	if refs, ok := attributes["personal_data_refs"].([]any); ok && len(refs) == 0 {
		withoutRefs := cloneStringMap(base)
		delete(withoutRefs, "personal_data_refs")
		candidates = append(candidates, withoutRefs)
	}
	candidates = append(candidates, base)
	// external_ref is reserved (never in attributes); the outcome records
	// it even when nil, so both spellings are plausible.
	if ref, has := receipt.Outcome["external_ref"]; has {
		withRef := cloneStringMap(base)
		withRef["external_ref"] = ref
		candidates = append(candidates, withRef)
		if ref != nil {
			withNil := cloneStringMap(base)
			withNil["external_ref"] = nil
			candidates = append(candidates, withNil)
		}
	}
	recorded := stringField(receipt.Decision, "envelope_digest")
	for _, candidate := range candidates {
		digest, err := EnvelopeDigest(candidate)
		if err == nil && digest == recorded {
			return candidate, true
		}
	}
	return nil, false
}

func cloneStringMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// SimulateReceipts replays the ledger against a compiled draft chain and
// classifies each authorization decision.
func SimulateReceipts(ledger *Ledger, chain []Delegation, profile Profile, rootPEM []byte) SimulateSummary {
	summary := SimulateSummary{Receipts: len(ledger.Receipts)}
	for _, receipt := range ledger.Receipts {
		if _, isResult := receipt.Outcome["downstream_status"]; isResult {
			summary.Excluded++
			continue
		}
		action, ok := actionFromReceipt(*receipt)
		if !ok {
			summary.Skipped++
			continue
		}
		summary.Replayed++
		result := Validate(chain, action, profile, rootPEM, ValidationOptions{At: receipt.IssuedAt})
		recordedAllow := stringField(receipt.Decision, "result") == "allowed"
		simAllow := result.Outcome == "valid"
		recorded := "denied"
		if recordedAllow {
			recorded = "allowed"
		}
		switch {
		case recordedAllow && !simAllow && strings.Contains(result.Reason, "approval"):
			summary.WouldDenyApproval++
			summary.Diffs = append(summary.Diffs, fmt.Sprintf(
				"would_deny_approval %s %s (%s): %s", receipt.ID, receipt.Action, recorded, result.Reason))
		case recordedAllow && !simAllow:
			summary.WouldDeny++
			summary.Diffs = append(summary.Diffs, fmt.Sprintf(
				"would_deny %s %s (%s): %s", receipt.ID, receipt.Action, recorded, result.Reason))
		case !recordedAllow && simAllow:
			summary.WouldAllow++
			summary.Diffs = append(summary.Diffs, fmt.Sprintf(
				"would_allow %s %s (%s)", receipt.ID, receipt.Action, recorded))
		default:
			summary.Matched++
		}
	}
	return summary
}
