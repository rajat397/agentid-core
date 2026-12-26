package agentid

import "time"

// DisclosureEntry is one plain-language line of a principal disclosure
// (P15-R06): what was attempted, on which system, and how it ended. No
// amounts, attributes, or other principals' data are included.
type DisclosureEntry struct {
	At      string `json:"at"`
	Action  string `json:"action"`
	System  string `json:"system"`
	Outcome string `json:"outcome"`
}

// DisclosureEntries builds the principal's disclosure for a period:
// allowed and denied actions alike, filtered by pseudonymous principal
// digest (PseudonymousID of the raw principal id).
func DisclosureEntries(ledger *Ledger, principalDigest string, from, to time.Time) []DisclosureEntry {
	if ledger == nil {
		return nil
	}
	terminal := map[string]string{}
	for _, r := range ledger.Receipts {
		if intentID := stringField(r.Outcome, "intent_receipt_id"); intentID != "" {
			terminal[intentID] = stringField(r.Outcome, "status")
		}
	}
	var entries []DisclosureEntry
	for _, r := range ledger.Receipts {
		if _, isResult := r.Outcome["downstream_status"]; isResult {
			continue
		}
		ref := AsMap(r.Resource["principal_ref"])
		if stringField(ref, "digest") != principalDigest {
			continue
		}
		at, err := time.Parse(timeLayout, r.IssuedAt)
		if err != nil {
			continue
		}
		if !from.IsZero() && at.Before(from) {
			continue
		}
		if !to.IsZero() && at.After(to) {
			continue
		}
		outcome := terminal[r.ID]
		if outcome == "" {
			outcome = plainOutcome(stringField(r.Decision, "result"), stringField(r.Outcome, "status"))
		} else {
			outcome = plainOutcome("", outcome)
		}
		entries = append(entries, DisclosureEntry{
			At: r.IssuedAt, Action: r.Action,
			System: stringField(r.Resource, "system"), Outcome: outcome,
		})
	}
	return entries
}

func plainOutcome(result, status string) string {
	switch {
	case status == "succeeded":
		return "allowed and completed"
	case status == "failed":
		return "allowed but failed downstream"
	case status == "unknown":
		return "allowed, outcome unknown (reconciliation pending)"
	case status == "not_executed":
		return "allowed but not executed"
	case result == "allowed":
		return "allowed"
	case result == "denied" || status == "blocked":
		return "denied"
	default:
		return "recorded"
	}
}
