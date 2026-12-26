package agentid

import (
	"fmt"
	"strings"
	"time"
)

// Tombstone records a chain-preserving erasure (P15-R02): the original
// receipt stays in the live chain untouched (hashes intact); redaction is
// applied only to exported copies, and the tombstone receipt (appended at
// the live head) is the sanctioned evidence of the mutation.
type Tombstone struct {
	ReceiptID      string
	SubjectRef     string
	RedactedFields []string
	Reason         string
	ExecutedBy     string
	ExecutedAt     string
	SuccessorHead  string
}

// HoldManifest is a signed legal hold (P15-R03). SubjectRef empty = all
// subjects. Until empty = indefinite.
type HoldManifest struct {
	Matter     string      `json:"matter"`
	Custodian  string      `json:"custodian"`
	SubjectRef string      `json:"subject_ref,omitempty"`
	Until      string      `json:"until,omitempty"`
	SignedBy   []Signature `json:"signed_by"`
}

// holdBody is the signed canonical body of a hold manifest.
func (h HoldManifest) holdBody() map[string]any {
	return map[string]any{
		"matter": h.Matter, "custodian": h.Custodian,
		"subject_ref": h.SubjectRef, "until": h.Until,
	}
}

// VerifyHoldManifest checks at least one valid signature from trusted keys.
func VerifyHoldManifest(h HoldManifest, keys map[string]string) error {
	if len(h.SignedBy) == 0 {
		return fmt.Errorf("EV-E003: hold manifest unsigned")
	}
	for _, sig := range h.SignedBy {
		material, ok := keys[sig.Kid]
		if !ok {
			continue
		}
		if VerifySignature(sig.Alg, material, h.holdBody(), sig.Value) {
			return nil
		}
	}
	return fmt.Errorf("EV-E003: hold manifest signature not verified by trusted keys")
}

// holdActive reports whether the hold covers subjectRef at now.
func (h HoldManifest) holdActive(subjectRef string, now time.Time) bool {
	if h.SubjectRef != "" && h.SubjectRef != subjectRef {
		return false
	}
	if h.Until != "" {
		until, err := time.Parse(timeLayout, h.Until)
		if err != nil || now.After(until) {
			return false
		}
	}
	return true
}

// successorHeadFor returns the hash the receipt after target carries (or
// the target's own hash when target is last): the re-anchor reference a
// verifier checks the successor's prev_hash against.
func successorHeadFor(ledger *Ledger, targetID string) (string, bool) {
	for i, r := range ledger.Receipts {
		if r.ID != targetID {
			continue
		}
		if i+1 < len(ledger.Receipts) {
			return ledger.Receipts[i+1].PrevHash, true
		}
		hash, err := r.Hash()
		if err != nil {
			return "", false
		}
		return hash, true
	}
	return "", false
}

// MintTombstone appends a signed tombstone receipt to the live ledger.
// Legal hold: when hold is presented it must verify against keys, and an
// active covering hold refuses the erasure (EV-E003, fail-closed).
func MintTombstone(ledger *Ledger, signer Signer, tb Tombstone, hold *HoldManifest, holdKeys map[string]string, now time.Time) (*Receipt, error) {
	if ledger == nil || signer == nil {
		return nil, fmt.Errorf("EV-E003: tombstone requires ledger and signer")
	}
	targetIdx := -1
	for i, r := range ledger.Receipts {
		if r.ID == tb.ReceiptID {
			targetIdx = i
			break
		}
	}
	if targetIdx < 0 {
		return nil, fmt.Errorf("tombstone target %s not in ledger", tb.ReceiptID)
	}
	// Hold subject derives from the target receipt's principal_ref digest,
	// never from caller declaration alone (raw-vs-pseudonym mismatch must
	// not bypass a hold).
	target := ledger.Receipts[targetIdx]
	expectedSubject := stringField(AsMap(target.Resource["principal_ref"]), "digest")
	if tb.SubjectRef == "" {
		tb.SubjectRef = expectedSubject
	} else if expectedSubject != "" && tb.SubjectRef != expectedSubject {
		return nil, fmt.Errorf("EV-E003: tombstone subject_ref %q does not match target principal_ref digest %q", tb.SubjectRef, expectedSubject)
	}
	if hold != nil && expectedSubject == "" {
		// Legacy target predating principal_ref stamping: coverage cannot
		// be derived, so a presented hold refuses fail-closed.
		return nil, fmt.Errorf("EV-E003: erasure refused: target receipt has no principal_ref to check hold coverage against")
	}
	if hold != nil {
		if err := VerifyHoldManifest(*hold, holdKeys); err != nil {
			return nil, fmt.Errorf("EV-E003: erasure refused under unverified hold manifest: %w", err)
		}
		if hold.Until != "" {
			if _, perr := time.Parse(timeLayout, hold.Until); perr != nil {
				return nil, fmt.Errorf("EV-E003: hold manifest expiry malformed (%q): refusing erasure fail-closed", hold.Until)
			}
		}
		if hold.holdActive(expectedSubject, now) {
			return nil, fmt.Errorf("EV-E003: erasure refused under active legal hold (matter %s)", hold.Matter)
		}
	}
	// Every listed field must exist somewhere on the target (attributes,
	// Resource top level, or constraints_evaluated paths).
	for _, field := range tb.RedactedFields {
		if !receiptHasField(target, field) {
			return nil, fmt.Errorf("tombstone field %q not present on target receipt (attributes, resource, or evaluated paths)", field)
		}
	}
	successor, ok := successorHeadFor(ledger, tb.ReceiptID)
	if !ok {
		return nil, fmt.Errorf("tombstone successor computation failed")
	}
	tb.SuccessorHead = successor
	if tb.ExecutedAt == "" {
		tb.ExecutedAt = now.UTC().Format(timeLayout)
	}
	previous := stringsRepeatedZero
	if n := len(ledger.Receipts); n > 0 {
		h, err := ledger.Receipts[n-1].Hash()
		if err != nil {
			return nil, err
		}
		previous = h
	}
	fields := make([]any, 0, len(tb.RedactedFields))
	for _, f := range tb.RedactedFields {
		fields = append(fields, f)
	}
	receipt := &Receipt{
		SchemaVersion: 1,
		IssuedAt:      now.UTC().Format(timeLayout),
		DelegationID:  ledger.Receipts[targetIdx].DelegationID,
		Action:        "erasure.tombstone",
		Resource: map[string]any{
			"system":     stringField(ledger.Receipts[targetIdx].Resource, "system"),
			"attributes": map[string]any{"subject_ref": tb.SubjectRef},
		},
		Decision: map[string]any{
			"result":          "redacted",
			"receipt_id":      tb.ReceiptID,
			"redacted_fields": fields,
			"reason":          tb.Reason,
			"executed_by":     tb.ExecutedBy,
			"executed_at":     tb.ExecutedAt,
			"successor_head":  tb.SuccessorHead,
			"profile_digest":  stringField(ledger.Receipts[targetIdx].Decision, "profile_digest"),
		},
		Outcome:      map[string]any{"status": "redacted", "blocked": false},
		ActionType:   "tombstone",
		PrevHash:     previous,
		SignatureAlg: "ES256",
	}
	sig, err := signer.Sign(receipt.Body())
	if err != nil {
		return nil, fmt.Errorf("EV-E003: tombstone signing failed: %w", err)
	}
	receipt.Signature = &sig
	if err := ledger.Append(receipt); err != nil {
		return nil, err
	}
	return receipt, nil
}

// TombstonesFromLedger extracts tombstone records from a ledger.
func TombstonesFromLedger(ledger *Ledger) map[string]Tombstone {
	out := map[string]Tombstone{}
	if ledger == nil {
		return out
	}
	for _, r := range ledger.Receipts {
		if r.ActionType != "tombstone" {
			continue
		}
		attrs := AsMap(AsMap(r.Resource)["attributes"])
		var fields []string
		for _, f := range AsSlice(r.Decision["redacted_fields"]) {
			fields = append(fields, stringValue(f))
		}
		tb := Tombstone{
			ReceiptID:      stringField(r.Decision, "receipt_id"),
			SubjectRef:     stringField(attrs, "subject_ref"),
			RedactedFields: fields,
			Reason:         stringField(r.Decision, "reason"),
			ExecutedBy:     stringField(r.Decision, "executed_by"),
			ExecutedAt:     stringField(r.Decision, "executed_at"),
			SuccessorHead:  stringField(r.Decision, "successor_head"),
		}
		if tb.ReceiptID != "" {
			if existing, ok := out[tb.ReceiptID]; ok {
				// Union fields across consecutive tombstones for one target
				// (successor_head is target-invariant); never lose a field.
				seen := map[string]bool{}
				for _, f := range existing.RedactedFields {
					seen[f] = true
				}
				for _, f := range tb.RedactedFields {
					if !seen[f] {
						existing.RedactedFields = append(existing.RedactedFields, f)
						seen[f] = true
					}
				}
				out[tb.ReceiptID] = existing
				continue
			}
			out[tb.ReceiptID] = tb
		}
	}
	return out
}

// receiptHasField reports whether field appears on the receipt as an
// attribute, a Resource top-level key, or an evaluated-constraint path.
func receiptHasField(r *Receipt, field string) bool {
	if _, ok := AsMap(r.Resource["attributes"])[field]; ok {
		return true
	}
	if _, ok := r.Resource[field]; ok {
		return true
	}
	for _, raw := range AsSlice(r.Decision["constraints_evaluated"]) {
		entry := AsMap(raw)
		path := stringField(entry, "path")
		if path == "/"+field || strings.HasSuffix(path, "/"+field) {
			return true
		}
	}
	return false
}

// RedactedCopy returns a copy of receipt with the tombstoned fields
// replaced by REDACTED markers everywhere they mirror: Resource
// attributes, Resource top-level keys, and constraints_evaluated observed
// values (export-time only; the live chain receipt is never mutated).
func RedactedCopy(r *Receipt, tb Tombstone) Receipt {
	copied := *r
	for _, m := range []*map[string]any{&copied.Decision, &copied.Resource, &copied.Outcome, &copied.Actor} {
		clone := map[string]any{}
		for k, v := range *m {
			clone[k] = v
		}
		*m = clone
	}
	attrs := AsMap(copied.Resource["attributes"])
	redactedAttrs := map[string]any{}
	for k, v := range attrs {
		redactedAttrs[k] = v
	}
	for _, field := range tb.RedactedFields {
		if _, present := redactedAttrs[field]; present {
			redactedAttrs[field] = "REDACTED"
		}
		if _, present := copied.Resource[field]; present {
			copied.Resource[field] = "REDACTED"
		}
	}
	copied.Resource["attributes"] = redactedAttrs
	if entries, ok := copied.Decision["constraints_evaluated"].([]any); ok {
		newEntries := make([]any, 0, len(entries))
		for _, raw := range entries {
			entry := AsMap(raw)
			path := stringField(entry, "path")
			for _, field := range tb.RedactedFields {
				if strings.HasSuffix(path, "/"+field) {
					clone := map[string]any{}
					for k, v := range entry {
						clone[k] = v
					}
					clone["observed"] = "REDACTED"
					entry = clone
					break
				}
			}
			newEntries = append(newEntries, entry)
		}
		copied.Decision["constraints_evaluated"] = newEntries
	}
	return copied
}
