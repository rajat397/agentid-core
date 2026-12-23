package agentid

import (
	"strings"
	"testing"
	"time"
)

// This file is the receipt half of the P3-R04 slice: a receipt time is an
// instant - an offset or a fractional second is normalized to UTC, never
// rejected as invalid - and the declared clock skew is applied to receipt
// ordering exactly as the predicate evaluator applies it. A naive time has no
// instant and is still refused.

// chainedSignedReceipts mints count real receipts through Act on one delegation.
func chainedSignedReceipts(t *testing.T, count int) (*Ledger, *DevSigner) {
	t.Helper()
	signer, pub := newSigner(t, "receipt_time_key")
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"},
		"agent", testConstraints(), "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	ledger := &Ledger{}
	for i := 0; i < count; i++ {
		receipt, result, err := Act(ledger, []Delegation{delegation}, testAction(),
			ExampleProfile(), pub, ActOptions{Signer: signer})
		if err != nil {
			t.Fatal(err)
		}
		if result.Outcome != "valid" {
			t.Fatalf("receipt %d outcome: %s (%s)", i, result.Outcome, result.Reason)
		}
		receipt.Signatures = nil
	}
	return ledger, signer
}

// resignIssuedAt rewrites one receipt's issued_at and re-signs it, so the
// receipt stays valid evidence and only the time under test changes.
func resignIssuedAt(t *testing.T, receipt *Receipt, signer *DevSigner, issuedAt string) {
	t.Helper()
	receipt.IssuedAt = issuedAt
	signature, err := signer.Sign(receipt.Body())
	if err != nil {
		t.Fatal(err)
	}
	receipt.SignatureAlg = signature.Alg
	hash, err := receipt.Hash()
	if err != nil {
		t.Fatal(err)
	}
	receipt.ID = "rcp_" + hash
	receipt.Signature = &signature
}

// VerifyChainSkew accepts every well-formed instant and normalizes it to UTC;
// only a timestamp that is no instant at all is invalid, and the skew bounds
// the future.
func TestVerifyChainSkewNormalizesReceiptTimes(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name       string
		issuedAt   string
		skew       int
		wantSubstr string
	}{
		{"offset timestamp is the same instant",
			now.Add(-time.Minute).In(time.FixedZone("plus2", 2*3600)).Format(time.RFC3339), 30, ""},
		{"fractional seconds are exact",
			now.Add(-time.Minute).Truncate(time.Second).Format("2006-01-02T15:04:05.250Z"), 30, ""},
		{"naive timestamp is no instant", "2026-12-24T12:00:00", 30, "invalid issued_at"},
		{"garbage is no instant", "yesterday", 30, "invalid issued_at"},
		{"future beyond skew is flagged", now.Add(2 * time.Minute).Format(timeLayout), 30, "too far in future"},
		{"future within skew is accepted", now.Add(10 * time.Second).Format(timeLayout), 30, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ledger, signer := chainedSignedReceipts(t, 1)
			resignIssuedAt(t, ledger.Receipts[0], signer, tc.issuedAt)
			if problems := ledger.VerifyChain(ledger.SignerKeys); len(problems) > 0 {
				t.Fatalf("test setup: the re-signed receipt failed verification: %v", problems)
			}
			problems := strings.Join(ledger.VerifyChainSkew(ledger.SignerKeys, tc.skew), "\n")
			if tc.wantSubstr == "" {
				if problems != "" {
					t.Fatalf("problems = %q, want none", problems)
				}
				return
			}
			if !strings.Contains(problems, tc.wantSubstr) {
				t.Fatalf("problems = %q, want %q", problems, tc.wantSubstr)
			}
		})
	}
}

// Receipt ordering uses the declared skew: two receipts within it are
// indistinguishable, beyond it the earlier one is flagged.
func TestVerifyChainSkewOrdersReceiptsWithinSkew(t *testing.T) {
	ledger, signer := chainedSignedReceipts(t, 2)
	previous, err := parseRFC3339UTC(ledger.Receipts[0].IssuedAt)
	if err != nil {
		t.Fatalf("test setup: %v", err)
	}
	resignIssuedAt(t, ledger.Receipts[1], signer, previous.Add(-10*time.Second).Format(timeLayout))
	if problems := ledger.VerifyChain(ledger.SignerKeys); len(problems) > 0 {
		t.Fatalf("test setup: the re-signed receipt failed verification: %v", problems)
	}
	if problems := ledger.VerifyChainSkew(ledger.SignerKeys, 30); len(problems) > 0 {
		t.Fatalf("a reorder inside the declared skew was flagged: %v", problems)
	}
	if problems := strings.Join(ledger.VerifyChainSkew(ledger.SignerKeys, 0), "\n"); !strings.Contains(problems, "before previous") {
		t.Fatalf("with no skew the reordered receipt was not flagged: %q", problems)
	}
}

// The evaluation time is a declared instant: an offset spelling decides the
// same instant as its UTC form, and a value that is no instant fails closed
// instead of silently becoming the host clock.
func TestValidateEvaluationTimeIsNormalizedAndStrict(t *testing.T) {
	signer, pub := newSigner(t, "eval_time_key")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "support.ticket.resolve", "system": "zendesk"}},
		"predicates": []any{map[string]any{"type": "window", "path": "/time",
			"start": "2026-12-24T12:00:00Z", "end": "2026-12-24T14:00:00Z", "boundary": "half_open"}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"},
		"agent", constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	action := testAction()

	inside := Validate([]Delegation{delegation}, action, ExampleProfile(), pub,
		ValidationOptions{At: "2026-12-24T15:00:00+02:00"}) // 13:00Z
	if inside.Outcome != "valid" {
		t.Fatalf("an offset evaluation time inside the window = %s (%s), want valid",
			inside.Outcome, inside.Reason)
	}
	outside := Validate([]Delegation{delegation}, action, ExampleProfile(), pub,
		ValidationOptions{At: "2026-12-24T17:00:00+02:00"}) // 15:00Z
	if outside.Outcome == "valid" {
		t.Fatalf("an offset evaluation time outside the window was not normalized: %+v", outside)
	}
	naive := Validate([]Delegation{delegation}, action, ExampleProfile(), pub,
		ValidationOptions{At: "2026-12-24T13:00:00"})
	if naive.Outcome != "invalid" || !strings.Contains(naive.Reason, "evaluation time") {
		t.Fatalf("a naive evaluation time = %s (%q), want an invalid evaluation time",
			naive.Outcome, naive.Reason)
	}
}

// TotalFor buckets receipts by their real instant: an offset issued_at is
// normalized, never silently skipped from the sum.
func TestTotalForNormalizesReceiptTimes(t *testing.T) {
	ledger := &Ledger{Receipts: []*Receipt{{
		IssuedAt: "2026-12-24T13:00:00+02:00", // 11:00Z
		Decision: map[string]any{"result": "allowed"},
		Resource: map[string]any{"attributes": map[string]any{"budget_key": "k", "amount": 5}},
	}}}
	total, err := ledger.TotalFor("/attributes/amount", "k", "2026-12-24T10:00:00Z", nil)
	if err != nil {
		t.Fatal(err)
	}
	if total != "5.00" {
		t.Fatalf("total since 10:00Z = %s, want 5.00", total)
	}
	total, err = ledger.TotalFor("/attributes/amount", "k", "2026-12-24T12:00:00Z", nil)
	if err != nil {
		t.Fatal(err)
	}
	if total != "0.00" {
		t.Fatalf("total since 12:00Z = %s, want 0.00 (the receipt is 11:00Z)", total)
	}
}
