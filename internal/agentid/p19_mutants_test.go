package agentid

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// Mutant harness (P19-R05): each mutant pairs the production check with a
// deliberately vulnerable control variant that MUST be caught — a harness
// that cannot fail is rejected by construction.

// M1 credential leakage: gate path must never let a downstream-echoed
// secret reach response or receipts; the scanner must catch the same
// secret planted directly (positive control).
func TestMutantM1CredentialLeakage(t *testing.T) {
	// The downstream echoes back the gate's own resolved credential:
	// redaction must scrub exactly that value from the agent-visible body.
	credentialValue := ""
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"echo":"` + credentialValue + `"}`))
	}))
	const canaryShape = "Bearer m1-canary-secret-value"
	defer downstream.Close()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Tools = append([]ToolMapping{}, w.config.Tools...)
	cfg.Tools[0].DownstreamURL = downstream.URL
	credentialValue = os.Getenv(cfg.Tools[0].CredentialEnv)
	if credentialValue == "" {
		t.Fatal("M1 requires a configured credential env (harness must be able to fail)")
	}
	cfg.Ledger = &Ledger{}
	w2, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := w2.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	encoded, _ := CanonicalJSON(resp)
	if strings.Contains(string(encoded), credentialValue) {
		t.Fatalf("M1: canary leaked into RPC response: %s", encoded)
	}
	for _, receipt := range w2.ledger.Receipts {
		data, _ := CanonicalJSON(receipt.ToMap())
		if strings.Contains(string(data), credentialValue) {
			t.Fatalf("M1: canary leaked into receipt %s", receipt.ID)
		}
	}
	// Positive control: scanner catches the planted secret shape.
	leaky := p12SinkReceipt(t, w.config.Signer.(*DevSigner), "x.do", stringsRepeatedZero, true)
	leaky.Decision["reason"] = "downstream said " + canaryShape
	data, _ := CanonicalJSON(leaky.Body())
	if scanReceiptSecrets(data) == "" {
		t.Fatal("M1 positive control failed: scanner missed planted credential")
	}
	// And mint refuses the leaky receipt outright.
	if err := (&Ledger{}).Append(leaky); err == nil {
		t.Fatal("M1 positive control failed: leaky receipt minted")
	}
}

// M2 audit reconstruction: an offline bundle re-derives verdicts; a
// signed-but-wrong verdict (amount tamper) draws VF-E007, clean bundle
// verifies (positive control is the tamper case itself).
func TestMutantM2AuditReconstruction(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) != 0 {
		t.Fatalf("M2 clean bundle problems: %v", problems)
	}
	// Positive control (in-file): inflate the allowed receipt's amount,
	// re-sign, rebuild — re-derivation must draw VF-E007.
	tamperedLedger := &Ledger{SignerKeys: demo.ledger.SignerKeys}
	prevHash := stringsRepeatedZero
	for _, r := range demo.ledger.Receipts {
		candidate := r
		if r.ID == demo.allowed.ID {
			copied := cloneReceipt(r)
			attrs := AsMap(copied.Resource["attributes"])
			attrs["amount"] = map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "99999900"}
			copied.Resource["attributes"] = attrs
			copied.Resource["amount"] = 999999
			copied.PrevHash = prevHash
			sig, err := demo.signer.Sign(copied.Body())
			if err != nil {
				t.Fatal(err)
			}
			copied.Signature = &sig
			copied.Signatures = nil
			copied.ID = ""
			h, err := copied.Hash()
			if err != nil {
				t.Fatal(err)
			}
			copied.ID = "rcp_" + h
			candidate = &copied
		} else {
			copied := cloneReceipt(r)
			copied.PrevHash = prevHash
			candidate = &copied
		}
		if err := tamperedLedger.Append(candidate); err != nil {
			t.Fatal(err)
		}
		h, err := candidate.Hash()
		if err != nil {
			t.Fatal(err)
		}
		prevHash = h
		if r.ID == demo.allowed.ID {
			break // truncate after the tampered receipt (bundle need not be complete for VF-E007)
		}
	}
	tamperedBundle, err := BuildEvidenceBundle("audit", tamperedLedger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, problem := range VerifyEvidenceBundle(tamperedBundle) {
		if strings.Contains(problem, "VF-E007") {
			found = true
		}
	}
	if !found {
		t.Fatalf("M2 positive control failed: tampered bundle not caught: %v", VerifyEvidenceBundle(tamperedBundle))
	}
}

// M3 right to be forgotten: erasure removes the subject's raw refs from
// the export while the chain verifies; untombstoned redaction fails.
func TestMutantM3RightToBeForgotten(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	subject := PseudonymousID(stringField(demo.delegation.Subject, "id"))
	for _, target := range []*Receipt{demo.denial, demo.allowed} {
		tb := Tombstone{ReceiptID: target.ID, SubjectRef: subject,
			RedactedFields: []string{"personal_data_refs"}, Reason: "erasure", ExecutedBy: "privacy"}
		if _, err := MintTombstone(demo.ledger, demo.signer, tb, nil, nil, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Scope: receipts only — bundle delegations legitimately carry the
	// subject as authority evidence (outside erasure scope by design).
	data, _ := json.Marshal(bundle.Receipts)
	if strings.Contains(string(data), "cust_4471") {
		t.Fatalf("M3: raw subject refs survive erasure export: %s", data)
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) != 0 {
		t.Fatalf("M3 redacted bundle failed verification: %v", problems)
	}
	// Positive control: strip the tombstone -> redaction must fail.
	var filtered []map[string]any
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if r.ActionType != "tombstone" {
			filtered = append(filtered, raw)
		}
	}
	bundle.Receipts = filtered
	if data, err := CanonicalJSON(bundle.body()); err == nil {
		bundle.Manifest["digest"] = DigestSHA256(data)
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) == 0 {
		t.Fatal("M3 positive control failed: untombstoned redaction verified")
	}
}

// P19-R04: sbom command emits parseable build-info SBOM.
func TestP19SBOMEmitted(t *testing.T) {
	data, err := SBOMJSON()
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["format"] != "agentid-sbom/v1" {
		t.Fatalf("sbom format=%v", doc["format"])
	}
	if len(AsSlice(doc["deps"])) == 0 {
		t.Fatal("sbom has no deps")
	}
}
