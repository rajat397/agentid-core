package agentid

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// p13SignedReceipt mints one signed Act receipt through a gate wrapper and
// returns the wrapper + its intent receipt.
func p13GateReceipt(t *testing.T) (*MCPWrapper, *Receipt) {
	t.Helper()
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("gate call denied: %v", resp["error"])
	}
	return w, w.ledger.Receipts[0]
}

func p13Keys(w *MCPWrapper) map[string]string {
	keys := w.config.Signer.PublicKeys()
	if pq, err := DefaultPQSigner(); err == nil {
		for kid, material := range pq.PublicKeys() {
			keys[kid] = material
		}
	}
	return keys
}

func cloneReceipt(r *Receipt) Receipt {
	copied := *r
	decision := map[string]any{}
	for k, v := range r.Decision {
		decision[k] = v
	}
	copied.Decision = decision
	resource := map[string]any{}
	for k, v := range r.Resource {
		resource[k] = v
	}
	copied.Resource = resource
	outcome := map[string]any{}
	for k, v := range r.Outcome {
		outcome[k] = v
	}
	copied.Outcome = outcome
	actor := map[string]any{}
	for k, v := range r.Actor {
		actor[k] = v
	}
	copied.Actor = actor
	return copied
}

// P13-R06: flipping any bound field after signing fails verification.
func TestP13TamperMatrixBoundFields(t *testing.T) {
	w, intent := p13GateReceipt(t)
	keys := p13Keys(w)
	if resp := VerifyReceiptExternal(*intent, keys); !resp.Verified {
		t.Fatalf("baseline receipt does not verify: %+v", resp.Checks)
	}
	flips := []struct {
		name   string
		mutate func(r *Receipt)
	}{
		{"actor.agent_id", func(r *Receipt) { r.Actor["agent_id"] = "mallory" }},
		{"delegation_id", func(r *Receipt) { r.DelegationID = "dlg_evil" }},
		{"decision.reason_code", func(r *Receipt) { r.Decision["reason_code"] = "denied_explicit" }},
		{"decision.outcome", func(r *Receipt) { r.Decision["outcome"] = "invalid" }},
		{"decision.envelope_digest", func(r *Receipt) { r.Decision["envelope_digest"] = strings.Repeat("0", 64) }},
		{"decision.profile_digest", func(r *Receipt) { r.Decision["profile_digest"] = strings.Repeat("a", 43) }},
		{"resource.system", func(r *Receipt) { r.Resource["system"] = "evil" }},
		{"resource.stage", func(r *Receipt) { r.Resource["stage"] = "read" }},
		{"fleet", func(r *Receipt) { r.Fleet = "other" }},
		{"issued_at", func(r *Receipt) { r.IssuedAt = "2999-01-01T00:00:00Z" }},
		{"action", func(r *Receipt) { r.Action = "evil.action" }},
		{"principal_ref", func(r *Receipt) { r.Resource["principal_ref"] = map[string]any{"type": "human", "digest": "x"} }},
	}
	for _, flip := range flips {
		t.Run(flip.name, func(t *testing.T) {
			mutated := cloneReceipt(intent)
			flip.mutate(&mutated)
			resp := VerifyReceiptExternal(mutated, keys)
			ledger := &Ledger{Receipts: []*Receipt{&mutated}}
			problems := ledger.VerifyChain(keys)
			if resp.Verified {
				t.Fatalf("tamper %s not detected by external verifier", flip.name)
			}
			if len(problems) == 0 {
				t.Fatalf("tamper %s not detected by VerifyChain", flip.name)
			}
		})
	}
}

// P13-R09: succeeded with executed=false fails both verifiers (even re-signed).
func TestP13SucceededRequiresExecuted(t *testing.T) {
	w, intent := p13GateReceipt(t)
	keys := p13Keys(w)
	mutated := cloneReceipt(intent)
	mutated.Outcome["status"] = "succeeded"
	mutated.Outcome["executed"] = false
	// Re-sign so only the outcome rule can fail it.
	sig, err := w.config.Signer.Sign(mutated.Body())
	if err != nil {
		t.Fatal(err)
	}
	mutated.Signature = &sig
	mutated.ID = ""
	hash, err := mutated.Hash()
	if err != nil {
		t.Fatal(err)
	}
	mutated.ID = "rcp_" + hash
	if resp := VerifyReceiptExternal(mutated, keys); resp.Verified {
		t.Fatal("succeeded+executed=false verified externally")
	}
	ledger := &Ledger{Receipts: []*Receipt{&mutated}}
	if problems := ledger.VerifyChain(keys); len(problems) == 0 {
		t.Fatal("succeeded+executed=false passed VerifyChain")
	}
}

// P13-R08: unknown schema versions are explicit unsupported results; v1
// (minted) and re-signed v2 verify; v1 body claiming v2 fails signature/id.
func TestP13SchemaVersionDispatch(t *testing.T) {
	w, intent := p13GateReceipt(t)
	keys := p13Keys(w)
	if intent.SchemaVersion != 1 {
		t.Fatalf("minted schema_version=%d, want 1", intent.SchemaVersion)
	}
	resign := func(r *Receipt) {
		sig, err := w.config.Signer.Sign(r.Body())
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = &sig
		r.Signatures = nil // primary-only: stale PQ leg cannot verify over a new body
		r.ID = ""
		hash, err := r.Hash()
		if err != nil {
			t.Fatal(err)
		}
		r.ID = "rcp_" + hash
	}
	unknown := cloneReceipt(intent)
	unknown.SchemaVersion = 99
	resign(&unknown)
	if resp := VerifyReceiptExternal(unknown, keys); resp.Verified {
		t.Fatal("schema_version 99 verified externally")
	}
	ledger := &Ledger{Receipts: []*Receipt{&unknown}}
	if problems := ledger.VerifyChain(keys); len(problems) == 0 {
		t.Fatal("schema_version 99 passed VerifyChain")
	}
	v2 := cloneReceipt(intent)
	v2.SchemaVersion = 2
	resign(&v2)
	if resp := VerifyReceiptExternal(v2, keys); !resp.Verified {
		t.Fatalf("re-signed v2 receipt rejected: %+v", resp.Checks)
	}
}

// P13-R02: bound fields present and pseudonymous on minted receipts.
func TestP13BoundFieldsPresent(t *testing.T) {
	_, intent := p13GateReceipt(t)
	ref := AsMap(intent.Resource["principal_ref"])
	if ref == nil || stringField(ref, "digest") == "" {
		t.Fatalf("principal_ref missing: %v", intent.Resource["principal_ref"])
	}
	if strings.Contains(stringField(ref, "digest"), "usr") {
		t.Fatal("principal_ref leaks raw subject id")
	}
	if stringField(intent.Decision, "envelope_digest") == "" {
		t.Fatal("envelope_digest missing")
	}
}

// P13-R07: secret-like material in a receipt body is refused at mint.
func TestP13SecretScanRefusesMint(t *testing.T) {
	signer, _ := newSigner(t, "p13_secret_signer")
	ledger := &Ledger{}
	receipt := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
	receipt.Decision["reason"] = "downstream said Bearer abc123tokenvalue99"
	if err := ledger.Append(receipt); err == nil || !strings.Contains(err.Error(), "RC-E007") {
		t.Fatalf("secret-bearing receipt append = %v, want RC-E007", err)
	}
	if len(ledger.Receipts) != 0 {
		t.Fatal("secret-bearing receipt entered the chain")
	}
	clean := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
	clean.Decision["reason"] = "within constraints"
	if err := ledger.Append(clean); err != nil {
		t.Fatalf("clean receipt refused: %v", err)
	}
}

// P13-R10: spool bound fails closed at mint (RC-E004), downstream untouched
// is covered by gate semantics (mint error blocks the call).
func TestP13SpoolBoundFailsClosed(t *testing.T) {
	dir := t.TempDir()
	signer, _ := newSigner(t, "p13_spool_signer")
	ledger := &Ledger{SinkDir: dir, SinkMaxBytes: 10}
	receipt := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
	if err := ledger.Append(receipt); err == nil || !strings.Contains(err.Error(), "RC-E004") {
		t.Fatalf("spool-full append = %v, want RC-E004", err)
	}
	if len(ledger.Receipts) != 0 {
		t.Fatal("spool-full receipt entered in-memory chain")
	}
	// Raising the bound lets the same receipt land.
	ledger.SinkMaxBytes = 10 << 20
	if err := ledger.Append(receipt); err != nil {
		t.Fatalf("append under raised bound failed: %v", err)
	}
	_ = os.Stdout
	_ = filepath.Separator
	_ = time.Now
}

// P13-R05: deleting or reordering receipts is detected by chain verification.
func TestP13ChainGapAndReorderDetected(t *testing.T) {
	w, _ := p13GateReceipt(t)
	keys := p13Keys(w)
	if problems := w.ledger.VerifyChain(keys); len(problems) != 0 {
		// Dev PQ additional signatures verify in-process; primary chain issues only.
		for _, p := range problems {
			if !strings.Contains(p, "additional signature") {
				t.Fatalf("baseline chain broken: %v", problems)
			}
		}
	}
	receipts := w.ledger.Receipts
	if len(receipts) < 2 {
		t.Fatalf("need >=2 receipts, got %d", len(receipts))
	}
	gapped := &Ledger{Receipts: []*Receipt{receipts[0]}}
	// Append a third receipt if present, else synthesize gap by dropping index 1 of a 3-chain via gate second call.
	w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 101, "currency": "USD"}},
	})
	receipts = w.ledger.Receipts
	if len(receipts) < 3 {
		t.Fatalf("need >=3 receipts for gap test, got %d", len(receipts))
	}
	gapped.Receipts = []*Receipt{receipts[0], receipts[2]}
	found := false
	for _, p := range gapped.VerifyChain(keys) {
		if strings.Contains(p, "prev_hash") {
			found = true
		}
	}
	if !found {
		t.Fatalf("deleted middle receipt not detected as gap: %v", gapped.VerifyChain(keys))
	}
	reordered := &Ledger{Receipts: []*Receipt{receipts[1], receipts[0], receipts[2]}}
	found = false
	for _, p := range reordered.VerifyChain(keys) {
		if strings.Contains(p, "prev_hash") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reordered receipts not detected: %v", reordered.VerifyChain(keys))
	}
	_ = gapped
}

// P13-R07 near-misses: legitimate values resembling secret markers mint cleanly.
func TestP13SecretScanNearMissesPass(t *testing.T) {
	signer, _ := newSigner(t, "p13_nearmiss_signer")
	ledger := &Ledger{}
	for _, reason := range []string{
		"task-42 completed", "risk-limit reviewed", "api_key rotation discussed",
		"bearer instruments are out of scope", "the sk-layer design",
	} {
		receipt := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
		receipt.Decision["reason"] = reason
		if err := ledger.Append(receipt); err != nil {
			t.Fatalf("near-miss %q refused at mint: %v", reason, err)
		}
		ledger.Receipts = ledger.Receipts[:len(ledger.Receipts)-1]
	}
	// Positive control: anchored shapes still refuse.
	for _, reason := range []string{
		"Authorization: Bearer abcdefghij1234", "password=hunter2xx", "api_key=AKIA1234567890", "sk-1234567890abcdefghij",
	} {
		receipt := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
		receipt.Decision["reason"] = reason
		if err := ledger.Append(receipt); err == nil {
			t.Fatalf("secret shape %q minted", reason)
		}
	}
}

// P13-R08/R09 on the VerifyHashes path (hash-only gates in CLI/anchor flows).
func TestP13VerifyHashesSchemaAndOutcome(t *testing.T) {
	w, intent := p13GateReceipt(t)
	unknown := cloneReceipt(intent)
	unknown.SchemaVersion = 99
	sig, err := w.config.Signer.Sign(unknown.Body())
	if err != nil {
		t.Fatal(err)
	}
	unknown.Signature = &sig
	unknown.Signatures = nil
	unknown.ID = ""
	hash, err := unknown.Hash()
	if err != nil {
		t.Fatal(err)
	}
	unknown.ID = "rcp_" + hash
	problems := (&Ledger{Receipts: []*Receipt{&unknown}}).VerifyHashes()
	found := false
	for _, p := range problems {
		if strings.Contains(p, "unsupported schema_version") {
			found = true
		}
	}
	if !found {
		t.Fatalf("VerifyHashes missed v99: %v", problems)
	}
	bad := cloneReceipt(intent)
	bad.Outcome["status"] = "succeeded"
	bad.Outcome["executed"] = false
	sig2, err := w.config.Signer.Sign(bad.Body())
	if err != nil {
		t.Fatal(err)
	}
	bad.Signature = &sig2
	bad.Signatures = nil
	bad.ID = ""
	hash2, err := bad.Hash()
	if err != nil {
		t.Fatal(err)
	}
	bad.ID = "rcp_" + hash2
	found = false
	for _, p := range (&Ledger{Receipts: []*Receipt{&bad}}).VerifyHashes() {
		if strings.Contains(p, "succeeded without executed") {
			found = true
		}
	}
	if !found {
		t.Fatal("VerifyHashes missed succeeded+executed=false")
	}
}

// P13-R02: mandate/approval digests stamped on direct Act when present.
func TestP13MandateApprovalStamps(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	signer, _ := newSigner(t, "p13_stamps_signer")
	approval := map[string]any{"id": "apr_1", "nonce": "n-1", "approver": "alice"}
	receipt, _, err := Act(&Ledger{}, chain, testAction(), ExampleProfile(), rootPub, ActOptions{
		Signer: signer, MandateHead: "mandate-head-123", Approval: approval,
		At: time.Now().UTC().Format(timeLayout),
	})
	if err != nil {
		t.Fatal(err)
	}
	if stringField(receipt.Decision, "mandate_digest") != "mandate-head-123" {
		t.Fatalf("mandate_digest=%q", stringField(receipt.Decision, "mandate_digest"))
	}
	if stringField(receipt.Decision, "approval_ref") != "apr_1" {
		t.Fatalf("approval_ref=%q", stringField(receipt.Decision, "approval_ref"))
	}
	data, err := CanonicalJSON(approval)
	if err != nil {
		t.Fatal(err)
	}
	if got := stringField(receipt.Decision, "approval_digest"); got != DigestSHA256(data) {
		t.Fatalf("approval_digest=%q recomputed=%q", got, DigestSHA256(data))
	}
}

// P13-R07: JSON-quoted secret keys in canonical bodies still refuse.
func TestP13SecretScanQuotedKeys(t *testing.T) {
	signer, _ := newSigner(t, "p13_quoted_signer")
	ledger := &Ledger{}
	for _, reason := range []string{`{"password":"hunter2value"}`, `cfg SK-ABCDEFGHIJKLMNOPQR`, `{"api_key":"xyz999999999"}`} {
		receipt := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
		receipt.Decision["reason"] = reason
		if err := ledger.Append(receipt); err == nil {
			t.Fatalf("quoted/upper secret shape %q minted", reason)
		}
	}
}
