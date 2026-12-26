package agentid

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// P10-R03/R09: envelope carries operator-pinned fields, structural keys are
// not attributes, and canonicalize(parse(canonicalize(e))) == canonicalize(e).
func TestP10EnvelopeModelRoundTrip(t *testing.T) {
	req := map[string]any{
		"action": "x.do", "system": "sys", "resource_type": "thing", "resource_id": "t1",
		"stage": StageSideEffect, "nonce": "n-1", "amount": 100, "currency": "USD",
		"actor": "agent-1", "delegation_id": "dlg_1",
		"provenance": []any{"trusted"}, "policy_digest": "pol-1",
		"tool_schema_digest": "schema-1", "tool_manifest_digest": "manifest-1",
		"note": "hi",
	}
	env, err := BuildEnvelope(req)
	if err != nil {
		t.Fatal(err)
	}
	if env.Actor != "agent-1" || env.DelegationID != "dlg_1" || env.PolicyDigest != "pol-1" ||
		env.ToolSchemaDigest != "schema-1" || env.ToolManifestDigest != "manifest-1" {
		t.Fatalf("operator fields not in envelope: %+v", env)
	}
	for _, k := range []string{"actor", "delegation_id", "provenance", "policy_digest", "tool_schema_digest", "tool_manifest_digest"} {
		if _, present := env.Attributes[k]; present {
			t.Fatalf("structural key %q leaked into attributes", k)
		}
	}
	if len(env.Provenance) != 1 || env.Provenance[0] != "trusted" {
		t.Fatalf("provenance = %v", env.Provenance)
	}
	// Deep copy: mutating the source maps must not affect the envelope.
	// (Digest comparison below uses the pre-mutation request snapshot.)
	reqSnapshot := map[string]any{}
	for k, v := range req {
		reqSnapshot[k] = v
	}
	req["note"] = "tampered"
	if env.Attributes["note"] != "hi" {
		t.Fatal("envelope aliases caller map (no deep copy)")
	}
	// Round-trip: parse(toMap) re-canonicalizes identically.
	parsed, err := ParseEnvelope(env.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	first, _ := CanonicalJSON(env.ToMap())
	second, _ := CanonicalJSON(parsed.ToMap())
	if string(first) != string(second) {
		t.Fatalf("envelope canonicalization not idempotent:\n%s\nvs\n%s", first, second)
	}
	d1, err := EnvelopeDigest(reqSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := EnvelopeDigest(parsed.ToFlatAction())
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("round-trip digest mismatch: %s vs %s", d1, d2)
	}
}

// P10-R10: typed attribute differences change the digest.
func TestP10TypedAttributeDifferences(t *testing.T) {
	base := func(v any) map[string]any {
		return map[string]any{"action": "x.do", "system": "sys", "amount": v, "currency": "USD"}
	}
	dInt, err := EnvelopeDigest(base(500))
	if err != nil {
		t.Fatal(err)
	}
	dStr, err := EnvelopeDigest(base("500"))
	if err != nil {
		t.Fatal(err)
	}
	if dInt != dStr {
		t.Fatal("money 500 vs \"500\" should converge via synthesis (P3 tagged form)")
	}
	plain := func(v any) map[string]any {
		return map[string]any{"action": "x.do", "system": "sys", "count": v}
	}
	dCountInt, _ := EnvelopeDigest(plain(500))
	dCountStr, _ := EnvelopeDigest(plain("500"))
	if dCountInt == dCountStr {
		t.Fatal("count 500 vs \"500\" digests collide")
	}
	dBool, _ := EnvelopeDigest(plain(true))
	dBoolStr, _ := EnvelopeDigest(plain("true"))
	if dBool == dBoolStr {
		t.Fatal("true vs \"true\" digests collide")
	}
}

// P10-R01: lone surrogates and invalid UTF-8 are rejected at parse; combining
// marks rejected at canonicalize (precomposed form required).
func TestP10UnicodeRejections(t *testing.T) {
	if _, err := DecodeJSON([]byte(`{"a":"\ud800x"}`)); err == nil {
		t.Fatal("lone surrogate escape accepted")
	}
	if _, err := DecodeJSON([]byte("{\"a\":\"\xff\"}")); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, err := CanonicalJSON(map[string]any{"a": "é"}); err == nil {
		t.Fatal("decomposed combining sequence accepted by canonicalizer")
	}
	if _, err := CanonicalJSON(map[string]any{"a": "é"}); err != nil {
		t.Fatalf("precomposed form rejected: %v", err)
	}
}

// P10-R01/R09: exponent integral forms converge to the integer canonical form.
func TestP10ExponentConvergence(t *testing.T) {
	a, err := CanonicalJSON(mustDecode(t, []byte(`{"n":1e3}`)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalJSON(mustDecode(t, []byte(`{"n":1000}`)))
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("1e3 vs 1000 canonical forms differ: %s vs %s", a, b)
	}
	if strings.Contains(string(a), "e") {
		t.Fatalf("canonical form kept exponent: %s", a)
	}
}

// P10-R06: mutation between decision and execution is detected.
func TestP10ExecutingMutationDetected(t *testing.T) {
	action := map[string]any{
		"action": "x.do", "system": "sys", "resource_type": "thing", "resource_id": "t1",
		"amount": 100, "currency": "USD", "nonce": "n-1",
	}
	receipt := &Receipt{Decision: map[string]any{}}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		t.Fatal(err)
	}
	receipt.Decision["envelope_digest"] = digest
	if err := verifyExecutingEnvelope(action, receipt); err != nil {
		t.Fatalf("unmutated envelope rejected: %v", err)
	}
	action["amount"] = 999999
	if err := verifyExecutingEnvelope(action, receipt); err == nil || !strings.Contains(err.Error(), "EN-E004") {
		t.Fatalf("mutated envelope not detected: %v", err)
	}
}

// P10-R11: verifier recomputes the envelope digest from retained receipt
// fields; a tampered retained attribute fails recompute.
func TestP10VerifierRecomputesEnvelopeDigest(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	var receipt *Receipt
	for _, r := range w.ledger.Receipts {
		if stringField(r.Decision, "envelope_digest") != "" {
			receipt = r
		}
	}
	if receipt == nil {
		t.Fatal("no receipt with envelope digest")
	}
	keys := w.config.Signer.PublicKeys()
	result := VerifyReceiptExternal(*receipt, keys)
	found := false
	for _, check := range result.Checks {
		if check.Name == "envelope_digest" && check.OK {
			found = true
		}
	}
	if !found {
		t.Fatalf("verifier did not recompute-match envelope digest: %+v", result.Checks)
	}
	// Tamper retained amount -> recompute must fail the check.
	tampered := *receipt
	tampered.Resource = cloneAnyMap(receipt.Resource)
	attrs := cloneAnyMap(AsMap(tampered.Resource["attributes"]))
	if amt := AsMap(attrs["amount"]); amt != nil {
		amt["value"] = "999999"
	}
	tampered.Resource["attributes"] = attrs
	result = VerifyReceiptExternal(tampered, keys)
	for _, check := range result.Checks {
		if check.Name == "envelope_digest" && check.OK {
			t.Fatal("tampered retained envelope passed verifier recompute")
		}
	}
}

// P10-R07: proxy wire-schema digest must match the compiled pin.
func TestP10ProxyWirePinBlocksDrift(t *testing.T) {
	wrapper := proxyTestWrapper(t, false)
	wrapper.config.Tools[0].ToolSchemaDigest = "pinned-schema"
	wrapper.setToolSnapshot(wrapper.config.Tools)
	proxy := NewMCPProxy(wrapper)
	proxy.mu.Lock()
	if proxy.wireSchemas == nil {
		proxy.wireSchemas = map[string]string{}
	}
	proxy.wireSchemas["purchase"] = "drifted-schema"
	proxy.mu.Unlock()
	forward, response := proxy.ProcessClient(context.Background(), []byte(
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"purchase","arguments":{"amount":100,"currency":"USD"}}}`))
	if forward {
		t.Fatalf("drifted wire schema forwarded: %s", response)
	}
	if !strings.Contains(string(response), "drift_blocked") {
		t.Fatalf("drift denial not coarse drift_blocked: %s", response)
	}
}

// P10 round-1 findings: clean gate calls carry no false reserved attempts;
// map keys are validated like values; oversized exponents are rejected
// without big-int allocation; EN-E002 is emitted on the obligation.
func TestP10CleanCallNoFalseReservedObligation(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("clean call denied: %v", resp["error"])
	}
	for _, receipt := range w.ledger.Receipts {
		raw, _ := CanonicalJSON(receipt.Decision["obligations"])
		if strings.Contains(string(raw), "reserved_key_ignored") {
			t.Fatalf("clean call flagged reserved attempts: %s", raw)
		}
	}
}

func TestP10MapKeyAndExponentValidation(t *testing.T) {
	if _, err := CanonicalJSON(map[string]any{"\xff": 1}); err == nil {
		t.Fatal("invalid-UTF8 map key accepted")
	}
	if _, err := CanonicalJSON(map[string]any{"é": 1}); err == nil {
		t.Fatal("combining-mark map key accepted")
	}
	// Oversized exponent must be rejected by bound, not by allocating.
	done := make(chan error, 1)
	go func() {
		_, err := CanonicalJSON(mustDecode(t, []byte(`{"n":1e999999999}`)))
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "EN-E001") {
			t.Fatalf("oversized exponent err=%v, want EN-E001 bound rejection", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("oversized exponent canonicalization hung (unbounded Rat)")
	}
	// -0 converges to 0; leading zeros converge.
	a, _ := CanonicalJSON(mustDecode(t, []byte(`{"n":-0}`)))
	b, _ := CanonicalJSON(mustDecode(t, []byte(`{"n":0}`)))
	if string(a) != string(b) {
		t.Fatalf("-0 vs 0 differ: %s vs %s", a, b)
	}
}

func TestP10ReservedObligationCarriesEN002(t *testing.T) {
	chain, rootPub, _ := buildChain(t, 1, nil)
	action := testAction()
	action["principal"] = map[string]any{"kind": "human", "subject": "attacker"}
	result := Validate(chain, action, ExampleProfile(), rootPub, ValidationOptions{})
	raw, _ := CanonicalJSON(result.Obligations)
	if !strings.Contains(string(raw), `"spec_code":"EN-E002"`) {
		t.Fatalf("EN-E002 spec_code missing on reserved obligation: %s", raw)
	}
}

// P10-R09 property falsifier: generated envelopes round-trip identically.
func TestP10EnvelopeRoundTripProperty(t *testing.T) {
	cases := []map[string]any{
		{"action": "a.b", "system": "s", "amount": 5, "currency": "EUR", "flag": true, "tags": []any{"x", "y"}},
		{"action": "a.c", "system": "s2", "resource_type": "t", "resource_id": "9", "count": 42, "ratio_note": "n/a"},
		{"action": "a.d", "system": "s3", "stage": "read", "nonce": "n0", "nested": map[string]any{"k": "v"}},
	}
	for i, req := range cases {
		env, err := BuildEnvelope(req)
		if err != nil {
			t.Fatalf("case %d build: %v", i, err)
		}
		parsed, err := ParseEnvelope(env.ToMap())
		if err != nil {
			t.Fatalf("case %d parse: %v", i, err)
		}
		first, _ := CanonicalJSON(env.ToMap())
		second, _ := CanonicalJSON(parsed.ToMap())
		if string(first) != string(second) {
			t.Fatalf("case %d not idempotent:\n%s\nvs\n%s", i, first, second)
		}
		d1, err := EnvelopeDigest(req)
		if err != nil {
			t.Fatal(err)
		}
		d2, err := EnvelopeDigest(parsed.ToFlatAction())
		if err != nil {
			t.Fatal(err)
		}
		if d1 != d2 {
			t.Fatalf("case %d flat round-trip digest mismatch", i)
		}
	}
}

// P10 round-2 findings 2/3: gate-stamped envelopes (effect/budget_key/
// sensitivity_tier digested attributes) round-trip through ParseEnvelope;
// operator-field type coercions are rejected, never silently merged.
func TestP10GateStampedEnvelopeRoundTripAndStrictTypes(t *testing.T) {
	req := map[string]any{
		"action": "ad.credit.purchase", "system": "meta-ads",
		"resource_type": "ad_credit_account", "resource_id": "a1",
		"stage": StageSideEffect, "nonce": "n-9",
		"amount": 2000, "currency": "USD",
		"effect": "spend", "budget_key": "ads", "sensitivity_tier": "confidential",
		"external_ref": "ext-1", "approval_request_id": "apr_1",
		"actor": "agent-1", "delegation_id": "dlg_1", "policy_digest": "pol-1",
		"tool_schema_digest": "schema-1", "tool_manifest_digest": "manifest-1",
		"provenance": []any{"trusted"},
	}
	env, err := BuildEnvelope(req)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseEnvelope(env.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	first, _ := CanonicalJSON(env.ToMap())
	second, _ := CanonicalJSON(parsed.ToMap())
	if string(first) != string(second) {
		t.Fatalf("gate envelope not idempotent:\n%s\nvs\n%s", first, second)
	}
	flat := parsed.ToFlatAction()
	if flat["effect"] != "spend" || flat["budget_key"] != "ads" || flat["sensitivity_tier"] != "confidential" {
		t.Fatalf("flat reconstruction lost gate fields: %v", flat)
	}
	// ExternalRef/ApprovalRequestID are flat-only fields (never digested):
	// preserved on the original envelope's flat reconstruction, absent
	// after ToMap round-trip by design (digest unaffected either way).
	if origFlat := env.ToFlatAction(); origFlat["external_ref"] != "ext-1" || origFlat["approval_request_id"] != "apr_1" {
		t.Fatalf("original flat reconstruction lost structural fields: %v", origFlat)
	}
	d1, err := EnvelopeDigest(req)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := EnvelopeDigest(flat)
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("flat round-trip digest mismatch: %s vs %s", d1, d2)
	}
	// Strict operator-field types.
	for name, mut := range map[string]func(map[string]any){
		"actor number":       func(m map[string]any) { m["actor"] = 123 },
		"delegation number":  func(m map[string]any) { m["delegation_id"] = 42 },
		"provenance nonstr":  func(m map[string]any) { m["provenance"] = []any{7} },
		"policy_digest bool": func(m map[string]any) { m["policy_digest"] = true },
		"schema digest map":  func(m map[string]any) { m["tool_schema_digest"] = map[string]any{"x": 1} },
	} {
		bad := map[string]any{}
		for k, v := range req {
			bad[k] = v
		}
		mut(bad)
		if _, err := BuildEnvelope(bad); err == nil || !strings.Contains(err.Error(), "EN-E001") {
			t.Fatalf("%s accepted (err=%v), want EN-E001", name, err)
		}
	}
	// Oversized exponent via money path (BuildEnvelope amount+currency) is
	// rejected by bound, not allocated.
	done := make(chan error, 1)
	go func() {
		_, err := BuildEnvelope(map[string]any{
			"action": "x.do", "system": "sys", "amount": "1e999999999", "currency": "USD",
		})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("oversized exponent amount accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("oversized exponent BuildEnvelope hung (unbounded Rat)")
	}
}

// P10 round-3 falsifiers 3/4: leading-zero convergence, Mc-mark keys,
// mandate-path oversized numbers, verifier fail-closed branches.
func TestP10LeadingZeroMcAndMandateBounds(t *testing.T) {
	a, err := CanonicalJSON(map[string]any{"n": json.Number("0500")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := CanonicalJSON(map[string]any{"n": json.Number("500")})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatalf("0500 vs 500 differ: %s vs %s", a, b)
	}
	// Mc (spacing mark, U+093E) in a map key is rejected like Mn/Me.
	if _, err := CanonicalJSON(map[string]any{"\u093e": 1}); err == nil {
		t.Fatal("Mc-mark map key accepted")
	}
	// Mandate import/widen decimal paths reject oversized exponents.
	if _, err := legacyCapEntry("k", "1e999999999"); err == nil {
		t.Fatal("oversized legacy cap exponent accepted")
	}
	if bound := capBoundFromString("1e999999999", "USD"); bound.amount != nil {
		t.Fatalf("oversized widen bound accepted: %+v", bound)
	}
}

func TestP10VerifierFailClosedBranches(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
			"account": "a1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("call denied: %v", resp["error"])
	}
	var receipt *Receipt
	for _, r := range w.ledger.Receipts {
		if stringField(r.Decision, "envelope_digest") != "" {
			receipt = r
		}
	}
	if receipt == nil {
		t.Fatal("no receipt")
	}
	keys := w.config.Signer.PublicKeys()
	envelopeCheck := func(r Receipt) (bool, bool) {
		result := VerifyReceiptExternal(r, keys)
		for _, check := range result.Checks {
			if check.Name == "envelope_digest" {
				return check.OK, true
			}
		}
		return false, false
	}
	// (a) Zero-attribute tampered digest fails (no length fallback).
	tampered := *receipt
	tampered.Resource = cloneAnyMap(receipt.Resource)
	tampered.Resource["attributes"] = map[string]any{}
	tampered.Decision = cloneAnyMap(receipt.Decision)
	tampered.Decision["envelope_digest"] = strings.Repeat("0", 64)
	if ok, found := envelopeCheck(tampered); !found || ok {
		t.Fatalf("zero-attribute tampered digest passed envelope check (ok=%v found=%v)", ok, found)
	}
	// (b) Retained-but-unrecomputable (bad tagged money) fails closed.
	broken := *receipt
	broken.Resource = cloneAnyMap(receipt.Resource)
	attrs := cloneAnyMap(AsMap(broken.Resource["attributes"]))
	attrs["amount"] = map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "notanumber"}
	broken.Resource["attributes"] = attrs
	if ok, found := envelopeCheck(broken); !found || ok {
		t.Fatalf("unrecomputable retained envelope passed (ok=%v found=%v)", ok, found)
	}
}

// P10 round-3 findings 1/4: connector payload is envelope-derived (money
// de-synthesized, gate attributes preserved); a receipt retaining operator
// fields without an attributes key still fails closed on tampered digest.
func TestP10ConnectorPayloadDerivedFromEnvelope(t *testing.T) {
	issuer, issuerPub := newSigner(t, "p10_conn_issuer")
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "x.do", "system": "sys"}},
		"max_amount":  map[string]any{"value": "5000.00", "currency": "USD"},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "u"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: issuer, NoPQ: true})
	if err != nil {
		t.Fatal(err)
	}
	fake := &failingResolveConnector{token: "tok-1234"}
	signer, _ := newSigner(t, "p10_conn_signer")
	cfg := MCPWrapperConfig{
		Tools: []ToolMapping{{
			Name: "do_x", Action: "x.do", System: "sys", Stage: StageSideEffect, Effect: "write",
			Provenance: ProvenanceTrusted, Connector: fake,
			AllowedArgs:  []string{"thing_id", "amount", "currency"},
			ResourceType: "thing", ResourceIDField: "thing_id",
		}},
		Chain: []Delegation{delegation}, Profile: mcpTestProfile(), RootKeyPEM: issuerPub,
		Signer: signer,
	}
	w, err := NewMCPWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	resp := w.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "do_x", "arguments": map[string]any{
			"thing_id": "t1", "amount": 100, "currency": "USD"}},
	})
	if AsMap(resp["error"]) != nil {
		t.Fatalf("connector call denied: %v", resp["error"])
	}
	recorded := fake.lastAction
	if recorded == nil {
		t.Fatal("connector received no action")
	}
	if _, isTagged := recorded["amount"].(map[string]any); isTagged {
		t.Fatalf("connector payload carries tagged money instead of derived flat amount: %v", recorded["amount"])
	}
	if recorded["amount"] == nil || recorded["effect"] != "write" {
		t.Fatalf("connector payload missing derived fields: %v", recorded)
	}
}

func TestP10VerifierRetainedWithoutAttrsFailsClosed(t *testing.T) {
	receipt := Receipt{
		Action:       "x.do",
		Resource:     map[string]any{"system": "sys", "actor": "agent-1"},
		Decision:     map[string]any{"envelope_digest": strings.Repeat("0", 64)},
		SignatureAlg: "ES256",
	}
	if recomputed, ok := envelopeDigestFromReceipt(&receipt); !ok || recomputed == strings.Repeat("0", 64) {
		t.Fatalf("retained-without-attrs receipt should recompute to a real digest (ok=%v recomputed=%s)", ok, recomputed)
	}
	if !receiptRetainsEnvelope(&receipt) {
		t.Fatal("operator-field retention not detected")
	}
}
