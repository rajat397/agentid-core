package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// P15-R02/R07: erasure mints a chain-preserving tombstone; the redacted
// export verifies; removing the tombstone or tampering the successor link
// fails verification.
func TestP15TombstoneRedactedExportVerifies(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	ledger := demo.ledger
	target := demo.allowed
	now := time.Now()
	tb := Tombstone{
		ReceiptID:      target.ID,
		SubjectRef:     PseudonymousID(stringField(demo.delegation.Subject, "id")),
		RedactedFields: []string{"personal_data_refs"},
		Reason:         "subject erasure request",
		ExecutedBy:     "privacy-officer",
	}
	tomb, err := MintTombstone(ledger, demo.signer, tb, nil, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if tomb.ActionType != "tombstone" {
		t.Fatalf("tombstone action type %q", tomb.ActionType)
	}
	if !IsTombstoned(ledger, PseudonymousID(stringField(demo.delegation.Subject, "id"))) {
		t.Fatal("IsTombstoned misses minted tombstone")
	}
	// Live chain intact (original untouched, tombstone appended).
	if problems := ledger.VerifyChain(demo.signer.PublicKeys()); len(problems) != 0 {
		for _, p := range problems {
			if !strings.Contains(p, "additional signature") {
				t.Fatalf("live chain broken by tombstone: %v", problems)
			}
		}
	}
	now2 := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now2, 1)
	bundle, err := BuildEvidenceBundle("audit", ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Export carries the redacted marker, not the raw refs.
	foundRedacted := false
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if r.ID == target.ID {
			attrs := AsMap(AsMap(r.Resource)["attributes"])
			if attrs["personal_data_refs"] == "REDACTED" {
				foundRedacted = true
			}
		}
	}
	if !foundRedacted {
		t.Fatal("exported bundle does not carry REDACTED marker")
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) != 0 {
		t.Fatalf("redacted bundle failed verification: %v", problems)
	}
	// Remove the tombstone receipt: redaction without tombstone must fail.
	var filtered []map[string]any
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if r.ID != tomb.ID {
			filtered = append(filtered, raw)
		}
	}
	bundleNoTomb := bundle
	bundleNoTomb.Receipts = filtered
	if data, err := CanonicalJSON(bundleNoTomb.body()); err == nil {
		bundleNoTomb.Manifest["digest"] = DigestSHA256(data)
	}
	if problems := VerifyEvidenceBundle(bundleNoTomb); len(problems) == 0 {
		t.Fatal("redacted bundle without tombstone verified (R07 violation)")
	}
	// Break successor link: tamper successor_head in tombstone copy.
	bundleBroken := bundle
	broken := make([]map[string]any, len(bundle.Receipts))
	for i, raw := range bundle.Receipts {
		m := AsMap(raw)
		if m["id"] == tomb.ID {
			decision := AsMap(m["decision"])
			decisionCopy := map[string]any{}
			for k, v := range decision {
				decisionCopy[k] = v
			}
			decisionCopy["successor_head"] = strings.Repeat("0", 64)
			mCopy := map[string]any{}
			for k, v := range m {
				mCopy[k] = v
			}
			mCopy["decision"] = decisionCopy
			m = mCopy
		}
		broken[i] = m
	}
	bundleBroken.Receipts = broken
	if data, err := CanonicalJSON(bundleBroken.body()); err == nil {
		bundleBroken.Manifest["digest"] = DigestSHA256(data)
	}
	found := false
	for _, p := range VerifyEvidenceBundle(bundleBroken) {
		if strings.Contains(p, "EV-E004") {
			found = true
		}
	}
	if !found {
		t.Fatalf("broken successor link not detected: %v", VerifyEvidenceBundle(bundleBroken))
	}
}

// P15-R03: signed legal hold refuses erasure (EV-E003); unsigned hold also
// refuses (fail-closed on presented-but-invalid manifests).
func TestP15LegalHoldBlocksErasure(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	subject := PseudonymousID(stringField(demo.delegation.Subject, "id"))
	hold := HoldManifest{Matter: "lit-2026-1", Custodian: "legal", SubjectRef: subject}
	sig, err := demo.signer.Sign(hold.holdBody())
	if err != nil {
		t.Fatal(err)
	}
	hold.SignedBy = []Signature{sig}
	keys := demo.signer.PublicKeys()
	tb := Tombstone{ReceiptID: demo.allowed.ID, SubjectRef: subject, RedactedFields: []string{"personal_data_refs"}, Reason: "r", ExecutedBy: "privacy"}
	if _, err := MintTombstone(demo.ledger, demo.signer, tb, &hold, keys, now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("erasure under signed hold = %v, want EV-E003 refusal", err)
	}
	// Unsigned hold presented: also refuse (fail-closed).
	bad := HoldManifest{Matter: "x", Custodian: "legal", SubjectRef: subject}
	if _, err := MintTombstone(demo.ledger, demo.signer, tb, &bad, keys, now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("erasure under unsigned hold = %v, want EV-E003 refusal", err)
	}
	// Expired hold no longer blocks.
	expired := HoldManifest{Matter: "old", Custodian: "legal", SubjectRef: subject,
		Until: now.Add(-time.Hour).UTC().Format(timeLayout)}
	sig2, err := demo.signer.Sign(expired.holdBody())
	if err != nil {
		t.Fatal(err)
	}
	expired.SignedBy = []Signature{sig2}
	if _, err := MintTombstone(demo.ledger, demo.signer, tb, &expired, keys, now); err != nil {
		t.Fatalf("erasure under expired hold refused: %v", err)
	}
}

// P15-R06: disclosure covers allow+deny for the principal only, plain
// language, no payloads/amounts.
func TestP15DisclosurePerPrincipal(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	principalRaw := stringField(demo.delegation.Subject, "id")
	entries := DisclosureEntries(demo.ledger, PseudonymousID(principalRaw), time.Time{}, time.Time{})
	if len(entries) < 2 {
		t.Fatalf("disclosure entries=%d want >=2 (allow+deny): %+v", len(entries), entries)
	}
	outcomes := map[string]bool{}
	for _, e := range entries {
		outcomes[e.Outcome] = true
		if strings.Contains(e.Action, "4500") || strings.Contains(e.System, "cust_") {
			t.Fatalf("disclosure leaks payload: %+v", e)
		}
	}
	if !outcomes["denied"] {
		t.Fatalf("disclosure missing denied entry: %v", entries)
	}
	other := DisclosureEntries(demo.ledger, PseudonymousID("someone-else"), time.Time{}, time.Time{})
	if len(other) != 0 {
		t.Fatalf("cross-principal leak: %+v", other)
	}
}

// P15-R09: anchor head from a foreign chain fails bundle verification EV-E005.
func TestP15AnchorForeignHeadFails(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	foreign := []map[string]any{{
		"head_hash": strings.Repeat("f", 64), "head_seq": 1,
	}}
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), foreign, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range VerifyEvidenceBundle(bundle) {
		if strings.Contains(p, "EV-E005") {
			found = true
		}
	}
	if !found {
		t.Fatalf("foreign anchor head not flagged: %v", VerifyEvidenceBundle(bundle))
	}
}

// P15-R01: retention horizon enforced at load (shorter lock refused).
func TestP15RetentionLoadRefusal(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	path := filepath.Join(out, "mcp.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["evidence_retention"] = "8760h"
	cfg["evidence_object_lock_mode"] = "COMPLIANCE"
	cfg["evidence_object_lock_retain_until"] = "2027-01-01T00:00:00Z"
	cfg["evidence_object_url"] = "s3://bucket/agentid"
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadMCPWrapper(path)
	if err == nil || !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("short-retention load = %v, want shorter-than-policy refusal", err)
	}
	// Retention without any lock: unenforceable, refused.
	cfg["evidence_object_lock_mode"] = ""
	cfg["evidence_object_lock_retain_until"] = ""
	cfg["evidence_object_url"] = ""
	data, _ = json.Marshal(cfg)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	_, err = LoadMCPWrapper(path)
	if err == nil || !strings.Contains(err.Error(), "unenforceable") {
		t.Fatalf("retention-without-lock load = %v, want unenforceable refusal", err)
	}
}

// P15-R04: --ledger export with seeded keys produces a complete,
// offline-verifiable bundle.
func TestP15LedgerExportWithSeededKeysVerifies(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ledgerPath := filepath.Join(dir, "receipts.jsonl")
	if err := writeReceipts(ledgerPath, demo.ledger); err != nil {
		t.Fatal(err)
	}
	keys := demo.signer.PublicKeys()
	if pq, err := DefaultPQSigner(); err == nil {
		for kid, material := range pq.PublicKeys() {
			keys[kid] = material
		}
	}
	keysData, err := json.Marshal(keys)
	if err != nil {
		t.Fatal(err)
	}
	keysPath := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(keysPath, keysData, 0600); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(dir, "bundle.json")
	// Export needs delegations: use the demo delegation via export --demo is
	// separate; --ledger path requires delegations file for completeness.
	delegationsPath := filepath.Join(dir, "delegations.jsonl")
	var lines []string
	data, err := CanonicalJSON(demo.delegation.ToMap())
	if err != nil {
		t.Fatal(err)
	}
	lines = append(lines, string(data))
	if err := os.WriteFile(delegationsPath, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runCLI(t, "evidence", "export", "--ledger", ledgerPath, "--keys", keysPath, "--delegations", delegationsPath, "--out", bundlePath)
	if code != 0 {
		t.Fatalf("ledger export exit=%d stderr=%s", code, stderr)
	}
	stdout, _, vcode := runCLI(t, "evidence", "verify", "--self-consistent", "--file", bundlePath)
	if vcode != 0 {
		t.Fatalf("exported bundle verify exit=%d out=%s", vcode, stdout)
	}
}

// P15-R02: tombstoning `amount` redacts every mirror (attributes,
// top-level Resource.amount, constraints observed) in exports.
func TestP15TombstoneAmountMirrorsRedacted(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	subject := PseudonymousID(stringField(demo.delegation.Subject, "id"))
	tb := Tombstone{
		ReceiptID: demo.allowed.ID, SubjectRef: subject,
		RedactedFields: []string{"amount"}, Reason: "amount erasure", ExecutedBy: "privacy",
	}
	if _, err := MintTombstone(demo.ledger, demo.signer, tb, nil, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	now := int(time.Now().Unix())
	tok := mustStatusToken(t, demo.signer, []int{StatusValid, StatusValid}, now, 1)
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation}, ExampleProfile(), nil, []string{tok}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var exported string
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if r.ID == demo.allowed.ID {
			data, _ := CanonicalJSON(r.ToMap())
			exported = string(data)
		}
	}
	if strings.Contains(exported, "200000") || strings.Contains(exported, `"amount":2000`) {
		t.Fatalf("raw amount survives redacted export: %s", exported)
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) != 0 {
		t.Fatalf("amount-redacted bundle failed verification: %v", problems)
	}
}

// P15-R02: consecutive tombstones for one target union their fields.
func TestP15ConsecutiveTombstonesUnion(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	subject := PseudonymousID(stringField(demo.delegation.Subject, "id"))
	for _, field := range []string{"personal_data_refs", "amount"} {
		tb := Tombstone{ReceiptID: demo.allowed.ID, SubjectRef: subject,
			RedactedFields: []string{field}, Reason: "r", ExecutedBy: "p"}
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
	for _, raw := range bundle.Receipts {
		r := ReceiptFromMap(AsMap(raw))
		if r.ID == demo.allowed.ID {
			attrs := AsMap(r.Resource["attributes"])
			if attrs["personal_data_refs"] != "REDACTED" || attrs["amount"] != "REDACTED" {
				t.Fatalf("union redaction incomplete: attrs=%v", attrs)
			}
		}
	}
	if problems := VerifyEvidenceBundle(bundle); len(problems) != 0 {
		t.Fatalf("union-redacted bundle failed verification: %v", problems)
	}
}

// P15-R03: hold subject derives from target principal_ref (raw-id
// mismatch fails closed); malformed expiry refuses.
func TestP15HoldSubjectDerivation(t *testing.T) {
	demo, err := buildDemoLedger()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	subject := PseudonymousID(stringField(demo.delegation.Subject, "id"))
	hold := HoldManifest{Matter: "m1", Custodian: "legal", SubjectRef: subject}
	sig, err := demo.signer.Sign(hold.holdBody())
	if err != nil {
		t.Fatal(err)
	}
	hold.SignedBy = []Signature{sig}
	keys := demo.signer.PublicKeys()
	// Caller declares RAW subject id instead of pseudonym: must refuse.
	tbRaw := Tombstone{ReceiptID: demo.allowed.ID, SubjectRef: stringField(demo.delegation.Subject, "id"),
		RedactedFields: []string{"personal_data_refs"}, Reason: "r", ExecutedBy: "p"}
	if _, err := MintTombstone(demo.ledger, demo.signer, tbRaw, &hold, keys, now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("raw-subject tombstone under hold = %v, want EV-E003 mismatch refusal", err)
	}
	// Correct pseudonym subject: hold blocks.
	tbOK := tbRaw
	tbOK.SubjectRef = subject
	if _, err := MintTombstone(demo.ledger, demo.signer, tbOK, &hold, keys, now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("pseudonym tombstone under hold = %v, want EV-E003 hold refusal", err)
	}
	// Malformed expiry on a signed hold: refuse fail-closed.
	badUntil := HoldManifest{Matter: "m2", Custodian: "legal", SubjectRef: subject, Until: "next-tuesday"}
	sig2, err := demo.signer.Sign(badUntil.holdBody())
	if err != nil {
		t.Fatal(err)
	}
	badUntil.SignedBy = []Signature{sig2}
	if _, err := MintTombstone(demo.ledger, demo.signer, tbOK, &badUntil, keys, now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("malformed-expiry hold erasure = %v, want EV-E003 refusal", err)
	}
}

// P15-R01: constructor-level retention refusal (library configs).
func TestP15ConstructorRetentionRefusal(t *testing.T) {
	w, _, _ := mcpTestWrapper(t, "", nil, nil)
	cfg := w.config
	cfg.Fleet = "production"
	cfg.EvidenceRetention = "8760h"
	cfg.ApprovalStoreDir = t.TempDir() // satisfy CN-E007; targets retention rule
	cfg.Ledger = &Ledger{ObjectLockMode: "COMPLIANCE", ObjectLockRetainUntil: "2027-01-01T00:00:00Z"}
	cfg.Signer = NewExternalSigner("ext_kid", string(w.config.RootKeyPEM), func(b []byte) ([]byte, error) {
		v, err := w.config.Signer.SignRaw(b)
		return []byte(v), err
	})
	if _, err := NewMCPWrapper(cfg); err == nil || !strings.Contains(err.Error(), "shorter") {
		t.Fatalf("constructor short-retention = %v, want shorter refusal", err)
	}
}

// P15-R03 legacy: a target without principal_ref cannot prove hold
// non-coverage, so a presented hold refuses fail-closed.
func TestP15LegacyTargetHoldRefuses(t *testing.T) {
	signer, _ := newSigner(t, "p15_legacy_signer")
	ledger := &Ledger{}
	legacy := p12SinkReceipt(t, signer, "x.do", stringsRepeatedZero, true)
	legacy.Decision["result"] = "allowed"
	if err := ledger.Append(legacy); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	hold := HoldManifest{Matter: "m", Custodian: "legal", SubjectRef: PseudonymousID("someone")}
	sig, err := signer.Sign(hold.holdBody())
	if err != nil {
		t.Fatal(err)
	}
	hold.SignedBy = []Signature{sig}
	tb := Tombstone{ReceiptID: legacy.ID, SubjectRef: PseudonymousID("someone-else"),
		RedactedFields: []string{"system"}, Reason: "r", ExecutedBy: "p"}
	if _, err := MintTombstone(ledger, signer, tb, &hold, signer.PublicKeys(), now); err == nil || !strings.Contains(err.Error(), "EV-E003") {
		t.Fatalf("legacy-target erasure under hold = %v, want EV-E003 refusal", err)
	}
	// Without a presented hold, legacy erasure proceeds (subject recorded).
	tb.SubjectRef = PseudonymousID("someone-else")
	if _, err := MintTombstone(ledger, signer, tb, nil, nil, now); err != nil {
		t.Fatalf("legacy erasure without hold refused: %v", err)
	}
}
