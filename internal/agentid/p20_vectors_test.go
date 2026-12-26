package agentid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type p20ReceiptVector struct {
	Name     string         `json:"name"`
	Receipt  map[string]any `json:"receipt"`
	Expected struct {
		Verified bool   `json:"verified"`
		Verdict  string `json:"verdict"`
	} `json:"expected"`
}

type p20VectorFile struct {
	Format  string             `json:"format"`
	Version int                `json:"version"`
	Keys    map[string]string  `json:"keys"`
	Entries []p20ReceiptVector `json:"entries"`
}

const p20VectorsPath = "../testdata/p20-receipt-vectors.json"

// TestP20ReceiptVectors verifies published language-neutral receipt
// vectors as pure data (P20-R02). Regenerate ONCE with
// UPDATE_P20_VECTORS=1; the committed file is then immutable evidence
// (no env-gated rewrite in normal runs), and its SHA-256 is pinned in
// docs/reference/conformance-p20.md.
func TestP20ReceiptVectors(t *testing.T) {
	path := filepath.Join("..", "..", "testdata", "p20-receipt-vectors.json")
	if os.Getenv("UPDATE_P20_VECTORS") == "1" {
		if err := generateP20Vectors(path); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Parse through the strict decoder so numbers stay json.Number
	// (encoding/json would float64 them and break canonical hashing).
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatal(err)
	}
	doc := AsMap(value)
	if stringField(doc, "format") != "agentid-receipt/v1" || intValue(doc["version"]) != 1 {
		t.Fatalf("vector file format=%q version=%v", stringField(doc, "format"), doc["version"])
	}
	keys := map[string]string{}
	for kid, material := range AsMap(doc["keys"]) {
		keys[kid] = stringValue(material)
	}
	if len(keys) == 0 {
		t.Fatal("vector file has no keys")
	}
	var entries []p20ReceiptVector
	for _, raw := range AsSlice(doc["entries"]) {
		entryMap := AsMap(raw)
		expected := AsMap(entryMap["expected"])
		entries = append(entries, p20ReceiptVector{
			Name:    stringField(entryMap, "name"),
			Receipt: AsMap(entryMap["receipt"]),
			Expected: struct {
				Verified bool   `json:"verified"`
				Verdict  string `json:"verdict"`
			}{Verified: expected["verified"] == true, Verdict: stringField(expected, "verdict")},
		})
	}
	if len(entries) < 4 {
		t.Fatalf("entries=%d", len(entries))
	}
	for _, entry := range entries {
		receipt := ReceiptFromMap(entry.Receipt)
		resp := VerifyReceiptExternal(receipt, keys)
		if resp.Verified != entry.Expected.Verified || resp.Verdict != entry.Expected.Verdict {
			t.Fatalf("%s: got verified=%v verdict=%q want %v/%q", entry.Name, resp.Verified, resp.Verdict, entry.Expected.Verified, entry.Expected.Verdict)
		}
	}
	// P20-R05: the conformance claim pins this exact vector file digest.
	docData, err := os.ReadFile(filepath.Join("..", "..", "docs", "reference", "conformance-p20.md"))
	if err != nil {
		t.Fatal(err)
	}
	want := "vectors_sha256: " + DigestSHA256(data)
	if !strings.Contains(string(docData), want) {
		t.Fatalf("conformance claim does not pin current vectors digest (%s)", want)
	}
}

// deterministicVectorSigner derives a fixed P-256 key from a seeded
// PRNG so vector regeneration diffs show only intended changes
// (review residual P3-1). The key is a public test fixture by design:
// vectors carry only the public half; private bytes never leave the
// generator process beyond this test binary's memory.
func deterministicVectorSigner() (*DevSigner, []byte, error) {
	seed := sha256.Sum256([]byte("agentid-p20-vector-signer-seed-v1"))
	key := &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{Curve: elliptic.P256()},
		D:         new(big.Int).SetBytes(seed[:]),
	}
	key.PublicKey.X, key.PublicKey.Y = elliptic.P256().ScalarBaseMult(seed[:])
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	signer, err := NewDevSigner(privPEM, pubPEM, "p20_vector_signer")
	if err != nil {
		return nil, nil, err
	}
	return signer, pubPEM, nil
}

func generateP20Vectors(path string) error {
	signer, pub, err := deterministicVectorSigner()
	if err != nil {
		return err
	}
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
		"predicates": []any{map[string]any{
			"type": "max", "path": "/attributes/amount", "value": "1000.00",
			"actions": []any{"ad.credit.purchase"},
		}},
	}
	delegation, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "agent",
		constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer, NoPQ: true})
	if err != nil {
		return err
	}
	// Determinism: delegation ID is random per creation and its ECDSA
	// signature is randomized; pin the ID and zero the signature (vectors
	// verify receipts, not this delegation) so regeneration is byte-stable.
	delegation.ID = "dlg_p20_vector"
	delegation.IssuedAt = "2026-12-26T12:00:00Z"
	delegation.Signature = Signature{}
	delegation.Signatures = nil
	mint := func(amount int, nonce string) *Receipt {
		action := map[string]any{
			"action": "ad.credit.purchase", "system": "meta-ads", "stage": StageSideEffect,
			"amount": amount, "currency": "USD", "nonce": nonce,
			"resource_type": "ad_credit_account", "resource_id": "acme",
		}
		receipt, result, err := Act(&Ledger{}, []Delegation{delegation}, action, ExampleProfile(), pub, ActOptions{
			Signer: signer, At: "2026-12-26T12:00:00Z",
		})
		if err != nil {
			panic(err)
		}
		_ = result
		return receipt
	}
	allow := mint(100, "p20-allow-1")
	allow.Signatures = nil // deterministic vectors: primary-only (dev PQ key is per-process random)
	deny := mint(99999, "p20-deny-1")
	deny.Signatures = nil
	pending := cloneReceipt(allow)
	pending.Outcome["status"] = "pending_pq"
	pending.Signatures = nil
	sig, err := signer.Sign(pending.Body())
	if err != nil {
		return err
	}
	pending.Signature = &sig
	pending.ID = ""
	ph, err := pending.Hash()
	if err != nil {
		return err
	}
	pending.ID = "rcp_" + ph
	tampered := cloneReceipt(allow)
	tampered.Decision["reason_code"] = "denied_explicit"
	entries := []p20ReceiptVector{
		{Name: "allow-valid", Receipt: allow.ToMap(), Expected: struct {
			Verified bool   `json:"verified"`
			Verdict  string `json:"verdict"`
		}{Verified: true, Verdict: "valid"}},
		{Name: "deny-valid", Receipt: deny.ToMap(), Expected: struct {
			Verified bool   `json:"verified"`
			Verdict  string `json:"verdict"`
		}{Verified: true, Verdict: "valid"}},
		{Name: "pending-pq", Receipt: pending.ToMap(), Expected: struct {
			Verified bool   `json:"verified"`
			Verdict  string `json:"verdict"`
		}{Verified: false, Verdict: "valid_primary_pq_pending"}},
		{Name: "tampered-reason-code", Receipt: tampered.ToMap(), Expected: struct {
			Verified bool   `json:"verified"`
			Verdict  string `json:"verdict"`
		}{Verified: false, Verdict: "invalid"}},
	}
	keys := map[string]string{signer.Kid(): string(pub)}
	file := p20VectorFile{
		Format:  "agentid-receipt/v1",
		Version: 1,
		Keys:    keys,
		Entries: entries,
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0644)
}

var _ = fmt.Sprint
var _ = time.Now
