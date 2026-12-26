package agentid

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// KeyInfo is one published verification key. `format` is "pem" for ES256 and
// "raw-b64url" for ML-DSA-65 FIPS 204 public keys.
type KeyInfo struct {
	Kid      string `json:"kid"`
	Alg      string `json:"alg"`
	Material string `json:"material"`
	Format   string `json:"format"`
}

type checkResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

type verifyResponse struct {
	Verified bool `json:"verified"`
	// Verdict is the leg-aware classification: "valid", "invalid", or
	// "valid_primary_pq_pending" (primary leg valid, declared PQ leg not
	// yet attached). Verified is true only for "valid" (design §4.1/D3).
	Verdict string        `json:"verdict,omitempty"`
	Checks  []checkResult `json:"checks"`
	Reason  string        `json:"reason,omitempty"`
}

// InferKeyInfo classifies public key material held in a signer key registry.
func InferKeyInfo(kid, material string) KeyInfo {
	if strings.Contains(material, "BEGIN PUBLIC KEY") {
		return KeyInfo{Kid: kid, Alg: "ES256", Material: material, Format: "pem"}
	}
	if len(material) > 1000 {
		return KeyInfo{Kid: kid, Alg: AlgMLDSA65, Material: material, Format: "raw-b64url"}
	}
	return KeyInfo{Kid: kid, Alg: "unknown", Material: material, Format: "unknown"}
}

// HealthCheckHandler answers load-balancer liveness probes. It carries no
// authentication requirement and reports only that the process serves HTTP.
func HealthCheckHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	}
}

// NewVerificationHandler mounts /receipts/verify and /v1/keys on caller-owned
// infrastructure. It performs no outbound network calls.
func NewVerificationHandler(keys map[string]string, metrics ...*Metrics) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", HealthCheckHandler())
	if len(metrics) > 0 && metrics[0] != nil {
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_, _ = w.Write(metrics[0].Render())
		})
	}
	mux.HandleFunc("/v1/keys", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		list := []KeyInfo{}
		for kid, material := range keys {
			list = append(list, InferKeyInfo(kid, material))
		}
		writeJSON(w, http.StatusOK, map[string]any{"keys": list})
	})
	mux.HandleFunc("/receipts/verify", func(w http.ResponseWriter, r *http.Request) {
		var raw []byte
		var err error
		if r.Method == http.MethodPost {
			raw, err = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		} else if r.Method == http.MethodGet {
			raw = []byte(r.URL.Query().Get("receipt"))
		} else {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		value, err := DecodeJSON(raw)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, verifyResponse{
				Reason: "receipt is not valid JSON", Checks: []checkResult{},
			})
			return
		}
		receipt := ReceiptFromMap(AsMap(value))
		response := VerifyReceiptExternal(receipt, keys)
		status := http.StatusOK
		if !response.Verified {
			status = http.StatusUnprocessableEntity
		}
		writeJSON(w, status, response)
	})
	return mux
}

// VerifyReceiptExternal checks a receipt using only the receipt bytes and the
// published key set — no ledger, no service round-trip.
func VerifyReceiptExternal(receipt Receipt, keys map[string]string) verifyResponse {
	checks := []checkResult{}
	add := func(name string, ok bool, detail string) { checks = append(checks, checkResult{name, ok, detail}) }

	bodyHash, err := receipt.Hash()
	add("body_hash", err == nil, errString(err))
	if receipt.ID == "" {
		add("receipt_id", false, "missing receipt id")
	} else if err != nil {
		add("receipt_id", false, errString(err))
	} else {
		add("receipt_id", receipt.ID == "rcp_"+bodyHash, "id must be full body digest")
	}
	// P13-R08: schema versions dispatch explicitly; unknown versions are
	// unsupported results, never best-effort parses.
	add("schema_supported", receipt.SchemaVersion >= 0 && receipt.SchemaVersion <= 2,
		"receipt schema_version must be a supported version (0, 1, 2)")
	// P13-R09: succeeded requires executed=true.
	if stringField(receipt.Outcome, "status") == "succeeded" {
		add("outcome_executed", receipt.Outcome["executed"] == true, "succeeded outcome requires executed=true")
	}
	decision := AsMap(receipt.Decision)
	profileDigest := stringField(decision, "profile_digest")
	add("signature_alg", receipt.SignatureAlg != "" && receipt.Signature != nil && receipt.SignatureAlg == receipt.Signature.Alg, "signature_alg must match signature.alg")
	add("profile_digest", len(profileDigest) == 43 || len(profileDigest) == 64,
		"receipt must name a SHA-256 profile digest (base64url or hex)")
	envelopeDigest := stringField(decision, "envelope_digest")
	if recomputed, ok := envelopeDigestFromReceipt(&receipt); ok {
		add("envelope_digest", recomputed == envelopeDigest, "receipt envelope digest recomputes from retained envelope")
	} else if receiptRetainsEnvelope(&receipt) {
		// Retained envelope present but not recomputable: fail closed
		// instead of falling back to a length check (P10-R11).
		add("envelope_digest", false, "retained envelope does not recompute")
	} else if stringField(decision, "result") == "denied" && envelopeDigest == "" {
		// Denial shape: pre-envelope gate denials carry no envelope digest;
		// signature + profile_digest checks still gate validity.
		add("envelope_digest", true, "denial receipt carries no envelope digest (pre-envelope denial)")
	} else {
		add("envelope_digest", len(envelopeDigest) == 64, "receipt must name the action envelope digest")
	}

	if receipt.Signature == nil {
		add("primary_signature", false, "receipt is unsigned")
	} else {
		material, ok := keys[receipt.Signature.Kid]
		if !ok {
			add("primary_signature", false, "kid not published")
		} else {
			add("primary_signature", VerifySignature(receipt.Signature.Alg,
				material, receipt.Body(), receipt.Signature.Value), receipt.Signature.Alg)
		}
	}
	for i, signature := range receipt.Signatures {
		material, ok := keys[signature.Kid]
		if !ok {
			add("additional_signature_"+itoa(i), false, "kid not published")
			continue
		}
		add("additional_signature_"+itoa(i),
			VerifySignature(signature.Alg, material, receipt.Body(), signature.Value),
			signature.Alg)
	}
	verified := true
	reason := ""
	for _, check := range checks {
		if !check.OK {
			verified = false
			reason = check.Name + ": " + check.Detail
			break
		}
	}
	verdict := "invalid"
	switch {
	case verified && PQLegPending(receipt):
		// Every other check passed and the only missing leg is the
		// declared PQ signature: never plain valid, never invalid.
		verdict = "valid_primary_pq_pending"
		verified = false
		reason = "pq_leg: primary leg valid, ML-DSA-65 signature pending"
	case verified:
		verdict = "valid"
	}
	return verifyResponse{Verified: verified, Verdict: verdict, Checks: checks, Reason: reason}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	digits := []byte{}
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

// envelopeDigestFromReceipt reconstructs the flat action from retained
// receipt fields and recomputes its envelope digest (P10-R11). Returns
// ok=false when the receipt retains too little (denial receipts).
// receiptRetainsEnvelope reports whether the receipt carries retained
// envelope fields (attributes key present, as Act-minted receipts always
// do — including action-only envelopes with empty attributes).
func receiptRetainsEnvelope(receipt *Receipt) bool {
	if receipt == nil || receipt.Action == "" {
		return false
	}
	resource := AsMap(receipt.Resource)
	if _, present := resource["attributes"]; present {
		return true
	}
	// Any retained operator field also counts as retained envelope.
	for _, key := range []string{"actor", "delegation_id", "policy_digest", "tool_schema_digest", "tool_manifest_digest", "provenance"} {
		if v, present := resource[key]; present && v != nil && stringValue(v) != "" {
			return true
		}
	}
	return false
}

func envelopeDigestFromReceipt(receipt *Receipt) (string, bool) {
	if !receiptRetainsEnvelope(receipt) {
		return "", false
	}
	resource := AsMap(receipt.Resource)
	attrs := AsMap(resource["attributes"])
	flat := map[string]any{
		"action": receipt.Action, "system": stringValue(resource["system"]),
		"resource_type": resource["type"], "resource_id": resource["id"],
		"stage": resource["stage"], "nonce": resource["nonce"],
		"actor": resource["actor"], "delegation_id": resource["delegation_id"],
		"provenance": resource["provenance"], "tool_schema_digest": resource["tool_schema_digest"],
		"tool_manifest_digest": resource["tool_manifest_digest"], "policy_digest": resource["policy_digest"],
	}
	for k, v := range attrs {
		if envelopeOperatorFields[k] {
			continue // top-level operator fields above win; attrs never carry them
		}
		flat[k] = cloneAnyValue(desynthesizeMoneyAttribute(k, v))
	}
	digest, err := EnvelopeDigest(flat)
	if err != nil {
		return "", false
	}
	return digest, true
}
