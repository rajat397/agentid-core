package agentid

import (
	"fmt"
	"strings"
	"time"
)

// AttestationBinding is one (digest, nonce) -> delegation binding recorded
// by Act only after an otherwise-valid decision (P6-R05).
type AttestationBinding struct {
	Digest       string
	Nonce        string
	DelegationID string
	ExpiresAt    time.Time
}

// ActOptions carries optional evidence into the action path.
type ActOptions struct {
	SkipReplayConsume         bool
	RequireTrustedApprover    bool
	TrustedApproverKeys       map[string]string
	ApproverRoles             map[string]string
	MandateHead               string
	PackDigest                string
	ConfigDigest              string
	AllowLegacyAmountApproval bool
	ReservedKeyAttempts       []string
	// P6 attestation gate configuration.
	TrustDomainAllowlist     []string
	MaxAttestationAgeSeconds int
	RequireAttestation       bool
	AttestationReplay        func(digest, nonce, delegationID string, expiresAt time.Time, commit bool) error
	AttestorKeys             map[string]string
	Consumption              ConsumptionStore
	// AttestationBind reserves bindings before receipt signing;
	// AttestationCommit makes them durable after the receipt is signed;
	// AttestationRelease drops reservations on failure. Callers wiring only
	// Bind get exactly that hook's semantics (the wrapper's Bind is
	// reserve-only, so a Bind-only wiring never commits).
	AttestationBind    func(bindings []AttestationBinding) error
	AttestationCommit  func(bindings []AttestationBinding) error
	AttestationRelease func(bindings []AttestationBinding) error
	Fleet              string
	Approval           map[string]any
	At                 string
	Revoked            map[string]bool
	Signer             Signer
	PQSigner           Signer
	// PQAsync defers the PQ signature (design §4.1/D3): the primary leg is
	// signed synchronously, the receipt is marked pending_pq, and it is
	// durably enqueued to PQQueueDir for a later drain. Applies to allowed
	// receipts only; denied receipts sign synchronously as before.
	PQAsync      bool
	PQQueueDir   string
	ExtraSigners []Signer
	// ExtraObligations are recorded in the signed receipt's decision
	// obligations (e.g., break-glass grant consumption at the gate).
	ExtraObligations []any
	StatusLookup     func(uri string, idx int) (int, error)
	ExtraProfiles    []Profile
	Trace            *TraceContext
}

// Act validates an action, mints the receipt, and appends it to the ledger.
func Act(ledger *Ledger, chain []Delegation, action map[string]any,
	profile Profile, publicPEM []byte, opts ActOptions) (*Receipt, ValidationResult, error) {
	if err := NormalizeSensitivity(action); err != nil {
		early := ValidationResult{Outcome: "invalid", Reason: err.Error()}
		early.ReasonCode = deriveReasonCode(early)
		early.Explanation = explainDecision(early, early.ReasonCode)
		return nil, early, nil
	}
	validationOpts := ValidationOptions{
		Ledger: ledger, Approval: opts.Approval, At: opts.At,
		Revoked: opts.Revoked, StatusLookup: opts.StatusLookup, SkipReplayConsume: opts.SkipReplayConsume,
		RequireTrustedApprover: opts.RequireTrustedApprover, TrustedApproverKeys: opts.TrustedApproverKeys,
		ApproverRoles: opts.ApproverRoles, MandateHead: opts.MandateHead, ConfigDigest: opts.ConfigDigest, AllowLegacyAmountApproval: opts.AllowLegacyAmountApproval, ReservedKeyAttempts: opts.ReservedKeyAttempts,
		Production:               opts.Fleet == "production",
		TrustDomainAllowlist:     opts.TrustDomainAllowlist,
		MaxAttestationAgeSeconds: opts.MaxAttestationAgeSeconds,
		RequireAttestation:       opts.RequireAttestation,
		AttestationReplay:        opts.AttestationReplay,
		AttestorKeys:             opts.AttestorKeys,
		Consumption:              opts.Consumption,
	}
	if opts.Signer != nil {
		validationOpts.PublicKeys = opts.Signer.PublicKeys()
	}
	profiles := append([]Profile{profile}, opts.ExtraProfiles...)
	var err error
	var result ValidationResult
	var profileDigest string
	if len(opts.ExtraProfiles) > 0 {
		result, err = EvaluatePolicySet(chain, action, profiles, publicPEM, validationOpts)
		if err != nil {
			return nil, ValidationResult{}, err
		}
		profileDigest, err = PolicySetDigest(profiles)
	} else {
		result = Validate(chain, action, profile, publicPEM, validationOpts)
		profileDigest, err = profile.Digest()
	}
	if err != nil {
		return nil, ValidationResult{}, err
	}
	if len(opts.ExtraObligations) > 0 {
		result.Obligations = append(append([]any{}, result.Obligations...), opts.ExtraObligations...)
	}
	// P11 §P11.3: unknown obligation kinds (incl. caller-attached extras)
	// render indeterminate => deny.
	for _, raw := range result.Obligations {
		if kind := stringField(AsMap(raw), "type"); !registeredObligationKind(kind) {
			result.Outcome = "indeterminate"
			result.Reason = "unknown obligation kind " + kind
			result.ReasonCode = deriveReasonCode(result)
			result.Explanation = explainDecision(result, result.ReasonCode)
			break
		}
	}
	// P6-R05: reserve attestations only after the combined decision is valid.
	// The whole set is canonicalized first (intra-chain duplicates refused)
	// and reserved by one batch call; the reservation is committed after the
	// receipt is signed but before it is appended, and released on any
	// failure before commit — so a signing failure burns nothing, while an
	// append failure after commit burns the binding fail-closed until expiry.
	var reservedBindings []AttestationBinding
	releaseReserved := func() {
		if len(reservedBindings) > 0 && opts.AttestationRelease != nil {
			_ = opts.AttestationRelease(reservedBindings)
		}
	}
	if result.Outcome == "valid" && opts.AttestationBind != nil {
		type pendingBinding struct{ binding AttestationBinding }
		bindings := []AttestationBinding{}
		seenInChain := map[string]string{}
		bindErr := ""
		for _, hop := range chain {
			if hop.Attestation == nil {
				continue
			}
			attestationJSON, err := CanonicalJSON(hop.Attestation)
			if err != nil {
				bindErr = "WA-E001: attestation unverifiable"
				break
			}
			validUntil, perr := time.Parse(timeLayout, hop.Attestation.ValidUntil)
			if perr != nil {
				bindErr = "WA-E002: attestation expired"
				break
			}
			digest := DigestSHA256(attestationJSON)
			key := digest + "\x00" + hop.Attestation.Nonce
			if prior, dup := seenInChain[key]; dup && prior != hop.ID {
				bindErr = errAttestationReplay.Error()
				break
			}
			seenInChain[key] = hop.ID
			bindings = append(bindings, AttestationBinding{
				Digest: digest, Nonce: hop.Attestation.Nonce,
				DelegationID: hop.ID, ExpiresAt: validUntil,
			})
		}
		if bindErr != "" {
			result.Outcome = "invalid"
			result.Reason = bindErr
			result.ReasonCode = deriveReasonCode(result)
			result.Explanation = explainDecision(result, result.ReasonCode)
		} else if len(bindings) > 0 {
			if err := opts.AttestationBind(bindings); err != nil {
				result.Outcome = "invalid"
				result.Reason = err.Error()
			} else {
				reservedBindings = bindings
			}
			if result.Outcome == "invalid" {
				result.ReasonCode = deriveReasonCode(result)
				result.Explanation = explainDecision(result, result.ReasonCode)
			}
		}
	}

	previous := "0000000000000000000000000000000000000000000000000000000000000000"
	if len(ledger.Receipts) > 0 {
		hash, err := ledger.Receipts[len(ledger.Receipts)-1].Hash()
		if err != nil {
			releaseReserved()
			return nil, ValidationResult{}, err
		}
		previous = hash
	}
	envelope, err := BuildEnvelope(action)
	if err != nil {
		releaseReserved()
		return nil, ValidationResult{}, err
	}
	attributes := map[string]any{}
	for key, value := range envelope.Attributes {
		attributes[key] = value
	}
	refs, ok := action["personal_data_refs"].([]any)
	if !ok {
		refs = []any{}
	}
	// Only retained when the action actually carried refs (verifier
	// recompute must reproduce the decided envelope exactly, P10-R11).
	if _, present := action["personal_data_refs"]; present {
		attributes["personal_data_refs"] = refs
	}
	amount := action["amount"]
	if amount == nil {
		amount = "0"
	}
	currency := action["currency"]
	if currency == nil {
		currency = "USD"
	}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		releaseReserved()
		return nil, ValidationResult{}, err
	}
	if result.ReasonCode == "" {
		result.ReasonCode = deriveReasonCode(result)
		result.Explanation = explainDecision(result, result.ReasonCode)
	}
	verdictPolicyDigest := profileDigest
	if opts.ConfigDigest != "" {
		verdictPolicyDigest = opts.ConfigDigest
	}
	result.Verdict = verdictFromResult(result, verdictPolicyDigest, chainHeadDigest(chain))
	decision := map[string]any{
		"result":                "denied",
		"reason_code":           string(result.ReasonCode),
		"explanation":           result.Explanation,
		"outcome":               result.Outcome,
		"reason":                result.Reason,
		"envelope_digest":       digest,
		"profile_digest":        profileDigest,
		"constraints_evaluated": result.ConstraintsEvaluated,
		"obligations":           result.Obligations,
		// S2-01 finding: explicit recorded approval mode in signed receipt.
		"require_approval_for_side_effect": profile.RequireApprovalForSideEffect,
		"allow_unapproved_side_effect":     profile.AllowUnapprovedSideEffect,
	}
	if opts.ConfigDigest != "" {
		decision["policy_digest"] = opts.ConfigDigest
	}
	decision["verdict"] = result.Verdict.ToMap()
	if opts.MandateHead != "" {
		decision["mandate_digest"] = opts.MandateHead
	}
	if opts.PackDigest != "" {
		decision["pack_digest"] = opts.PackDigest
	}
	if opts.Approval != nil {
		approvalData, aerr := CanonicalJSON(opts.Approval)
		if aerr != nil {
			releaseReserved()
			return nil, ValidationResult{}, fmt.Errorf("approval digest: %w", aerr)
		}
		decision["approval_digest"] = DigestSHA256(approvalData)
		if ref := stringField(opts.Approval, "id"); ref != "" {
			decision["approval_ref"] = ref
		}
	}
	if result.Outcome == "valid" {
		decision["result"] = "allowed"
	}
	if opts.Trace != nil {
		trace := *opts.Trace
		trace.AuthorityHash = AuthorityHash(stringField(action, "action"),
			chain[len(chain)-1].ID, "")
		decision["trace_id"] = trace.TraceID
		decision["span_id"] = trace.SpanID
		decision["traceparent"] = trace.Traceparent()
		decision["tracestate"] = trace.Tracestate()
	}
	fleet := opts.Fleet
	if fleet == "" {
		fleet = "marketing"
	}
	leaf := chain[len(chain)-1]
	actor := map[string]any{
		"spiffe_id":      stringField(leaf.Actor, "spiffe_id"),
		"agent_id":       stringField(leaf.Actor, "id"),
		"credential_kid": leaf.Signature.Kid,
	}
	if version := AsMap(leaf.Actor["version"]); version != nil {
		actor["version"] = version
	}
	if leaf.Attestation != nil {
		attestationJSON, err := CanonicalJSON(leaf.Attestation)
		if err != nil {
			releaseReserved()
			return nil, ValidationResult{}, err
		}
		actor["attestation_digest"] = DigestSHA256(attestationJSON)
	}
	receipt := &Receipt{
		SchemaVersion: 1,
		IssuedAt:      issuedAtString(opts.At),
		Fleet:         fleet,
		Actor:         actor,
		DelegationID:  leaf.ID,
		Action:        stringField(action, "action"),
		Resource: map[string]any{
			"stage":      envelope.Stage,
			"type":       action["resource_type"],
			"id":         action["resource_id"],
			"attributes": attributes,
			"system":     stringField(action, "system"),
			"nonce":      action["nonce"],
			"amount":     amount,
			"currency":   currency,
			// P10-R11 retained envelope fields for verifier recompute.
			"actor":                envelope.Actor,
			"delegation_id":        envelope.DelegationID,
			"provenance":           envelope.Provenance,
			"tool_schema_digest":   envelope.ToolSchemaDigest,
			"tool_manifest_digest": envelope.ToolManifestDigest,
			"policy_digest":        envelope.PolicyDigest,
			// P13-R02 bound fields: pseudonymous principal reference.
			"principal_ref": map[string]any{
				"type":   stringField(leaf.Subject, "type"),
				"digest": PseudonymousID(stringField(leaf.Subject, "id")),
			},
		},
		Decision: decision,
		Outcome: map[string]any{
			"status":       "blocked",
			"external_ref": action["external_ref"],
			"blocked":      result.Outcome != "valid",
		},
		ActionType:   "observed",
		PrevHash:     previous,
		SignatureAlg: "ES256",
	}
	if result.Outcome == "valid" {
		// S2-03: do NOT claim `succeeded` before downstream; authorization != execution.
		receipt.Outcome["status"] = "allowed_pending"
	}
	pqDeferred := false
	// Decided before signing: the signed body must already contain the
	// final outcome status (signature is over Body, and outcome is in it).
	if opts.Signer != nil && profile.PQSign && opts.PQAsync && result.Outcome == "valid" {
		if opts.PQQueueDir == "" {
			releaseReserved()
			return nil, ValidationResult{}, fmt.Errorf("PQ async signing requires a PQ queue directory")
		}
		receipt.Outcome["status"] = "pending_pq"
		pqDeferred = true
	}
	var extra []Signer
	if opts.Signer != nil {
		signature, err := opts.Signer.Sign(receipt.Body())
		if err != nil {
			releaseReserved()
			return nil, ValidationResult{}, fmt.Errorf("sign receipt: %w", err)
		}
		receipt.Signature = &signature
		ledger.RegisterKeys(opts.Signer.PublicKeys())

		extra = []Signer{}
		if profile.PQSign {
			pq := opts.PQSigner
			switch {
			case pqDeferred:
				if pq != nil {
					ledger.RegisterKeys(pq.PublicKeys())
				}
			default:
				if pq == nil {
					if opts.Fleet == "production" {
						releaseReserved()
						return nil, ValidationResult{}, fmt.Errorf("PQ signer: production forbids DefaultPQSigner; supply PQSigner")
					}
					pq, err = DefaultPQSigner()
					if err != nil {
						releaseReserved()
						return nil, ValidationResult{}, fmt.Errorf("PQ signer: %w", err)
					}
				}
				extra = append(extra, pq)
				ledger.RegisterKeys(pq.PublicKeys())
			}
		}
		extra = append(extra, opts.ExtraSigners...)
		for _, signer := range opts.ExtraSigners {
			ledger.RegisterKeys(signer.PublicKeys())
		}
		if len(extra) > 0 {
			signatures, err := DualSign(receipt.Body(), extra)
			if err != nil {
				releaseReserved()
				return nil, ValidationResult{}, fmt.Errorf("dual-sign receipt: %w", err)
			}
			receipt.Signatures = signatures
		}
	}
	if pqDeferred {
		hash, err := receipt.Hash()
		if err != nil {
			releaseReserved()
			return nil, ValidationResult{}, err
		}
		receipt.ID = "rcp_" + hash
		if err := EnqueuePQLeg(opts.PQQueueDir, *receipt); err != nil {
			// The leg file may have landed before the failure (rename-then-sync);
			// remove it best-effort so a later drain cannot attest a missing receipt.
			_ = RemovePQLeg(opts.PQQueueDir, receipt.ID)
			releaseReserved()
			return nil, ValidationResult{}, fmt.Errorf("enqueue pq leg: %w", err)
		}
	}
	// Commit attestation reservations after signing but before append, so a
	// commit failure mints no orphan receipt. (A subsequent append failure
	// burns the committed binding until expiry — fail-closed, documented.)
	if len(reservedBindings) > 0 && opts.AttestationCommit != nil {
		if err := opts.AttestationCommit(reservedBindings); err != nil {
			if pqDeferred {
				// Best-effort removal; failure leaves a drain-visible orphan (documented residual).
				_ = RemovePQLeg(opts.PQQueueDir, receipt.ID)
			}
			releaseReserved()
			return nil, ValidationResult{}, fmt.Errorf("commit attestation binding: %w", err)
		}
	}
	appendErr := ledger.Append(receipt)
	for attempt := 0; appendErr != nil && strings.Contains(appendErr.Error(), "CN-E006") && opts.Signer != nil && attempt < 8; attempt++ {
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
		// Cross-process append conflict: retry the append only (never
		// re-consume/re-validate) against the fresh head, re-signed.
		head := "0000000000000000000000000000000000000000000000000000000000000000"
		if n := len(ledger.Receipts); n > 0 {
			h, herr := ledger.Receipts[n-1].Hash()
			if herr != nil {
				return nil, ValidationResult{}, herr
			}
			head = h
		}
		if pqDeferred {
			_ = RemovePQLeg(opts.PQQueueDir, receipt.ID)
		}
		receipt.PrevHash = head
		receipt.ID = ""
		sig, serr := opts.Signer.Sign(receipt.Body())
		if serr != nil {
			return nil, ValidationResult{}, serr
		}
		receipt.Signature = &sig
		if len(extra) > 0 {
			signatures, derr := DualSign(receipt.Body(), extra)
			if derr != nil {
				return nil, ValidationResult{}, fmt.Errorf("dual-sign receipt: %w", derr)
			}
			receipt.Signatures = signatures
		}
		if pqDeferred {
			hash, herr := receipt.Hash()
			if herr != nil {
				return nil, ValidationResult{}, herr
			}
			receipt.ID = "rcp_" + hash
			if err := EnqueuePQLeg(opts.PQQueueDir, *receipt); err != nil {
				_ = RemovePQLeg(opts.PQQueueDir, receipt.ID)
				return nil, ValidationResult{}, fmt.Errorf("enqueue pq leg: %w", err)
			}
		}
		appendErr = ledger.Append(receipt)
	}
	if appendErr != nil {
		if pqDeferred {
			// Best-effort removal (see commit path); failure leaves a drain-visible orphan.
			_ = RemovePQLeg(opts.PQQueueDir, receipt.ID)
		}
		return nil, ValidationResult{}, appendErr
	}
	return receipt, result, nil
}

// issuedAtString returns the injected decision time, or now when unset.
func issuedAtString(at string) string {
	if at != "" {
		return at
	}
	return time.Now().UTC().Format(timeLayout)
}
