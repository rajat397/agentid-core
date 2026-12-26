package agentid

// Verdict is the structured P11 §P11.3 verdict rendered from a
// ValidationResult: decision enum (allow | deny | approval_required —
// indeterminate is an evaluation result rendered as deny/approval_required,
// never persisted as its own decision), catalog reason code, obligations,
// evidence reference, and generated explanation.
type Verdict struct {
	Decision    string      `json:"decision"`
	ReasonCode  ReasonCode  `json:"reason_code"`
	Obligations []any       `json:"obligations"`
	Evidence    EvidenceRef `json:"evidence"`
	Explanation string      `json:"explanation"`
}

// EvidenceRef binds a verdict to the exact policy, chain head, and
// evaluated predicate results that produced it.
type EvidenceRef struct {
	PolicyDigest           string `json:"policy_digest"`
	ChainHead              string `json:"chain_head"`
	PredicateResultsDigest string `json:"predicate_results_digest"`
}

// verdictFromResult renders the structured verdict. policyDigest and
// chainHead are supplied by the caller (config digest / leaf digest).
func verdictFromResult(result ValidationResult, policyDigest, chainHead string) Verdict {
	decision := "deny"
	switch {
	case result.Outcome == "valid":
		decision = "allow"
	case result.ReasonCode == ReasonApprovalRequired:
		decision = "approval_required"
	}
	predDigest := ""
	if data, err := CanonicalJSON(result.ConstraintsEvaluated); err == nil {
		predDigest = DigestSHA256(data)
	}
	obligations := result.Obligations
	if obligations == nil {
		obligations = []any{}
	}
	return Verdict{
		Decision:    decision,
		ReasonCode:  result.ReasonCode,
		Obligations: obligations,
		Evidence: EvidenceRef{
			PolicyDigest:           policyDigest,
			ChainHead:              chainHead,
			PredicateResultsDigest: predDigest,
		},
		Explanation: result.Explanation,
	}
}

// chainHeadDigest content-addresses the leaf delegation (empty chain -> "").
func chainHeadDigest(chain []Delegation) string {
	if len(chain) == 0 {
		return ""
	}
	data, err := CanonicalJSON(chain[len(chain)-1].ToMap())
	if err != nil {
		return ""
	}
	return DigestSHA256(data)
}

// ToMap renders the verdict for receipt decision maps.
func (v Verdict) ToMap() map[string]any {
	return map[string]any{
		"decision":    v.Decision,
		"reason_code": string(v.ReasonCode),
		"obligations": v.Obligations,
		"evidence": map[string]any{
			"policy_digest":            v.Evidence.PolicyDigest,
			"chain_head":               v.Evidence.ChainHead,
			"predicate_results_digest": v.Evidence.PredicateResultsDigest,
		},
		"explanation": v.Explanation,
	}
}
