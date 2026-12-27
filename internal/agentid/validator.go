package agentid

import (
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

const timeLayout = "2006-01-02T15:04:05Z"

// parseRFC3339UTC reads one declared instant: RFC 3339 with an explicit zone,
// an offset and fractional seconds included, normalized to UTC. A naive
// timestamp has no instant and is refused. It is the one time parser for
// receipt and evaluation times (P3-R04), so every consumer agrees on what a
// time is.
func parseRFC3339UTC(text string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, fmt.Errorf("not an RFC 3339 timestamp: %q", text)
	}
	return parsed.UTC(), nil
}

// ValidationOptions carries optional evidence into validation.
type ValidationOptions struct {
	SkipReplayConsume      bool
	RequireTrustedApprover bool
	TrustedApproverKeys    map[string]string
	ApproverRoles          map[string]string
	MandateHead            string
	ConfigDigest           string
	// AllowLegacyAmountApproval permits the pre-envelope amount-only approval
	// fallback (frozen legacy vectors/demo only; off by default, P7-R02).
	AllowLegacyAmountApproval bool
	ReservedKeyAttempts       []string
	// P6 attestation gate configuration.
	Production               bool
	TrustDomainAllowlist     []string
	MaxAttestationAgeSeconds int
	RequireAttestation       bool
	AttestationReplay        func(digest, nonce, delegationID string, expiresAt time.Time, commit bool) error
	AttestorKeys             map[string]string
	// Consumption, when set, is the unified replay-key claim store
	// (P12 §P12.3); nil falls back to Ledger.ConsumeApproval.
	Consumption  ConsumptionStore
	Ledger       *Ledger
	Approval     map[string]any
	At           string
	Revoked      map[string]bool
	PublicKeys   map[string]string
	StatusLookup func(uri string, idx int) (int, error)
}

// errAttestationReplay is returned when an attestation is replayed under a
// different delegation/session (P6-R05, WA-E004).
var errAttestationReplay = fmt.Errorf("WA-E004: attestation replayed under a different session")

// Validate is the deterministic validator split from RP policy evaluation.
// Reserved-key attempts are added to the obligations of EVERY result (valid,
// invalid or indeterminate), so a denied call still records the attempt.
func Validate(chain []Delegation, action map[string]any, profile Profile,
	publicPEM []byte, opts ValidationOptions) ValidationResult {
	result := validateInner(chain, action, profile, publicPEM, opts)
	// P11 §P11.3: unknown obligation kinds are indeterminate => deny.
	for _, raw := range result.Obligations {
		if kind := stringField(AsMap(raw), "type"); !registeredObligationKind(kind) {
			result.Outcome = "indeterminate"
			result.Reason = "unknown obligation kind " + kind
			break
		}
	}
	result.ReasonCode = deriveReasonCode(result)
	result.Explanation = explainDecision(result, result.ReasonCode)
	attempts := reservedKeyAttempts(action, opts.ReservedKeyAttempts, chain, opts)
	if len(attempts) > 0 && !hasReservedKeyObligation(result.Obligations) {
		result.Obligations = CanonicalObligations(append(append([]any{}, result.Obligations...),
			reservedKeyObligation(attempts)))
	}
	result.Verdict = verdictFromResult(result, opts.ConfigDigest, chainHeadDigest(chain))
	return result
}

// reservedKeyAttempts reports agent-supplied authority-field attempts.
// The gate stamps operator fields (actor/delegation/policy) legitimately,
// so the Validate-side scan flags only values the caller could not have
// been entitled to set: never-stamped identity keys (principal/approver/
// caps/resource always), and mismatched actor/delegation/policy_digest
// versus the session/operator values. The gate additionally scans raw
// agent arguments against the full list (opts.ReservedKeyAttempts).
func reservedKeyAttempts(action map[string]any, extra []string, chain []Delegation, opts ValidationOptions) []string {
	seen := map[string]bool{}
	attempts := []string{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			attempts = append(attempts, k)
		}
	}
	for _, k := range extra {
		add(k)
	}
	for _, key := range []string{"principal", "approver", "caps", "resource"} {
		if _, present := action[key]; present {
			add(key)
		}
	}
	if len(chain) > 0 {
		leaf := chain[len(chain)-1]
		if id := stringField(leaf.Actor, "id"); id != "" {
			if v, present := action["actor"]; present && actorIDValue(v) != id {
				add("actor")
			}
		}
		if leaf.ID != "" {
			if v, present := action["delegation_id"]; present && stringValue(v) != leaf.ID {
				add("delegation_id")
			}
		}
	}
	if v, present := action["policy_digest"]; present {
		if opts.ConfigDigest == "" || stringValue(v) != opts.ConfigDigest {
			add("policy_digest")
		}
	}
	sort.Strings(attempts)
	return attempts
}

func hasReservedKeyObligation(obligations []any) bool {
	for _, raw := range obligations {
		if stringField(AsMap(raw), "type") == "reserved_key_ignored" {
			return true
		}
	}
	return false
}

func validateInner(chain []Delegation, action map[string]any, profile Profile,
	publicPEM []byte, opts ValidationOptions) ValidationResult {
	if err := NormalizeSensitivity(action); err != nil {
		return ValidationResult{Outcome: "invalid", Reason: err.Error()}
	}
	now := time.Now().UTC()
	if opts.At != "" {
		parsed, err := parseRFC3339UTC(opts.At)
		if err != nil {
			// A declared evaluation time that is no instant must not
			// silently fall back to the host clock.
			return ValidationResult{Outcome: "invalid", Reason: "invalid evaluation time: " + err.Error()}
		}
		now = parsed
	}
	nowISO := now.Format(timeLayout)
	fail := func(reason string) ValidationResult {
		return ValidationResult{Outcome: "invalid", Reason: reason}
	}

	if len(chain) == 0 {
		return fail("empty delegation chain")
	}
	if chain[len(chain)-1].Draft {
		return fail("delegation is a draft; human review required")
	}
	// Depth is bounded twice (P2-R08): by the presented length and by each
	// hop's claimed depth, so a short chain cannot smuggle a deep hop.
	if len(chain) > profile.MaxChainLength {
		return fail(fmt.Sprintf("%s: chain depth %d exceeds profile max_chain_length %d",
			ChainErrDepth, len(chain), profile.MaxChainLength))
	}
	for i, hop := range chain {
		if hop.ChainDepth > profile.MaxChainLength {
			return fail(fmt.Sprintf("%s: hop %d chain depth %d exceeds profile max_chain_length %d",
				ChainErrDepth, i+1, hop.ChainDepth, profile.MaxChainLength))
		}
	}
	// The parent graph must be a chain with no cycle (P2-R08). This is checked
	// before signatures because it is structural and cheap; the walk in
	// chainGraphProblems always terminates, even on malformed input.
	if problems := chainGraphProblems(chain); len(problems) > 0 {
		return fail(strings.Join(problems, "; "))
	}

	// 1. Signatures — hop 1 uses the caller's root key, later hops the key
	// pinned in their parent's signed body (offline chain of custody).
	versionDrift := []any{}
	for i, delegation := range chain {
		alg := delegation.Signature.Alg
		if !profile.AllowsAlgorithm(alg) {
			return fail(fmt.Sprintf("signature algorithm '%s' not in profile allowlist", alg))
		}
		keyPEM := publicPEM
		if i == 0 {
			if opts.PublicKeys != nil {
				if published, ok := opts.PublicKeys[delegation.Signature.Kid]; ok {
					keyPEM = []byte(published)
				}
			}
		} else {
			parent := chain[i-1]
			pinned := stringField(parent.Actor, "verification_key")
			if pinned == "" {
				if delegation.Issuer != nil {
					return fail(fmt.Sprintf("chain hop %d has an issuer but no parent key pin", i+1))
				}
				keyPEM = publicPEM
			} else {
				if delegation.Issuer == nil ||
					stringField(delegation.Issuer, "id") != stringField(parent.Actor, "id") {
					return fail(fmt.Sprintf("chain hop %d issuer does not match parent actor", i+1))
				}
				if stringField(delegation.Issuer, "kid") != KeyFingerprint([]byte(pinned)) {
					return fail(fmt.Sprintf(
						"chain hop %d issuer key id does not match parent pin", i+1))
				}
				keyPEM = []byte(pinned)
			}
		}
		key, err := ParsePublicPEM(keyPEM)
		if err != nil || !Verify(key, delegation.UnsignedBody(), delegation.Signature.Value) {
			return fail(fmt.Sprintf("invalid signature at chain hop %d", i+1))
		}
		if len(delegation.Signatures) > 0 {
			keys := opts.PublicKeys
			if len(keys) == 0 {
				keys = delegation.SignerKeys
			}
			for j, signature := range delegation.Signatures {
				material, ok := keys[signature.Kid]
				if ok && !VerifySignature(signature.Alg, material,
					delegation.UnsignedBody(), signature.Value) {
					return fail(fmt.Sprintf(
						"invalid additional signature[%d] at chain hop %d", j, i+1))
				}
			}
		}
	}

	// 2. Per-hop liveness (P2-R06): a revoked or expired intermediate hop
	// invalidates the whole descendant chain, so time and status are checked
	// on every hop, not only the leaf. Status that cannot be resolved denies.
	evaluated := []any{}
	statusObligations := []any{}
	// statusUnavailableRead records the LC-E001 read-policy path (P4-R09): a
	// pure read proceeds when status cannot be proven, under the exact grant
	// the permission check below still requires. Revoked is never routed here.
	statusUnavailableRead := func(hopNum int, cause string) {
		evaluated = append(evaluated, map[string]any{
			"constraint": "status", "hop": hopNum, "unavailable": true,
			"read_policy": true, "cause": cause, "satisfied": true,
		})
		statusObligations = append(statusObligations, map[string]any{
			"type": "status_unavailable_read", "hop": hopNum,
			"status": "proceeded_under_read_policy", "cause": cause,
		})
	}
	for i, hop := range chain {
		expiry, err := time.Parse(timeLayout, hop.ExpiresAt)
		if err != nil || expiry.Before(now) {
			return fail(fmt.Sprintf("%s: delegation expired at chain hop %d", ChainErrExpired, i+1))
		}
		if opts.Revoked[hop.ID] {
			return fail(fmt.Sprintf("%s: delegation at chain hop %d has been revoked", ChainErrRevoked, i+1))
		}
		if hop.StatusList == nil {
			continue
		}
		uri, idx, refErr := statusRefFromDelegation(hop)
		if refErr != nil {
			return fail(fmt.Sprintf("%s: chain hop %d status reference invalid: %v",
				ChainErrStatusUnavailable, i+1, refErr))
		}
		if opts.StatusLookup == nil {
			if isStatusExemptRead(action) {
				statusUnavailableRead(i+1, "no status lookup configured")
				continue
			}
			return fail(fmt.Sprintf("%s: no status lookup configured for chain hop %d (fail closed)",
				ChainErrStatusUnavailable, i+1))
		}
		status, err := opts.StatusLookup(uri, idx)
		if err != nil {
			if isStatusExemptRead(action) {
				statusUnavailableRead(i+1, err.Error())
				continue
			}
			return fail(fmt.Sprintf("%s: status unavailable for chain hop %d: %v",
				ChainErrStatusUnavailable, i+1, err))
		}
		if status != StatusValid {
			name := map[int]string{StatusRevoked: "revoked", StatusSuspended: "suspended"}[status]
			if name == "" {
				name = "unknown"
			}
			return fail(fmt.Sprintf("%s: delegation %s at chain hop %d (status 0x%02x)",
				ChainErrRevoked, name, i+1, status))
		}
		evaluated = append(evaluated, map[string]any{
			"constraint": "status", "hop": i + 1, "uri": uri,
			"idx": idx, "value": status, "satisfied": true,
		})
	}

	// 3. Pairwise attenuation across adjacent hops (P2-R01, P2-R09).
	for i := 0; i+1 < len(chain); i++ {
		parent, child := chain[i], chain[i+1]
		parentVersion := versionFromMap(parent.Actor["version"])
		childVersion := versionFromMap(child.Actor["version"])
		if !versionEqual(parentVersion, childVersion) {
			from, to := map[string]any{}, map[string]any{}
			if parentVersion != nil {
				from = parentVersion.toMap()
			}
			if childVersion != nil {
				to = childVersion.toMap()
			}
			versionDrift = append(versionDrift, map[string]any{
				"type": "agent_version_drift", "from": from, "to": to,
				"status": "noted",
			})
		}
		parentView, err := ParseConstraints(parent.Constraints)
		if err != nil {
			return attenuationValidationResult(err)
		}
		childView, err := ParseConstraints(child.Constraints)
		if err != nil {
			return attenuationValidationResult(err)
		}
		parentView.ExpiresAt = parent.ExpiresAt
		childView.ExpiresAt = child.ExpiresAt
		if _, err := Attenuate(parentView, childView); err != nil {
			return attenuationValidationResult(err)
		}
	}
	if len(versionDrift) > 0 {
		return ValidationResult{
			Outcome: "invalid", Reason: "agent version drift requires re-issuance",
			Obligations: CanonicalObligations(versionDrift),
		}
	}

	// 4. Attestation (P6): every attested hop is verified at decision time.
	// Payload attestation is stripped earlier and never consulted.
	leaf := chain[len(chain)-1]
	if (opts.RequireAttestation || opts.Production) && leaf.Attestation == nil {
		return fail("WA-E001: attestation required but none is bound to the delegation")
	}
	if opts.Production && len(opts.TrustDomainAllowlist) == 0 {
		return fail("WA-E003: production requires a non-empty trust domain allowlist")
	}
	for _, hop := range chain {
		att := hop.Attestation
		if att == nil {
			continue
		}
		if opts.Production {
			if att.IsDev() {
				return fail("WA-E005: production refuses dev attestation")
			}
			if !att.ProductionMethod() {
				return fail(fmt.Sprintf("WA-E001: production attestation method %q is not an allowlisted production attestor", att.Method))
			}
		}
		if att.CredentialDigest == "" {
			return fail("WA-E001: attestation missing credential digest")
		}
		if att.Method == "sw-attest" {
			if err := verifySoftwareAttestation(att, opts.AttestorKeys); err != nil {
				return fail(err.Error())
			}
		}
		if strings.TrimSpace(att.TrustDomain) == "" {
			return fail("WA-E003: attestation missing trust domain")
		}
		if stringField(hop.Actor, "spiffe_id") != att.SPIFFEID {
			return fail("attestation does not bind the actor identity")
		}
		validUntil, err := time.Parse(timeLayout, att.ValidUntil)
		if err != nil || validUntil.Before(now) {
			return fail("WA-E002: attestation expired")
		}
		if opts.MaxAttestationAgeSeconds < 0 {
			return fail("WA-E002: max attestation age is misconfigured (negative)")
		}
		if att.VerifiedAt == "" && opts.MaxAttestationAgeSeconds > 0 {
			return fail("WA-E002: attestation missing verified_at for max-age enforcement")
		}
		if att.VerifiedAt != "" {
			verifiedAt, verr := time.Parse(timeLayout, att.VerifiedAt)
			if verr != nil {
				return fail("WA-E002: attestation verified_at is invalid")
			}
			skew := time.Duration(profile.MaxClockSkew) * time.Second
			if verifiedAt.After(now.Add(skew)) {
				return fail("WA-E002: attestation verified_at is in the future")
			}
			if opts.MaxAttestationAgeSeconds > 0 &&
				now.Sub(verifiedAt) > time.Duration(opts.MaxAttestationAgeSeconds)*time.Second {
				return fail("WA-E002: attestation stale beyond max age")
			}
		}
		if len(opts.TrustDomainAllowlist) > 0 {
			allowed := false
			for _, domain := range opts.TrustDomainAllowlist {
				if domain == att.TrustDomain {
					allowed = true
					break
				}
			}
			if !allowed {
				return fail(fmt.Sprintf("WA-E003: trust domain %q is not allowlisted", att.TrustDomain))
			}
		}
		actorKey := stringField(hop.Actor, "verification_key")
		if actorKey == "" {
			return fail("WA-E001: attested hop has no actor verification_key to bind")
		}
		if !attest.CredentialDigestMatches([]byte(actorKey), att.CredentialDigest) {
			return fail("attestation credential digest mismatch")
		}
	}
	permissions, atoms, err := Normalize(leaf.Constraints)
	if err != nil {
		return fail("malformed constraints: " + err.Error())
	}
	want := Permission{Action: stringField(action, "action"), System: stringField(action, "system")}
	permitted := false
	for _, permission := range permissions {
		if permission == want {
			permitted = true
			break
		}
	}
	// The permission match is one element of the combined predicate set
	// (P3-R02): an exact grant match is True, a non-match is False.
	permissionResult := evalFalse("action/system not permitted by delegation")
	if permitted {
		permissionResult = evalTrue()
	}
	evaluated = append(evaluated, map[string]any{
		"constraint": "permission", "pair": []any{want.Action, want.System},
		"satisfied": permitted,
	})
	if permissionResult.Outcome == EvalFalse {
		return ValidationResult{Outcome: "invalid", Reason: permissionResult.Reason,
			ConstraintsEvaluated: evaluated}
	}
	results := []EvalResult{permissionResult}
	for _, atom := range atoms {
		if !profile.AllowsPredicate(atom.Type) {
			return ValidationResult{Outcome: "invalid",
				Reason:               fmt.Sprintf("predicate '%s' not in profile %s", atom.Type, profile.URI),
				ConstraintsEvaluated: evaluated}
		}
	}

	if implied := ImpliedActsForKey(action); implied != "" {
		return fail(fmt.Sprintf("ID-E006: implied acts-for key %q is not authority; use a signed delegation link", implied))
	}
	envelope, err := BuildEnvelope(action)
	if err != nil {
		return fail(err.Error())
	}
	obligations := append([]any{}, statusObligations...)
	pinnedAudience := stringField(leaf.Constraints, "aud")
	actionAudience := stringValue(envelope.Attributes["aud"])
	if pinnedAudience != "" && actionAudience != pinnedAudience {
		return ValidationResult{Outcome: "invalid",
			Reason: "aud pinning: action audience " + actionAudience +
				" differs from grant audience " + pinnedAudience,
			ConstraintsEvaluated: evaluated}
	}
	if pinnedAudience != "" {
		evaluated = append(evaluated, map[string]any{
			"constraint": "aud", "aud": pinnedAudience, "satisfied": true,
		})
	}
	spendAudience := pinnedAudience
	if spendAudience == "" {
		spendAudience = actionAudience
	}
	ceiling := stringField(leaf.Constraints, "stage")
	if ceiling != "" || len(profile.StageAllowlist) > 0 {
		if !StageIsValid(envelope.Stage) {
			return ValidationResult{
				Outcome: "invalid", Reason: "action stage is missing or unknown",
				ConstraintsEvaluated: evaluated,
			}
		}
		if ceiling != "" && !StageWithin(ceiling, envelope.Stage) {
			return ValidationResult{
				Outcome:              "invalid",
				Reason:               "action stage " + envelope.Stage + " exceeds delegation ceiling " + ceiling,
				ConstraintsEvaluated: evaluated,
			}
		}
		if len(profile.StageAllowlist) > 0 {
			allowed := false
			for _, stage := range profile.StageAllowlist {
				if stage == envelope.Stage {
					allowed = true
					break
				}
			}
			if !allowed {
				return ValidationResult{
					Outcome:              "invalid",
					Reason:               "action stage " + envelope.Stage + " not in profile allowlist",
					ConstraintsEvaluated: evaluated,
				}
			}
		}
		evaluated = append(evaluated, map[string]any{
			"constraint": "stage", "stage": envelope.Stage, "ceiling": ceiling,
			"satisfied": true,
		})
	}
	if profile.RequireTrustedProvenance {
		provenance := ""
		if len(envelope.Provenance) > 0 {
			provenance = envelope.Provenance[0]
		}
		if provenance != ProvenanceTrusted {
			ok, why := checkUntrustedApproval(opts.Approval, leaf, action, now,
				profile.RequireSignedApprovals, opts.MandateHead)
			if ok && opts.RequireTrustedApprover {
				ok, why = checkTrustedApprover(opts.Approval, leaf, opts.TrustedApproverKeys)
			}
			evaluated = append(evaluated, map[string]any{
				"constraint": "provenance", "path": "/attributes/provenance",
				"observed": provenance, "satisfied": ok,
			})
			if !ok {
				if opts.Approval == nil {
					return ValidationResult{
						Outcome: "indeterminate",
						Reason:  "action derived from untrusted provenance; no acknowledgement supplied",
						Obligations: []any{map[string]any{
							"type": "cosign_untrusted", "observed": provenance,
							"status": "required",
						}},
						ConstraintsEvaluated: evaluated,
					}
				}
				return ValidationResult{
					Outcome:              "invalid",
					Reason:               "untrusted provenance acknowledgement failed: " + why,
					ConstraintsEvaluated: evaluated,
				}
			}
			obligations = append(obligations, map[string]any{
				"type": "cosign_untrusted", "observed": provenance,
				"status": "discharged", "approval_id": stringField(opts.Approval, "id"),
			})
		}
	}
	view := map[string]any{
		"action":     envelope.Action,
		"system":     envelope.System,
		"resource":   envelope.Resource,
		"attributes": envelope.Attributes,
		"nonce":      envelope.Nonce,
		"time":       nowISO,
	}
	// The typed evaluator consumes the declared policy: the profile's clock
	// skew for time ordering (P3-R04), the predicate's window convention
	// (P3-R09).
	evalPolicy := EvalPolicy{MaxClockSkew: time.Duration(profile.MaxClockSkew) * time.Second}
	typeProfile, err := TypeProfileFromMap(profile.TypeProfile)
	if err != nil {
		return ValidationResult{Outcome: "invalid", Reason: "type profile invalid: " + err.Error(),
			ConstraintsEvaluated: evaluated}
	}
	// denyLocal records and returns a predicate whose local typed evaluation
	// is Indeterminate for a reason no ledger or approval can settle (a
	// string where a number is declared, a unit mismatch, a missing
	// attribute ...).
	denyLocal := func(path string, kind string, local EvalResult) ValidationResult {
		evaluated = append(evaluated, map[string]any{
			"constraint": kind, "path": path, "satisfied": false, "reason": local.Reason,
		})
		return ValidationResult{Outcome: "indeterminate", Reason: local.Reason,
			ConstraintsEvaluated: evaluated}
	}
	for _, atom := range atoms {
		if len(atom.Actions) > 0 && !slices.Contains(atom.Actions, envelope.Action) {
			evaluated = append(evaluated, map[string]any{
				"constraint": atom.Type, "path": atom.Path,
				"satisfied": true, "scoped_out": envelope.Action,
			})
			results = append(results, evalTrue())
			continue
		}
		// Money synthesis (P3-R01, founder decision 2): when the envelope
		// amount is tagged minor-unit money, a legacy dimensionless bound on
		// the amount path is major units of the envelope currency and is
		// converted to minor units for evaluation - exactly, or the atom is
		// Indeterminate. Explicitly unit-tagged bounds are left as authored.
		evalAtom := atom
		if converted, convErr := moneyAdjustedAtom(atom, view); convErr != nil {
			return denyLocal(atom.Path, atom.Type, evalIndeterminate(convErr.Error()))
		} else {
			evalAtom = converted
		}
		// A configured type profile is an application declaration; without
		// one the typed evaluator owns type checking (it never coerces).
		observedValue, resolveErr := Resolve(view, atom.Path)
		if typeProfile != nil && resolveErr == nil {
			if typeErr := typeProfile.Validate(atom.Path, observedValue, atom.Type); typeErr != nil {
				return ValidationResult{Outcome: "invalid", Reason: typeErr.Error(),
					ConstraintsEvaluated: evaluated}
			}
		}
		switch atom.Type {
		case "sum_max":
			// The local typed check runs first and keeps malformed values
			// (a string amount, a unit mismatch) from reaching the ledger as
			// if they were numbers. A well-formed under-cap value is
			// Indeterminate with the budget code: the ledger decides it.
			local, _ := EvaluateAtomWithPolicy(evalAtom, view, evalPolicy)
			if local.Outcome == EvalIndeterminate && local.Code != EvalCodeBudgetRequired {
				return denyLocal(atom.Path, atom.Type, local)
			}
			observed, err := atomAmountMajor(view, atom.Path)
			if err != nil {
				return ValidationResult{Outcome: "invalid", Reason: "attribute " + atom.Path + " is missing",
					ConstraintsEvaluated: evaluated}
			}
			cap, err := atomBoundMajor(atom, evalAtom)
			if err != nil {
				return fail("malformed sum_max cap")
			}
			key := atom.Key
			if key == "" {
				key = stringField(action, "budget_key")
			}
			if key == "" {
				key = "budget"
			}
			periodStart := stringField(action, "period_start")
			if periodStart == "" {
				periodStart = "1970-01-01T00:00:00Z"
			}
			if atom.PeriodSeconds > 0 {
				periodStart = now.Add(-time.Duration(atom.PeriodSeconds) * time.Second).Format(timeLayout)
			}
			var currency *string
			if atom.Path == "/attributes/amount" {
				value := stringValue(envelope.Attributes["currency"])
				if value == "" {
					value = "USD"
				}
				currency = &value
			}
			spentString := "0.00"
			if opts.Ledger != nil {
				spentString, err = opts.Ledger.TotalFor(
					atom.Path, key, periodStart, currency, spendAudience)
				if err != nil {
					return fail("ledger sum failed: " + err.Error())
				}
			}
			spent, _ := toDecimal(spentString)
			remaining := new(big.Rat).Sub(cap, spent)
			satisfied := observed.Cmp(remaining) <= 0
			evaluated = append(evaluated, map[string]any{
				"constraint": "sum_max", "path": atom.Path, "budget": key,
				"cap": atom.Max, "spent": spentString, "satisfied": satisfied,
			})
			if !satisfied {
				total := new(big.Rat).Add(spent, observed)
				return ValidationResult{Outcome: "invalid",
					Reason: fmt.Sprintf("%s: budget exhausted: %s exceeds cap %s for %s",
						ChainErrBudget, total.FloatString(2), cap.FloatString(2), key),
					ConstraintsEvaluated: evaluated}
			}
			results = append(results, evalTrue())
			continue

		case "cosign_above":
			// As with sum_max: a malformed value denies before the approval
			// path; a well-formed above-threshold value is Indeterminate with
			// the approval code, which the approval evidence settles.
			local, _ := EvaluateAtomWithPolicy(evalAtom, view, evalPolicy)
			if local.Outcome == EvalIndeterminate && local.Code != EvalCodeApprovalRequired {
				return denyLocal(atom.Path, atom.Type, local)
			}
			observed, err := atomAmountMajor(view, atom.Path)
			if err != nil {
				return ValidationResult{Outcome: "invalid", Reason: "attribute " + atom.Path + " is missing",
					ConstraintsEvaluated: evaluated}
			}
			threshold, err := atomBoundMajor(atom, evalAtom)
			if err != nil {
				return fail("malformed cosign threshold")
			}
			needed := observed.Cmp(threshold) > 0
			evaluated = append(evaluated, map[string]any{
				"constraint": "cosign_above", "path": atom.Path, "bound": atom.Value,
				"observed": observed.FloatString(2), "satisfied": !needed,
			})
			if !needed {
				results = append(results, evalTrue())
				continue
			}
			legacyArg := ""
			if opts.AllowLegacyAmountApproval {
				legacyArg = "allow-legacy-amount"
			}
			ok, why := checkApproval(opts.Approval, leaf, action, atom, observed, now,
				profile.RequireSignedApprovals, opts.MandateHead, legacyArg)
			if ok && atom.ApproverRole != "" {
				ok, why = checkApproverRole(opts.Approval, atom.ApproverRole, opts.ApproverRoles)
			}
			if ok && opts.RequireTrustedApprover {
				ok, why = checkTrustedApprover(opts.Approval, leaf, opts.TrustedApproverKeys)
			}
			if ok && atom.Dual {
				ok, why = checkDualApproval(opts.Approval, leaf, atom.ApproverRole, opts)
			}
			approvalID := ""
			if opts.Approval != nil {
				approvalID = stringField(opts.Approval, "id")
			}
			evaluated = append(evaluated, map[string]any{
				"constraint": "approval", "approval_id": approvalID,
				"satisfied": ok, "reason": why,
			})
			if !ok {
				if opts.Approval == nil {
					return ValidationResult{Outcome: "indeterminate",
						Reason: fmt.Sprintf("%s %s exceeds approval threshold %s; no approval supplied",
							atom.Path, observed.FloatString(2), threshold.FloatString(2)),
						Obligations:          []any{cosignObligation(atom, observed, "required", approvalID)},
						ConstraintsEvaluated: evaluated}
				}
				return ValidationResult{Outcome: "invalid",
					Reason: fmt.Sprintf(
						"approval does not satisfy the cosign_above obligation (%s)", why),
					ConstraintsEvaluated: evaluated}
			}
			obligations = append(obligations, cosignObligation(atom, observed, "discharged", approvalID))
			results = append(results, evalTrue())
			continue

		case "require_approval":
			// R3 slice c discharge branch (mirrors cosign_above): the
			// projected non-amount rule always needs approval when
			// scoped in (action scope checked above, effect scope
			// here); approval evidence settles it, role/dual/trusted
			// checks included, and absence yields an obligation the
			// gate turns into an approver request.
			effect := stringField(action, "effect")
			if effect == "" {
				effect = stringField(envelope.Attributes, "effect")
			}
			if atom.Effect != "" && effect != "" && effect != atom.Effect {
				evaluated = append(evaluated, map[string]any{
					"constraint": "require_approval", "path": atom.Path,
					"satisfied": true, "scoped_out": effect,
				})
				results = append(results, evalTrue())
				continue
			}
			observed := big.NewRat(0, 1)
			if amt, err := atomAmountMajor(view, atom.Path); err == nil && amt != nil {
				observed = amt
			}
			ok, why := checkApproval(opts.Approval, leaf, action, atom, observed, now,
				profile.RequireSignedApprovals, opts.MandateHead, "")
			if ok && atom.ApproverRole != "" {
				ok, why = checkApproverRole(opts.Approval, atom.ApproverRole, opts.ApproverRoles)
			}
			if ok && opts.RequireTrustedApprover {
				ok, why = checkTrustedApprover(opts.Approval, leaf, opts.TrustedApproverKeys)
			}
			if ok && atom.Dual {
				ok, why = checkDualApproval(opts.Approval, leaf, atom.ApproverRole, opts)
			}
			approvalID := ""
			if opts.Approval != nil {
				approvalID = stringField(opts.Approval, "id")
			}
			evaluated = append(evaluated, map[string]any{
				"constraint": "require_approval", "effect": atom.Effect,
				"approval_id": approvalID, "satisfied": ok, "reason": why,
			})
			if !ok {
				if opts.Approval == nil {
					return ValidationResult{Outcome: "indeterminate",
						Reason:               "approval is required for this action; no approval supplied",
						Obligations:          []any{requireApprovalObligation(atom, "required", approvalID)},
						ConstraintsEvaluated: evaluated}
				}
				return ValidationResult{Outcome: "invalid",
					Reason: fmt.Sprintf(
						"approval does not satisfy the require_approval obligation (%s)", why),
					ConstraintsEvaluated: evaluated}
			}
			obligations = append(obligations, requireApprovalObligation(atom, "discharged", approvalID))
			results = append(results, evalTrue())
			continue
		}

		// The normative typed evaluator decides the local kinds (P3-R01):
		// no coercion, no default-True branch, one outcome per input.
		result, observed := EvaluateAtomWithPolicy(evalAtom, view, evalPolicy)
		results = append(results, result)
		bound := any(atom.Value)
		if atom.Type == "in" {
			bound = atom.Values
		} else if atom.Type == "window" {
			bound = atom.Start
		}
		evaluated = append(evaluated, map[string]any{
			"constraint": atom.Type, "path": atom.Path, "bound": bound,
			"observed": observed, "satisfied": result.Outcome == EvalTrue,
		})
	}

	// P3-R02 deny-overrides: any False denies, else any Indeterminate denies,
	// else all True allows. The set always holds the permission match.
	if verdict := CombinePredicates(results...); verdict.Outcome != EvalTrue {
		outcome := "invalid"
		if verdict.Outcome == EvalIndeterminate {
			outcome = "indeterminate"
		}
		return ValidationResult{Outcome: outcome, Reason: verdict.Reason,
			ConstraintsEvaluated: evaluated}
	}

	// drift already hard-failed above; this append is no-op for drift and
	// covers residual non-drift obligations only.
	// S2-01: universal pre-execution consequential-action gate.
	// stage=side_effect requires a valid approval when required; fail-closed
	// `invalid` (not `indeterminate`); explicit opt-out honored.
	if profile.RequireApprovalForSideEffect && profile.AllowUnapprovedSideEffect {
		return fail("require_approval_for_side_effect and allow_unapproved_side_effect are mutually exclusive")
	}
	if profile.RequireApprovalForSideEffect &&
		stringField(action, "stage") == StageSideEffect && !profile.AllowUnapprovedSideEffect {
		// F2 replay: atomic single-use; reject already consumed; durable optional.
		rk := approvalReplayKey(opts.Approval)
		nk := approvalNonceKey(opts.Approval)
		if opts.Ledger != nil && ((rk != "" && opts.Ledger.IsApprovalUsed(rk)) || (nk != "" && opts.Ledger.IsApprovalUsed(nk))) {
			return fail("approval replay: already used")
		}
		ok, why := checkConsequentialApproval(opts.Approval, leaf, action, now, profile.RequireSignedApprovals || opts.RequireTrustedApprover, opts.MandateHead)
		if ok && opts.RequireTrustedApprover {
			ok, why = checkTrustedApprover(opts.Approval, leaf, opts.TrustedApproverKeys)
		}
		evaluated = append(evaluated, map[string]any{
			"constraint": "require_approval_for_side_effect", "satisfied": ok, "reason": why,
		})
		if !ok {
			return ValidationResult{Outcome: "invalid",
				Reason:               fmt.Sprintf("stage=side_effect requires approval (%s)", why),
				Obligations:          CanonicalObligations(append(obligations, versionDrift...)),
				ConstraintsEvaluated: evaluated}
		}
		// consume single-use replay key on successful consequential approval; atomic + optional durable; not exactly-once downstream
		if opts.Ledger != nil && !opts.SkipReplayConsume {
			rk := approvalReplayKey(opts.Approval)
			nk := approvalNonceKey(opts.Approval)
			if rk != "" && !consumeOnce(opts, rk) {
				return fail("approval replay: already used")
			}
			if nk != "" && !consumeOnce(opts, nk) {
				return fail("approval replay: nonce already used")
			}
		}
	}

	// drift already hard-failed above; this append is no-op for drift and
	// covers residual non-drift obligations only.
	obligations = append(obligations, versionDrift...)
	// P6-R05: check every attested hop read-only here; Act binds after the
	// combined decision is valid, so a denied (or policy-set-denied) call
	// never binds and multi-hop checks are atomic as a set.
	if opts.AttestationReplay != nil {
		seenInChain := map[string]string{}
		for _, hop := range chain {
			if hop.Attestation == nil {
				continue
			}
			attestationJSON, err := CanonicalJSON(hop.Attestation)
			if err != nil {
				return fail("WA-E001: attestation unverifiable")
			}
			validUntil, perr := time.Parse(timeLayout, hop.Attestation.ValidUntil)
			if perr != nil {
				return fail("WA-E002: attestation expired")
			}
			digest := DigestSHA256(attestationJSON)
			key := digest + "\x00" + hop.Attestation.Nonce
			if prior, dup := seenInChain[key]; dup && prior != hop.ID {
				return fail(errAttestationReplay.Error())
			}
			seenInChain[key] = hop.ID
			if err := opts.AttestationReplay(digest, hop.Attestation.Nonce, hop.ID, validUntil, false); err != nil {
				return fail(err.Error())
			}
		}
	}
	return ValidationResult{Outcome: "valid", Reason: "within constraints",
		Obligations: CanonicalObligations(obligations), ConstraintsEvaluated: evaluated}
}

func toDecimalValue(value any, err error) (*big.Rat, error) {
	if err != nil {
		return nil, err
	}
	return toDecimal(value)
}

// moneyUnitScale is the minor-per-major scale of a "<CCY>-minor" unit.
func moneyUnitScale(unit string) (*big.Rat, error) {
	currency, _ := strings.CutSuffix(unit, "-minor")
	decimals, err := unitDecimals(currency)
	if err != nil {
		return nil, err
	}
	return new(big.Rat).SetInt(pow10Big(decimals)), nil
}

// majorToMinorText converts one major-unit bound spelling to the canonical
// minor-unit integer spelling of currency, exactly or not at all (PR-E005).
func majorToMinorText(text, currency string) (string, error) {
	decimals, err := unitDecimals(currency)
	if err != nil {
		return "", err
	}
	amount, err := toDecimal(text)
	if err != nil {
		return "", fmt.Errorf("PR-E001 malformed bound %q: %v", text, err)
	}
	scaled := new(big.Rat).Mul(amount, new(big.Rat).SetInt(pow10Big(decimals)))
	if !scaled.IsInt() {
		return "", fmt.Errorf("PR-E005 bound %s is not a whole number of %s minor units", text, currency)
	}
	return scaled.Num().String(), nil
}

// moneyAdjustedAtom applies the envelope money synthesis to one atom: on the
// amount path with a synthesized tagged amount and a dimensionless bound, the
// bound is major units of the envelope currency and is rewritten to minor
// units with the money unit attached. Every other atom is returned as
// authored; the typed evaluator then decides match, mismatch or Indeterminate.
func moneyAdjustedAtom(atom Atom, view map[string]any) (Atom, error) {
	if atom.Path != "/attributes/amount" {
		return atom, nil
	}
	switch atom.Type {
	case "max", "min", "sum_max", "cosign_above":
	default:
		return atom, nil
	}
	if atom.Unit != "" {
		return atom, nil
	}
	observed, err := Resolve(view, atom.Path)
	if err != nil {
		return atom, nil
	}
	tagged, ok := observed.(map[string]any)
	if !ok {
		return atom, nil
	}
	value, err := AttributeValueOf(tagged)
	if err != nil || !isMoneyUnit(value.Unit) {
		return atom, nil
	}
	currency, _ := strings.CutSuffix(value.Unit, "-minor")
	boundText := atom.Value
	if atom.Type == "sum_max" {
		boundText = atom.Max
	}
	minorText, err := majorToMinorText(boundText, currency)
	if err != nil {
		return atom, err
	}
	atom.Unit = value.Unit
	if atom.Type == "sum_max" {
		atom.Max = minorText
	} else {
		atom.Value = minorText
	}
	return atom, nil
}

// atomBoundText is one atom's bound spelling (the cap for sum_max, the
// value for every other bound kind).
func atomBoundText(atom Atom) string {
	if atom.Type == "sum_max" {
		return atom.Max
	}
	return atom.Value
}

// atomBoundMajor resolves an atom's bound in major units: a money-unit bound
// (already minor, authored or money-adjusted) divides by the exact currency
// scale; a dimensionless bound is authored major units. The dedicated
// budget/approval paths, the ledger sums and approval amounts all speak
// major units, so every comparison stays in one scale.
func atomBoundMajor(atom, evalAtom Atom) (*big.Rat, error) {
	if isMoneyUnit(evalAtom.Unit) {
		bound, err := toDecimal(atomBoundText(evalAtom))
		if err != nil {
			return nil, err
		}
		scale, err := moneyUnitScale(evalAtom.Unit)
		if err != nil {
			return nil, err
		}
		return new(big.Rat).Quo(bound, scale), nil
	}
	return toDecimal(atomBoundText(atom))
}

// atomAmountMajor resolves the observed amount in major units: a synthesized
// tagged money amount divides by its exact currency scale; anything else
// reads through the exact decimal grammar as authored.
func atomAmountMajor(view map[string]any, path string) (*big.Rat, error) {
	raw, err := Resolve(view, path)
	if err != nil {
		return nil, err
	}
	return decimalOfObserved(raw)
}

// decimalOfObserved reads one observed attribute as an exact decimal: plain
// authored values through toDecimal, synthesized tagged money in minor units
// converted to major units by the exact currency scale. Receipt evidence
// written after money synthesis carries the tagged form; older receipts carry
// the plain form, and both sum identically.
func decimalOfObserved(raw any) (*big.Rat, error) {
	if tagged, ok := raw.(map[string]any); ok {
		if value, verr := AttributeValueOf(tagged); verr == nil && isMoneyUnit(value.Unit) {
			scale, serr := moneyUnitScale(value.Unit)
			if serr != nil {
				return nil, serr
			}
			return new(big.Rat).Quo(value.Num, scale), nil
		}
	}
	return toDecimal(raw)
}

// isStatusExemptRead reports whether an action qualifies as a pure read for
// the P4-R09 unavailable-status exception: stage read, a read effect when an
// effect is declared, and no spend (no nonzero amount, no budget key). A
// read-labelled spend never qualifies. The exact permission grant is still
// required later, which is the mandate's explicit read policy.
func isStatusExemptRead(action map[string]any) bool {
	if stringField(action, "stage") != StageRead {
		return false
	}
	if effect := stringField(action, "effect"); effect != "" && effect != "read" {
		return false
	}
	if stringField(action, "budget_key") != "" {
		return false
	}
	if raw, present := action["amount"]; present && raw != nil {
		amount, err := toDecimal(raw)
		if err != nil || amount.Sign() != 0 {
			return false
		}
	}
	return true
}

// checkApprovalExpiry enforces a parseable, unexpired TTL on every approval.
// Missing or malformed expiry fails closed: an approval that never expires
// is an indefinite grant, and an unparseable one cannot be bounded.
func checkApprovalExpiry(approval map[string]any, now time.Time) (bool, string) {
	expiry := stringField(approval, "expires_at")
	if expiry == "" {
		return false, "approval has no expiry"
	}
	parsed, err := time.Parse(timeLayout, expiry)
	if err != nil {
		return false, "approval expiry is not a valid timestamp"
	}
	if parsed.Before(now) {
		return false, "approval expired"
	}
	return true, ""
}

func checkApproval(approval map[string]any, leaf Delegation, action map[string]any,
	atom Atom, observed *big.Rat, now time.Time, requireSigned bool, mandateHead ...string) (bool, string) {
	allowLegacy := len(mandateHead) > 1 && mandateHead[1] == "allow-legacy-amount"
	if approval == nil {
		return false, "no approval supplied"
	}
	if err := VerifyApprovalSignature(approval); err != nil {
		if AsMap(approval["signature"]) != nil || requireSigned {
			return false, err.Error()
		}
	}
	if stringField(approval, "delegation_id") != leaf.ID {
		return false, "approval names a different delegation"
	}
	if stringField(approval, "action") != stringField(action, "action") {
		return false, "approval names a different action"
	}
	if stringField(approval, "approver") == "" {
		return false, "approval has no approver identity"
	}
	if ok, why := checkApprovalNotAgent(approval, leaf); !ok {
		return false, why
	}
	if stringField(approval, "nonce") == "" {
		return false, "approval has no nonce"
	}
	if len(mandateHead) > 0 && mandateHead[0] != "" {
		if mh := stringField(approval, "mandate_head"); mh == "" || mh != mandateHead[0] {
			return false, fmt.Sprintf("AP-E001: approval mandate_head %q does not match mandate %q", mh, mandateHead[0])
		}
	}
	if ok, reason := checkApprovalExpiry(approval, now); !ok {
		return false, reason
	}
	if digest := stringField(approval, "envelope_digest"); digest != "" {
		want, err := EnvelopeDigest(action)
		if err != nil || digest != want {
			return false, "EN-E005: approval digest does not bind this action envelope"
		}
		if schemaDigest := stringField(approval, "tool_schema_digest"); schemaDigest != "" &&
			schemaDigest != stringField(action, "tool_schema_digest") {
			return false, "tool schema drift after approval"
		}
		if manifestDigest := stringField(approval, "tool_manifest_digest"); manifestDigest != "" &&
			manifestDigest != stringField(action, "tool_manifest_digest") {
			return false, "tool manifest drift after approval"
		}
		return true, "envelope-bound approval"
	}
	// Legacy amount fallback is off unless explicitly allowed (P7-R02): an
	// approval without the exact envelope_digest binds nothing.
	if allowLegacy && atom.Path == "/attributes/amount" {
		value, err := toDecimal(approval["amount"])
		if err == nil && value.Cmp(observed) >= 0 {
			return true, "legacy amount approval"
		}
		return false, "approval amount is below the action"
	}
	return false, "approval does not bind an action envelope"
}

func checkUntrustedApproval(approval map[string]any, leaf Delegation,
	action map[string]any, now time.Time, requireSigned bool, mandateHead ...string) (bool, string) {
	if approval == nil {
		return false, "no approval supplied"
	}
	if err := VerifyApprovalSignature(approval); err != nil {
		if AsMap(approval["signature"]) != nil || requireSigned {
			return false, err.Error()
		}
	}
	if stringField(approval, "delegation_id") != leaf.ID ||
		stringField(approval, "action") != stringField(action, "action") {
		return false, "approval names a different delegation or action"
	}
	if stringField(approval, "approver") == "" || stringField(approval, "nonce") == "" {
		return false, "approval lacks approver or nonce"
	}
	if ok, why := checkApprovalNotAgent(approval, leaf); !ok {
		return false, why
	}
	if len(mandateHead) > 0 && mandateHead[0] != "" {
		if mh := stringField(approval, "mandate_head"); mh == "" || mh != mandateHead[0] {
			return false, fmt.Sprintf("AP-E001: approval mandate_head %q does not match mandate %q", mh, mandateHead[0])
		}
	}
	if approval["acknowledges_untrusted"] != true {
		return false, "approval does not acknowledge untrusted provenance"
	}
	digest := stringField(approval, "envelope_digest")
	if digest == "" {
		return false, "approval does not bind the action envelope"
	}
	want, err := EnvelopeDigest(action)
	if err != nil || digest != want {
		return false, "EN-E005: approval digest does not bind this action envelope"
	}
	if schemaDigest := stringField(approval, "tool_schema_digest"); schemaDigest != "" &&
		schemaDigest != stringField(action, "tool_schema_digest") {
		return false, "tool schema drift after approval"
	}
	if manifestDigest := stringField(approval, "tool_manifest_digest"); manifestDigest != "" &&
		manifestDigest != stringField(action, "tool_manifest_digest") {
		return false, "tool manifest drift after approval"
	}
	if ok, reason := checkApprovalExpiry(approval, now); !ok {
		return false, reason
	}
	return true, "envelope-bound acknowledgement"
}

// checkConsequentialApproval (S2-01): sound binding for non-amount
// consequential actions. No synthetic atom; no legacy amount fallback;
// requires envelope_digest matching EnvelopeDigest(action) + stage=side_effect.
func checkConsequentialApproval(approval map[string]any, leaf Delegation, action map[string]any,
	now time.Time, requireSigned bool, mandateHead ...string) (bool, string) {
	if approval == nil {
		return false, "no approval supplied"
	}
	provided := stringField(approval, "envelope_digest")
	if provided == "" {
		return false, "approval is missing envelope_digest"
	}
	expected, err := EnvelopeDigest(action)
	if err != nil {
		return false, "cannot recompute envelope_digest"
	}
	if provided != expected {
		return false, "EN-E005: approval envelope_digest does not match action"
	}
	if stringField(action, "stage") != StageSideEffect {
		return false, "stage is not side_effect"
	}
	// Reuse all other approval checks; legacy amount fallback cannot trigger
	// because envelope_digest is non-empty; no fabricated atom.
	return checkApproval(approval, leaf, action, Atom{},
		new(big.Rat).SetInt64(0), now, requireSigned, mandateHead...)
}

// approvalReplayKey: stable single-use key from id + nonce.
func approvalReplayKey(approval map[string]any) string {
	if approval == nil {
		return ""
	}
	id := stringField(approval, "id")
	nonce := stringField(approval, "nonce")
	if id == "" && nonce == "" {
		return ""
	}
	return id + "|" + nonce
}

func approvalNonceKey(approval map[string]any) string {
	if approval == nil {
		return ""
	}
	nonce := stringField(approval, "nonce")
	if nonce == "" {
		return ""
	}
	return "nonce:" + nonce
}

// cosignObligation builds the cosign_above receipt obligation, carrying the
// mandate rule's approver_role/dual so the gate can create a faithful request.
// requireApprovalObligation is the obligation form of a projected
// non-amount approval rule (R3 slice c); the gate creates an approver
// request from its type/effect/role/dual fields.
func requireApprovalObligation(atom Atom, status, approvalID string) map[string]any {
	out := map[string]any{
		"type":   "require_approval",
		"path":   atom.Path,
		"status": status,
	}
	if atom.Effect != "" {
		out["effect"] = atom.Effect
	}
	if atom.ApproverRole != "" {
		out["approver_role"] = atom.ApproverRole
	}
	if atom.Dual {
		out["dual"] = true
	}
	if approvalID != "" {
		out["approval_id"] = approvalID
	}
	return out
}

func cosignObligation(atom Atom, observed *big.Rat, status, approvalID string) map[string]any {
	out := map[string]any{
		"type": "cosign_above", "path": atom.Path, "value": atom.Value,
		"observed": observed.FloatString(2), "status": status,
	}
	if atom.ApproverRole != "" {
		out["approver_role"] = atom.ApproverRole
	}
	if atom.Dual {
		out["dual"] = true
	}
	if approvalID != "" {
		out["approval_id"] = approvalID
	}
	return out
}

// checkDualApproval enforces P7-R06: at least two distinct approver subjects
// approve the SAME (envelope_digest, mandate_head, delegation, action,
// request) — every artifact is binding-checked against the primary, not
// merely signature-checked. Distinctness is by subject; distinct key
// material is also required unless both artifacts are server-transport
// assertions (OIDC/channel sources) with distinct authenticated subjects
// sharing the server reviewer key.
func checkDualApproval(approval map[string]any, leaf Delegation, requiredRole string, opts ValidationOptions) (bool, string) {
	artifacts := []map[string]any{approval}
	switch coList := approval["co_approvals"].(type) {
	case []map[string]any:
		artifacts = append(artifacts, coList...)
	case []any:
		for _, raw := range coList {
			if co := AsMap(raw); co != nil {
				artifacts = append(artifacts, co)
			}
		}
	}
	if len(artifacts) < 2 {
		return false, "AP-E005: dual control requires two distinct approvers"
	}
	if stringField(approval, "envelope_digest") == "" {
		return false, "AP-E005: dual control requires an envelope-bound approval"
	}
	subjects := map[string]bool{}
	fingerprints := map[string]bool{}
	assertionSources := map[string]bool{}
	for i, artifact := range artifacts {
		if err := VerifyApprovalSignature(artifact); err != nil {
			return false, err.Error()
		}
		// Binding: every artifact must authorize the same request/envelope.
		for _, field := range []string{"envelope_digest", "mandate_head", "delegation_id", "action", "approves_request_id", "nonce", "expires_at", "tool_schema_digest", "tool_manifest_digest"} {
			if stringField(artifact, field) != stringField(approval, field) {
				return false, fmt.Sprintf("AP-E005: co-approval %s does not match the primary approval", field)
			}
		}
		if ok, why := checkApprovalNotAgent(artifact, leaf); !ok {
			return false, why
		}
		subject := stringField(artifact, "approver")
		fp := approvalKeyFingerprint(artifact)
		if subject == "" || fp == "" {
			return false, "AP-E005: dual approval artifact lacks identity or key"
		}
		if subjects[subject] {
			return false, "AP-E005: dual control requires distinct approvers"
		}
		if fingerprints[fp] {
			// Shared server key is acceptable only when both artifacts carry
			// distinct authenticated assertion subjects (OIDC/channel).
			if i == 0 || !assertionSources["oidc"] && !assertionSources["channel"] {
				return false, "AP-E005: dual control requires distinct approver keys"
			}
			assertion := AsMap(artifact["approver_assertion"])
			source := stringField(assertion, "source")
			if source != "oidc" && source != "channel" {
				return false, "AP-E005: dual control requires distinct approver keys"
			}
		}
		subjects[subject] = true
		fingerprints[fp] = true
		if assertion := AsMap(artifact["approver_assertion"]); len(assertion) > 0 {
			assertionSources[stringField(assertion, "source")] = true
		}
		_ = i
		if requiredRole != "" {
			if ok, why := checkApproverRole(artifact, requiredRole, opts.ApproverRoles); !ok {
				return false, why
			}
		}
		if opts.RequireTrustedApprover {
			if ok, why := checkTrustedApprover(artifact, leaf, opts.TrustedApproverKeys); !ok {
				return false, why
			}
		}
	}
	return true, "dual control satisfied"
}

// checkApprovalNotAgent enforces the unconditional part of P5-R04: the
// approver identity is not the actor and the approval signing key is not the
// agent's verification key.
func checkApprovalNotAgent(approval map[string]any, leaf Delegation) (bool, string) {
	approver := stringField(approval, "approver")
	actorID := stringField(leaf.Actor, "id")
	if approver != "" && actorID != "" && approver == actorID {
		return false, "approval approver must not equal actor"
	}
	actorKey := stringField(leaf.Actor, "verification_key")
	if actorKey == "" {
		return true, ""
	}
	sig := AsMap(approval["signature"])
	keys := AsMap(approval["approver_keys"])
	material := stringValue(keys[stringField(sig, "kid")])
	if material == "" {
		material = stringValue(keys[approver])
	}
	if material != "" && SamePublicKey(material, actorKey) {
		return false, "approval key must not equal the agent key"
	}
	return true, ""
}

// reservedKeyObligation records stripped agent authority input as an ignored
// obligation in the signed receipt (P5-R02 / P10-R02, ID-E001 / EN-E002).
func reservedKeyObligation(keys []string) map[string]any {
	unique := map[string]bool{}
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if key != "" && !unique[key] {
			unique[key] = true
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return map[string]any{
		"type": "reserved_key_ignored", "code": "ID-E001", "spec_code": "EN-E002", "keys": out, "status": "ignored",
	}
}

// checkApproverRole enforces P5-R04: when the mandate approval rule names an
// approver_role, the approver must hold that role in the runtime registry and
// any role claim on the approval must match it.
func checkApproverRole(approval map[string]any, requiredRole string, approverRoles map[string]string) (bool, string) {
	if approval == nil {
		return false, "no approval supplied"
	}
	approver := stringField(approval, "approver")
	if approver == "" {
		return false, "approval has no approver identity"
	}
	if claimed := stringField(approval, "approver_role"); claimed != "" && claimed != requiredRole {
		return false, fmt.Sprintf("approval claims role %q but the mandate requires %q", claimed, requiredRole)
	}
	role, ok := approverRoles[approver]
	if !ok || role == "" {
		return false, fmt.Sprintf("approver %q has no registered role", approver)
	}
	if role != requiredRole {
		return false, fmt.Sprintf("approver %q holds role %q, required %q", approver, role, requiredRole)
	}
	return true, "approver holds required role"
}

// checkTrustedApprover (S2-06): external pinned trusted key registry +
// approver != actor; approval-embedded keys are not trust.
func checkTrustedApprover(approval map[string]any, leaf Delegation, trustedApproverKeys map[string]string) (bool, string) {
	if approval == nil {
		return false, "no approval supplied"
	}
	approver := stringField(approval, "approver")
	if approver == "" {
		return false, "approval has no approver identity"
	}
	actorID := stringField(leaf.Actor, "id")
	if actorID != "" && approver == actorID {
		return false, "approval approver must not equal actor"
	}
	trustedKey, ok := trustedApproverKeys[approver]
	if !ok || trustedKey == "" {
		return false, "approver key is not trusted"
	}
	actorKey := stringField(leaf.Actor, "verification_key")
	if actorKey != "" && SamePublicKey(trustedKey, actorKey) {
		return false, "approval key must not equal the agent key"
	}
	sig := AsMap(approval["signature"])
	kid := stringField(sig, "kid")
	keys := AsMap(approval["approver_keys"])
	if kid == "" || keys[kid] != trustedKey {
		return false, "approver key does not match trusted key"
	}
	return true, "trusted approver"
}

// checkChainStructureS2_20 verifies parent link + depth + attenuation for full
// chain. `Validate` has `AttenuationViolation` at issuance; this rechecks an
// already-issued chain.
func checkChainStructureS2_20(chain []Delegation) []string {
	problems := []string{}
	for i, d := range chain {
		if i == 0 {
			if d.ChainDepth != 1 {
				problems = append(problems, "root chain_depth not 1")
			}
			if d.ParentDelegationID != "" {
				problems = append(problems, "root has parent_delegation_id")
			}
			continue
		}
		prev := chain[i-1]
		if d.ParentDelegationID != prev.ID {
			problems = append(problems, fmt.Sprintf("hop %d parent_delegation_id mismatch", i))
		}
		if d.ChainDepth != i+1 {
			problems = append(problems, fmt.Sprintf("hop %d chain_depth mismatch", i))
		}
		if v := AttenuationViolation(d.Constraints, prev.Constraints); v != "" {
			problems = append(problems, v)
		}
	}
	return problems
}

// registeredObligationKinds is the obligation-kind registry (P11 §P11.3):
// kinds the gate/validator may attach to a verdict. Unknown kinds deny.
var registeredObligationKinds = map[string]bool{
	"cosign_above": true, "cosign_untrusted": true,
	"reserved_key_ignored": true, "status_unavailable_read": true,
	"agent_version_drift": true, "break_glass": true,
	"require_approval_for_side_effect": true,
	"require_approval":                 true,
}

func registeredObligationKind(kind string) bool { return registeredObligationKinds[kind] }
