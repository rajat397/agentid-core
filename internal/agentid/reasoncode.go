package agentid

import (
	"fmt"
	"strings"
)

// ReasonCode is the stable machine-readable verdict reason (P11-R07,
// versioned catalog). Every code needs a falsifier (TestP11ReasonCodeCatalogComplete).
type ReasonCode string

const (
	ReasonAllowed                 ReasonCode = "allowed"
	ReasonDeniedExplicit          ReasonCode = "denied_explicit"
	ReasonDeniedNoPermission      ReasonCode = "denied_no_matching_permission"
	ReasonDeniedStageCeiling      ReasonCode = "denied_stage_ceiling"
	ReasonDeniedProvenance        ReasonCode = "denied_provenance"
	ReasonDeniedExpired           ReasonCode = "denied_expired"
	ReasonDeniedRevoked           ReasonCode = "denied_revoked"
	ReasonDeniedUnknownTool       ReasonCode = "denied_unknown_tool"
	ReasonDeniedPolicyUnavailable ReasonCode = "denied_policy_unavailable"
	ReasonDeniedIndeterminate     ReasonCode = "denied_indeterminate"
	ReasonApprovalRequired        ReasonCode = "approval_required"
	ReasonApprovalExpired         ReasonCode = "approval_expired"
	ReasonApprovalMismatch        ReasonCode = "approval_mismatch"
	ReasonReplayRejected          ReasonCode = "replay_rejected"
	ReasonBudgetExceeded          ReasonCode = "budget_exceeded"
	ReasonDriftBlocked            ReasonCode = "drift_blocked"
)

// ReasonCodeCatalog is the versioned catalog (P11-R07). Codes may only be
// added by appending here with a falsifier.
var ReasonCodeCatalog = []ReasonCode{
	ReasonAllowed, ReasonDeniedExplicit, ReasonDeniedNoPermission,
	ReasonDeniedStageCeiling, ReasonDeniedProvenance, ReasonDeniedExpired,
	ReasonDeniedRevoked, ReasonDeniedUnknownTool, ReasonDeniedPolicyUnavailable,
	ReasonDeniedIndeterminate, ReasonApprovalRequired, ReasonApprovalExpired,
	ReasonApprovalMismatch, ReasonReplayRejected, ReasonBudgetExceeded,
	ReasonDriftBlocked,
}

// CatalogReasonCode reports whether code is in the catalog.
func CatalogReasonCode(code ReasonCode) bool {
	for _, c := range ReasonCodeCatalog {
		if c == code {
			return true
		}
	}
	return false
}

// deriveReasonCode maps a ValidationResult to its catalog reason code.
// Order matters: specific approval/replay/expiry signals win over generic
// indeterminate rendering.
func deriveReasonCode(result ValidationResult) ReasonCode {
	reason := strings.ToLower(result.Reason)
	switch result.Outcome {
	case "valid":
		return ReasonAllowed
	case "indeterminate":
		switch {
		case strings.Contains(reason, "status unavailable") || strings.Contains(reason, "at-e009"):
			return ReasonDeniedPolicyUnavailable
		case strings.Contains(reason, "replay") || strings.Contains(reason, "already used") ||
			strings.Contains(reason, "at-e005") || strings.Contains(reason, "nonce"):
			return ReasonReplayRejected
		case strings.Contains(reason, "approval expired") || strings.Contains(reason, "expired approval"):
			return ReasonApprovalExpired
		case strings.Contains(reason, "approval mismatch") || strings.Contains(reason, "does not bind") || strings.Contains(reason, "mismatch"):
			return ReasonApprovalMismatch
		case hasApprovalObligation(result.Obligations):
			return ReasonApprovalRequired
		default:
			return ReasonDeniedIndeterminate
		}
	default: // invalid and anything else: fail closed
		switch {
		case strings.Contains(reason, "recert"):
			return ReasonApprovalRequired
		case strings.Contains(reason, "kill switch"):
			return ReasonDeniedRevoked
		case strings.Contains(reason, "hook binary") || strings.Contains(reason, "NB-E005") || strings.Contains(reason, "credential unavailable"):
			return ReasonDeniedPolicyUnavailable
		case strings.Contains(reason, "requires approval"):
			return ReasonApprovalRequired
		case strings.Contains(reason, "approval") && strings.Contains(reason, "expired"):
			return ReasonApprovalExpired
		case strings.Contains(reason, "approval") && (strings.Contains(reason, "mismatch") || strings.Contains(reason, "does not bind") || strings.Contains(reason, "no expiry")):
			return ReasonApprovalMismatch
		case strings.Contains(reason, "replay") || strings.Contains(reason, "nonce"):
			return ReasonReplayRejected
		case (strings.Contains(reason, "stage") && strings.Contains(reason, "ceiling")) ||
			strings.Contains(reason, "not in profile allowlist"):
			return ReasonDeniedStageCeiling
		case strings.Contains(reason, "provenance"):
			return ReasonDeniedProvenance
		case strings.Contains(reason, "unknown tool") || strings.Contains(reason, "unmapped"):
			return ReasonDeniedUnknownTool
		case strings.Contains(reason, "policy unavailable") || strings.Contains(reason, "bundle"):
			return ReasonDeniedPolicyUnavailable
		case strings.Contains(reason, "implied") || strings.Contains(reason, "id-e006"):
			return ReasonDeniedExplicit
		case strings.Contains(reason, "exceeds the max bound") || strings.Contains(reason, "budget") || strings.Contains(reason, "at-e004"):
			return ReasonBudgetExceeded
		case strings.Contains(reason, "drift"):
			return ReasonDriftBlocked
		case strings.Contains(reason, "revoked"):
			return ReasonDeniedRevoked
		case strings.Contains(reason, "expired"):
			return ReasonDeniedExpired
		case strings.Contains(reason, "approval mismatch") || strings.Contains(reason, "does not bind"):
			return ReasonApprovalMismatch
		case strings.Contains(reason, "explicitly denied") || strings.Contains(reason, "deny list") || strings.Contains(reason, "denied by mandate"):
			return ReasonDeniedExplicit
		case strings.Contains(reason, "permission") || strings.Contains(reason, "not permitted"):
			return ReasonDeniedNoPermission
		default:
			return ReasonDeniedIndeterminate
		}
	}
}

func hasApprovalObligation(obligations []any) bool {
	for _, raw := range obligations {
		typ := stringField(AsMap(raw), "type")
		if typ == "cosign_above" || typ == "cosign_untrusted" || typ == "require_approval_for_side_effect" || typ == "require_approval" {
			return true
		}
	}
	return false
}

// explainDecision generates the human explanation from evaluated facts
// (P11-R11): outcome, code, and failing constraint names. Stored full in
// the receipt; the agent-facing surface uses only the coarse code.
func explainDecision(result ValidationResult, code ReasonCode) string {
	var failing []string
	for _, raw := range result.ConstraintsEvaluated {
		entry := AsMap(raw)
		if entry["satisfied"] == false {
			name := stringField(entry, "constraint")
			if name == "" {
				name = stringField(entry, "type")
			}
			if name != "" {
				failing = append(failing, name)
			}
		}
	}
	if len(failing) == 0 {
		if result.Outcome == "valid" {
			return fmt.Sprintf("outcome=%s reason=%s: all evaluated constraints satisfied (%d evaluated)", result.Outcome, code, len(result.ConstraintsEvaluated))
		}
		return fmt.Sprintf("outcome=%s reason=%s: %s", result.Outcome, code, result.Reason)
	}
	return fmt.Sprintf("outcome=%s reason=%s: failing constraints: %s", result.Outcome, code, strings.Join(failing, ", "))
}
