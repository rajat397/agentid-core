package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PrincipalRef is the OIDC-verifiable reference to the human or organization a
// mandate's authority originates from (P5 §3). It is never a raw email.
type PrincipalRef struct {
	Kind         string `json:"kind"`
	Issuer       string `json:"issuer"`
	Subject      string `json:"subject"`
	ClaimsDigest string `json:"claims_digest,omitempty"`
}

// legacyPrincipalRef converts the legacy {"type","id"} principal map for
// IMPORT ONLY (P1-R14). The result carries no issuer, so validateMandateV1
// always rejects it as a v1 principal.
func legacyPrincipalRef(m map[string]any) PrincipalRef {
	return PrincipalRef{Kind: stringValue(m["type"]), Subject: stringValue(m["id"])}
}

// UnmarshalJSON reads the v1 PrincipalRef object. For IMPORT ONLY (P1-R14) it
// also accepts the legacy {"type","id"} principal map; that shape never
// satisfies v1 validation because it has no issuer.
func (p *PrincipalRef) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return fmt.Errorf("principal must be an object: %w", err)
	}
	typed := raw["kind"] != nil || raw["issuer"] != nil || raw["subject"] != nil || raw["claims_digest"] != nil
	legacy := raw["type"] != nil || raw["id"] != nil
	if typed && legacy {
		return errors.New("principal: mixed v1 and legacy fields")
	}
	if legacy {
		*p = legacyPrincipalRef(raw)
		return nil
	}
	type plain PrincipalRef
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = PrincipalRef(v)
	return nil
}

// validate enforces the v1 PrincipalRef requirements (P5 §3): a known kind,
// an issuer, a subject, and no raw email.
func (p PrincipalRef) validate() error {
	switch p.Kind {
	case "human", "org":
	default:
		return fmt.Errorf("mandate: principal.kind must be human or org, got %q", p.Kind)
	}
	if p.Issuer == "" {
		return errors.New("mandate: principal.issuer is required")
	}
	if p.Subject == "" {
		return errors.New("mandate: principal.subject is required")
	}
	if strings.Contains(p.Issuer, "@") || strings.Contains(p.Subject, "@") {
		return errors.New("mandate: principal must be an OIDC reference (issuer+subject), never a raw email")
	}
	return nil
}

// validateDraft is the non-authored counterpart (P1-R10): a draft names the
// principal it is proposed for (kind, subject) but cannot vouch for an issuer
// - an issuer reference is a trust anchor a human adds on adoption.
func (p PrincipalRef) validateDraft() error {
	switch p.Kind {
	case "human", "org":
	default:
		return fmt.Errorf("mandate: principal.kind must be human or org, got %q", p.Kind)
	}
	if p.Subject == "" {
		return errors.New("mandate: principal.subject is required")
	}
	if strings.Contains(p.Subject, "@") {
		return errors.New("mandate: principal.subject must be an OIDC reference, never a raw email")
	}
	return nil
}

// ToMap projects the reference into the delegation subject map using the P5 §3
// field names. Delegation subjects remain untyped maps.
func (p PrincipalRef) ToMap() map[string]any {
	m := map[string]any{"kind": p.Kind, "issuer": p.Issuer, "subject": p.Subject}
	if p.ClaimsDigest != "" {
		m["claims_digest"] = p.ClaimsDigest
	}
	return m
}
