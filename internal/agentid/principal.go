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
// IMPORT ONLY (P1-R14). The result carries no issuer, so it can never satisfy
// installability (checkInstallableTrust); in a v1 mandate its keys are
// rejected by strict decoding.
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

// validate enforces the v1 PrincipalRef policy shape (P5 §3): a known kind, a
// subject, and no raw email. The issuer is a trust anchor, so its presence is
// an installability requirement (checkInstallableTrust, P1-R01), not policy
// validity: a trust-free draft may reference only the identity it proposes.
func (p PrincipalRef) validate() error {
	switch p.Kind {
	case "human", "org":
	default:
		return fmt.Errorf("mandate: principal.kind must be human or org, got %q", p.Kind)
	}
	if p.Subject == "" {
		return errors.New("mandate: principal.subject is required")
	}
	if strings.Contains(p.Issuer, "@") || strings.Contains(p.Subject, "@") {
		return errors.New("mandate: principal must be an OIDC reference (issuer+subject), never a raw email")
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
