package agentid

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Mandate provenance labels (P1 §3). They say who produced the mandate
// document; they are unrelated to ToolMapping provenance (trusted/untrusted).
const (
	MandateProvenanceAuthored        = "authored"
	MandateProvenanceGenerated       = "generated"
	MandateProvenanceImported        = "imported"
	MandateProvenanceIncidentDerived = "incident-derived"
)

// validateDraftProvenance enforces P1-R10 (MD-E011): a mandate that is not
// authored is a draft proposal. It may propose policy (grants, denies,
// windows, caps, ceilings, scopes, data classes, roles) but never trust:
//
//   - approver identities: a concrete person/account designated to approve
//     (an approver role is policy and stays allowed);
//   - credentials: a credential value or credential-bearing reference;
//   - downstream endpoints: any URL/endpoint in the document;
//   - trust anchors: an approver-registry entry, a principal issuer
//     reference, or pinned key material.
//
// The approver registry is required of a complete mandate (P1-R01) but
// forbidden here: a draft cannot select the people whose approval means
// anything. A human adopts a draft by adding the trust and relabeling it
// authored; the label is in the signed body, so relabeling invalidates the
// draft's signature (P1-R10).
//
// The rule runs before the schema gate so it also covers the legacy draft
// shape the doctor/discovery producers emit today.
func validateDraftProvenance(m *Mandate) error {
	var label string
	switch m.Provenance {
	case MandateProvenanceGenerated, MandateProvenanceImported, MandateProvenanceIncidentDerived:
		label = m.Provenance
	default:
		return nil
	}
	refuse := func(kind, where string) error {
		return fmt.Errorf("mandate: %s draft must not propose %s (%s) (MD-E011)", label, kind, where)
	}
	if m.ApproverRegistry != nil {
		return refuse("a trust anchor", "approver_registry")
	}
	if m.Principal.Issuer != "" {
		return refuse("a trust anchor", "principal.issuer")
	}
	if m.Promoted != nil {
		if m.Promoted.Approver != "" {
			return refuse("an approver identity", "promoted.approver")
		}
		if m.Promoted.CoApprover != "" {
			return refuse("an approver identity", "promoted.co_approver")
		}
	}
	for i, rule := range m.RequireApproval {
		if rule.Approver != "" {
			return refuse("an approver identity", fmt.Sprintf("require_approval[%d].approver", i))
		}
	}
	canonical, err := canonicalMandateMap(m)
	if err != nil {
		return err
	}
	return scanDraftTrust(canonical, "", refuse)
}

// scanDraftTrust walks the canonical mandate so a future field cannot carry a
// credential or an endpoint past a hand-maintained field list. Map keys are
// visited in sorted order, so the first error is deterministic.
func scanDraftTrust(value any, path string, refuse func(kind, where string) error) error {
	switch v := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if err := scanDraftTrust(v[k], path+"/"+k, refuse); err != nil {
				return err
			}
		}
	case []any:
		for i, child := range v {
			if err := scanDraftTrust(child, fmt.Sprintf("%s/%d", path, i), refuse); err != nil {
				return err
			}
		}
	case string:
		if kind := credentialKind(v); kind != "" {
			return refuse("a credential", path+" ("+kind+")")
		}
		if scheme := endpointScheme(v); scheme != "" {
			return refuse("a downstream endpoint", path+" ("+scheme+" URL)")
		}
	}
	return nil
}

var (
	urlSchemePattern      = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://`)
	urlUserinfoPattern    = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]+@`)
	authorizationPattern  = regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+\S{8,}`)
	credentialPairPattern = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|authorization)\b\s*[=:]\s*\S{6,}`)
)

// credentialPrefixes are well-known token prefixes; the boundary check keeps
// prose such as "risk-assessment" from matching.
var credentialPrefixes = []string{
	"sk-", "sk_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_",
	"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "AKIA", "ASIA", "AIza", "ya29.",
}

// credentialKind names the credential shape found in s, or "".
func credentialKind(s string) string {
	if strings.Contains(s, "-----BEGIN") && strings.Contains(s, "PRIVATE KEY") {
		return "private key"
	}
	if authorizationPattern.MatchString(s) {
		return "authorization header"
	}
	for _, prefix := range credentialPrefixes {
		for at := 0; at < len(s); {
			found := strings.Index(s[at:], prefix)
			if found < 0 {
				break
			}
			start := at + found
			before := byte(' ')
			if start > 0 {
				before = s[start-1]
			}
			if !isWordByte(before) && len(s[start+len(prefix):]) >= 6 {
				return "token"
			}
			at = start + len(prefix)
		}
	}
	if strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 {
		return "jwt"
	}
	if urlUserinfoPattern.MatchString(s) {
		return "credential-bearing URL"
	}
	if queryHasCredential(s) {
		return "credential-bearing URL"
	}
	if credentialPairPattern.MatchString(s) {
		return "credential value"
	}
	return ""
}

func isWordByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// queryHasCredential reports a URL query parameter named like a credential
// with a non-empty value.
func queryHasCredential(s string) bool {
	q := strings.Index(s, "?")
	if q < 0 {
		return false
	}
	for _, part := range strings.Split(s[q+1:], "&") {
		name, value, ok := strings.Cut(part, "=")
		if ok && value != "" && credentialParam(strings.ToLower(strings.TrimSpace(name))) {
			return true
		}
	}
	return false
}

func credentialParam(name string) bool {
	name = strings.NewReplacer("_", "", "-", "").Replace(name)
	switch name {
	case "token", "accesstoken", "apikey", "key", "secret", "password", "passwd",
		"credential", "authorization", "bearer", "accesskey", "privatekey":
		return true
	}
	return false
}

// endpointScheme returns the leading "scheme://" of an endpoint-shaped
// string, or "".
func endpointScheme(s string) string {
	loc := urlSchemePattern.FindStringIndex(s)
	if loc == nil {
		return ""
	}
	return s[loc[0]:loc[1]]
}
