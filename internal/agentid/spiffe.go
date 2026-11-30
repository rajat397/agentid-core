package agentid

import (
	"errors"
	"net/url"
	"strings"
)

type SPIFFEID struct {
	Raw         string
	TrustDomain string
	Path        string
}

func ParseSPIFFEID(raw string) (SPIFFEID, error) {
	if len(raw) > 2048 {
		return SPIFFEID{}, errors.New("SPIFFE ID too long")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return SPIFFEID{}, errors.New("invalid SPIFFE ID")
	}
	if !strings.EqualFold(parsed.Scheme, "spiffe") {
		return SPIFFEID{}, errors.New("invalid scheme")
	}
	if parsed.Host == "" {
		return SPIFFEID{}, errors.New("empty trust domain")
	}
	if parsed.User != nil || parsed.Port() != "" {
		return SPIFFEID{}, errors.New("invalid trust domain")
	}
	if len(parsed.Host) > 255 {
		return SPIFFEID{}, errors.New("trust domain too long")
	}
	if !validSPIFFETrustDomain(parsed.Host) {
		return SPIFFEID{}, errors.New("invalid trust domain")
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		return SPIFFEID{}, errors.New("query not allowed")
	}
	if parsed.Fragment != "" || parsed.RawFragment != "" {
		return SPIFFEID{}, errors.New("fragment not allowed")
	}
	if strings.Contains(raw, "%") {
		return SPIFFEID{}, errors.New("percent encoding not allowed")
	}
	if strings.HasSuffix(parsed.Path, "/") && parsed.Path != "/" {
		return SPIFFEID{}, errors.New("trailing slash")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		segments := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
		for _, segment := range segments {
			if segment == "" {
				return SPIFFEID{}, errors.New("empty path segment")
			}
			if segment == "." || segment == ".." {
				return SPIFFEID{}, errors.New("relative path segment")
			}
			if !validSPIFFEPathSegment(segment) {
				return SPIFFEID{}, errors.New("invalid path segment")
			}
		}
	}
	return SPIFFEID{Raw: raw, TrustDomain: parsed.Host, Path: parsed.Path}, nil
}

func VerifySPIFFEID(raw string, allowedTrustDomains []string) (SPIFFEID, error) {
	id, err := ParseSPIFFEID(raw)
	if err != nil {
		return SPIFFEID{}, err
	}
	if len(allowedTrustDomains) == 0 {
		return SPIFFEID{}, errors.New("trust domain allowlist required")
	}
	for _, allowed := range allowedTrustDomains {
		if id.TrustDomain == allowed {
			return id, nil
		}
	}
	return SPIFFEID{}, errors.New("trust domain not allowed")
}

func VerifySPIFFEIDBinding(actorID, attestationID string, allowedTrustDomains []string) (SPIFFEID, error) {
	actor, err := VerifySPIFFEID(actorID, allowedTrustDomains)
	if err != nil {
		return SPIFFEID{}, err
	}
	if _, err := VerifySPIFFEID(attestationID, allowedTrustDomains); err != nil {
		return SPIFFEID{}, err
	}
	if actorID != attestationID {
		return SPIFFEID{}, errors.New("SPIFFE ID binding mismatch")
	}
	return actor, nil
}

func validSPIFFETrustDomain(host string) bool {
	for _, b := range []byte(host) {
		if b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_' {
			continue
		}
		return false
	}
	return true
}

func validSPIFFEPathSegment(segment string) bool {
	for _, b := range []byte(segment) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '-' || b == '_' {
			continue
		}
		return false
	}
	return true
}
