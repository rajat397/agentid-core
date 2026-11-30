package agentid

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"time"
)

type OIDCVerifierOptions struct {
	ExpectedIssuer   string
	ExpectedClientID string
	TrustedAudiences []string
	ExpectedNonce    string
	MaxAge           int64
	ExpectedACR      string
}

type VerifiedIDToken struct {
	Issuer    string
	Subject   string
	Audiences []string
	ExpiresAt int64
	IssuedAt  int64
	AuthTime  int64
	Nonce     string
	ACR       string
	AZP       string
	AMR       []string
}

func VerifyIDToken(token string, keys map[string]*ecdsa.PublicKey, options OIDCVerifierOptions, now time.Time) (VerifiedIDToken, error) {
	if options.ExpectedIssuer == "" || options.ExpectedClientID == "" {
		return VerifiedIDToken{}, errors.New("expected issuer and client_id required")
	}
	claims, err := oidcClaimsFromToken(token)
	if err != nil {
		return VerifiedIDToken{}, err
	}

	issuer := stringField(claims, "iss")
	if issuer == "" {
		return VerifiedIDToken{}, errors.New("iss required")
	}
	parsedIssuer, err := url.Parse(issuer)
	if err != nil || parsedIssuer.Scheme != "https" || parsedIssuer.Host == "" || parsedIssuer.RawQuery != "" || parsedIssuer.Fragment != "" {
		return VerifiedIDToken{}, errors.New("invalid issuer")
	}
	if issuer != options.ExpectedIssuer {
		return VerifiedIDToken{}, errors.New("issuer mismatch")
	}

	subject := stringField(claims, "sub")
	if subject == "" {
		return VerifiedIDToken{}, errors.New("sub required")
	}
	if len(subject) > 255 {
		return VerifiedIDToken{}, errors.New("subject too long")
	}
	for _, b := range []byte(subject) {
		if b > 127 {
			return VerifiedIDToken{}, errors.New("subject must be ASCII")
		}
	}
	if _, ok := claims["aud"]; !ok {
		return VerifiedIDToken{}, errors.New("aud required")
	}
	if _, ok := claims["exp"]; !ok {
		return VerifiedIDToken{}, errors.New("exp required")
	}
	issuedAt, err := numericClaim(claims, "iat")
	if err != nil {
		return VerifiedIDToken{}, errors.New("iat required")
	}
	if issuedAt > now.Unix() {
		return VerifiedIDToken{}, errors.New("iat in future")
	}

	verified, err := VerifyJWT(token, keys, options.ExpectedClientID, now)
	if err != nil {
		return VerifiedIDToken{}, err
	}

	for _, audience := range verified.Audiences {
		if audience == options.ExpectedClientID {
			continue
		}
		trusted := false
		for _, allowed := range options.TrustedAudiences {
			if audience == allowed {
				trusted = true
			}
		}
		if !trusted {
			return VerifiedIDToken{}, errors.New("untrusted audience")
		}
	}

	azp := stringField(claims, "azp")
	if azp != "" && azp != options.ExpectedClientID {
		return VerifiedIDToken{}, errors.New("azp mismatch")
	}

	result := VerifiedIDToken{
		Issuer:    issuer,
		Subject:   subject,
		Audiences: verified.Audiences,
		ExpiresAt: verified.ExpiresAt,
		IssuedAt:  issuedAt,
		Nonce:     stringField(claims, "nonce"),
		ACR:       stringField(claims, "acr"),
		AZP:       azp,
	}

	if _, ok := claims["auth_time"]; ok {
		authTime, err := numericClaim(claims, "auth_time")
		if err != nil {
			return VerifiedIDToken{}, errors.New("invalid auth_time")
		}
		if authTime > now.Unix() {
			return VerifiedIDToken{}, errors.New("auth_time in future")
		}
		if options.MaxAge > 0 {
			const minInt64 = -1 << 63
			threshold := now.Unix() - options.MaxAge
			if threshold > now.Unix() {
				threshold = minInt64
			}
			if authTime < threshold {
				return VerifiedIDToken{}, errors.New("authentication too old")
			}
		}
		result.AuthTime = authTime
	} else if options.MaxAge > 0 {
		return VerifiedIDToken{}, errors.New("auth_time required")
	}

	if options.ExpectedNonce != "" {
		if result.Nonce != options.ExpectedNonce {
			return VerifiedIDToken{}, errors.New("nonce mismatch")
		}
	} else if result.Nonce != "" {
		return VerifiedIDToken{}, errors.New("nonce without expected value")
	}

	if result.ACR == "0" {
		return VerifiedIDToken{}, errors.New("acr 0 rejected")
	}
	if options.ExpectedACR != "" && result.ACR != options.ExpectedACR {
		return VerifiedIDToken{}, errors.New("acr mismatch")
	}

	if rawAMR, ok := claims["amr"]; ok {
		items, ok := rawAMR.([]any)
		if !ok {
			return VerifiedIDToken{}, errors.New("invalid amr")
		}
		for _, item := range items {
			value, ok := item.(string)
			if !ok {
				return VerifiedIDToken{}, errors.New("invalid amr")
			}
			result.AMR = append(result.AMR, value)
		}
	}
	return result, nil
}

func oidcClaimsFromToken(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid compact JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid JWT payload encoding")
	}
	value, err := DecodeJSON(payload)
	if err != nil {
		return nil, errors.New("invalid JWT claims JSON")
	}
	return AsMap(value), nil
}
