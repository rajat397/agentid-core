package agentid

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	TokenExchangeGrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
	TokenTypeJWT           = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeAccessToken   = "urn:ietf:params:oauth:token-type:access_token"
	TokenTypeRefreshToken  = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeIDToken       = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeSAML1         = "urn:ietf:params:oauth:token-type:saml1"
	TokenTypeSAML2         = "urn:ietf:params:oauth:token-type:saml2"
)

type TokenIdentity struct {
	Issuer  string `json:"iss"`
	Subject string `json:"sub"`
}

type TokenExchangeRequest struct {
	GrantType          string
	Resource           []string
	Audience           []string
	Scope              string
	RequestedTokenType string
	SubjectToken       string
	SubjectTokenType   string
	ActorToken         string
	ActorTokenType     string
}

type TokenExchangeResponse struct {
	AccessToken     string `json:"access_token"`
	IssuedTokenType string `json:"issued_token_type"`
	TokenType       string `json:"token_type"`
	ExpiresIn       int    `json:"expires_in,omitempty"`
	Scope           string `json:"scope,omitempty"`
}

type VerifiedToken struct {
	Issuer       string
	Subject      string
	Audiences    []string
	ExpiresAt    int64
	NotBefore    int64
	IssuedAt     int64
	Scope        string
	CurrentActor TokenIdentity
	PriorActors  []TokenIdentity
	MayAct       *TokenIdentity
}

func VerifyTokenExchange(request TokenExchangeRequest, keys map[string]*ecdsa.PublicKey, expectedAudience string, now time.Time) (VerifiedToken, error) {
	if request.GrantType != TokenExchangeGrantType {
		return VerifiedToken{}, errors.New("unsupported grant_type")
	}
	if strings.TrimSpace(request.SubjectToken) == "" || request.SubjectTokenType == "" {
		return VerifiedToken{}, errors.New("subject_token and subject_token_type required")
	}
	if request.SubjectTokenType != TokenTypeJWT {
		return VerifiedToken{}, errors.New("unsupported subject token type")
	}
	if request.ActorToken == "" && request.ActorTokenType != "" {
		return VerifiedToken{}, errors.New("actor_token_type must not be present")
	}
	if request.ActorToken != "" && request.ActorTokenType == "" {
		return VerifiedToken{}, errors.New("actor_token_type required")
	}
	if request.ActorToken != "" && request.ActorTokenType != TokenTypeJWT {
		return VerifiedToken{}, errors.New("unsupported actor token type")
	}
	if request.RequestedTokenType != "" && request.RequestedTokenType != TokenTypeJWT && request.RequestedTokenType != TokenTypeAccessToken {
		return VerifiedToken{}, errors.New("unsupported requested token type")
	}
	if expectedAudience == "" {
		return VerifiedToken{}, errors.New("expected audience required")
	}
	targeted := false
	for _, audience := range request.Audience {
		if audience == expectedAudience {
			targeted = true
		}
	}
	for _, resource := range request.Resource {
		parsed, err := url.Parse(resource)
		if err != nil || !parsed.IsAbs() || parsed.Fragment != "" {
			return VerifiedToken{}, errors.New("invalid resource")
		}
		if resource == expectedAudience {
			targeted = true
		}
	}
	if !targeted {
		return VerifiedToken{}, errors.New("request target mismatch")
	}

	subject, err := VerifyJWT(request.SubjectToken, keys, expectedAudience, now)
	if err != nil {
		return VerifiedToken{}, err
	}
	if request.ActorToken == "" {
		return VerifiedToken{}, errors.New("actor_token required for delegation")
	}
	actor, err := VerifyJWT(request.ActorToken, keys, expectedAudience, now)
	if err != nil {
		return VerifiedToken{}, err
	}

	if subject.Issuer == "" || subject.Subject == "" || actor.Issuer == "" || actor.Subject == "" {
		return VerifiedToken{}, errors.New("iss and sub required for token exchange")
	}
	actorIdentity := TokenIdentity{Issuer: actor.Issuer, Subject: actor.Subject}
	if subject.MayAct == nil || !mayActAllows(*subject.MayAct, actorIdentity) {
		return VerifiedToken{}, errors.New("may_act mismatch")
	}

	prior := append([]TokenIdentity(nil), subject.PriorActors...)
	if subject.CurrentActor.Subject != "" && subject.CurrentActor != actorIdentity {
		prior = append(prior, subject.CurrentActor)
	}
	subject.CurrentActor = actorIdentity
	subject.PriorActors = prior
	return subject, nil
}

func VerifyJWT(token string, keys map[string]*ecdsa.PublicKey, expectedAudience string, now time.Time) (VerifiedToken, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return VerifiedToken{}, errors.New("invalid compact JWT")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return VerifiedToken{}, errors.New("invalid JWT header encoding")
	}
	headerValue, err := DecodeJSON(headerBytes)
	if err != nil {
		return VerifiedToken{}, errors.New("invalid JWT header JSON")
	}
	header := AsMap(headerValue)
	if stringField(header, "alg") != "ES256" {
		return VerifiedToken{}, errors.New("unsupported alg")
	}
	kid := stringField(header, "kid")
	key, ok := keys[kid]
	if !ok || key == nil {
		return VerifiedToken{}, errors.New("unknown signing key")
	}
	if !VerifyJOSESignature(key, []byte(parts[0]+"."+parts[1]), parts[2]) {
		return VerifiedToken{}, errors.New("invalid signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return VerifiedToken{}, errors.New("invalid JWT payload encoding")
	}
	claimValue, err := DecodeJSON(payloadBytes)
	if err != nil {
		return VerifiedToken{}, errors.New("invalid JWT claims JSON")
	}
	claims := AsMap(claimValue)

	issuer := stringField(claims, "iss")
	subject := stringField(claims, "sub")
	audiences, err := stringListClaim(claims, "aud")
	if err != nil || len(audiences) == 0 {
		return VerifiedToken{}, errors.New("aud required")
	}
	audienceOK := false
	for _, audience := range audiences {
		if audience == expectedAudience {
			audienceOK = true
		}
	}
	if !audienceOK {
		return VerifiedToken{}, errors.New("audience mismatch")
	}

	exp, err := numericClaim(claims, "exp")
	if err != nil {
		return VerifiedToken{}, err
	}
	nbf, err := optionalNumericClaim(claims, "nbf")
	if err != nil {
		return VerifiedToken{}, err
	}
	iat, err := optionalNumericClaim(claims, "iat")
	if err != nil {
		return VerifiedToken{}, err
	}
	nowUnix := now.Unix()
	if exp <= nowUnix {
		return VerifiedToken{}, errors.New("token expired")
	}
	if nbf != 0 && nbf > nowUnix {
		return VerifiedToken{}, errors.New("token not yet valid")
	}
	if iat != 0 && iat > nowUnix {
		return VerifiedToken{}, errors.New("invalid issued at")
	}

	verified := VerifiedToken{
		Issuer:    issuer,
		Subject:   subject,
		Audiences: audiences,
		ExpiresAt: exp,
		NotBefore: nbf,
		IssuedAt:  iat,
		Scope:     stringField(claims, "scope"),
	}

	if rawMayAct, ok := claims["may_act"]; ok {
		identity, err := identityClaim(rawMayAct, "may_act")
		if err != nil {
			return VerifiedToken{}, err
		}
		verified.MayAct = &identity
	}
	if rawAct, ok := claims["act"]; ok {
		chain, err := actorChain(rawAct)
		if err != nil {
			return VerifiedToken{}, err
		}
		if len(chain) == 0 {
			return VerifiedToken{}, errors.New("invalid act claim")
		}
		verified.CurrentActor = chain[0]
		verified.PriorActors = chain[1:]
	}
	return verified, nil
}

func identityClaim(value any, name string) (TokenIdentity, error) {
	m := AsMap(value)
	if m == nil {
		return TokenIdentity{}, fmt.Errorf("invalid %s claim", name)
	}
	for _, key := range []string{"exp", "nbf", "aud"} {
		if _, ok := m[key]; ok {
			return TokenIdentity{}, errors.New("non-identity claim in actor identity")
		}
	}
	identity := TokenIdentity{Issuer: stringField(m, "iss"), Subject: stringField(m, "sub")}
	if identity.Subject == "" {
		return TokenIdentity{}, fmt.Errorf("invalid %s claim", name)
	}
	return identity, nil
}

func actorChain(value any) ([]TokenIdentity, error) {
	chain := []TokenIdentity{}
	current := value
	for current != nil {
		identity, err := identityClaim(current, "act")
		if err != nil {
			return nil, err
		}
		chain = append(chain, identity)
		if len(chain) > 3 {
			return nil, errors.New("actor chain depth exceeds 3")
		}
		m := AsMap(current)
		if m == nil {
			return nil, errors.New("invalid act claim")
		}
		current = m["act"]
	}
	return chain, nil
}

func numericClaim(claims map[string]any, name string) (int64, error) {
	value, ok := claims[name]
	if !ok {
		return 0, fmt.Errorf("missing claim: %s", name)
	}
	number, ok := value.(json.Number)
	if !ok {
		return 0, fmt.Errorf("invalid claim: %s", name)
	}
	parsed, err := number.Int64()
	if err != nil {
		return 0, fmt.Errorf("invalid claim: %s", name)
	}
	return parsed, nil
}

func optionalNumericClaim(claims map[string]any, name string) (int64, error) {
	if _, ok := claims[name]; !ok {
		return 0, nil
	}
	return numericClaim(claims, name)
}

func mayActAllows(mayAct, actor TokenIdentity) bool {
	if mayAct.Subject != actor.Subject {
		return false
	}
	if mayAct.Issuer != "" && mayAct.Issuer != actor.Issuer {
		return false
	}
	return true
}

func stringListClaim(claims map[string]any, name string) ([]string, error) {
	value, ok := claims[name]
	if !ok {
		return nil, fmt.Errorf("missing claim: %s", name)
	}
	if text, ok := value.(string); ok {
		return []string{text}, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("invalid claim: %s", name)
	}
	result := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("invalid claim: %s", name)
		}
		result = append(result, text)
	}
	return result, nil
}
