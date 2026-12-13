package agentid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// OIDCVerifier authenticates operator JWTs against a pinned issuer,
// audience, and JWKS (design §4.5 IdP-bound operator identity). Stdlib
// only: RS256 and ES256, no shared-secret algorithms, no implicit trust
// from the token's own header.
type OIDCVerifier struct {
	Issuer    string
	Audience  string
	keys      map[string]oidcKey
	clockSkew time.Duration
	// JWKS URL mode (optional): lazy fetch, refetch on unknown kid but no
	// more often than minRefetch, and last-good keys survive fetch errors.
	jwksURL     string
	client      *http.Client
	mu          sync.Mutex
	lastAttempt time.Time
	minRefetch  time.Duration
}

type oidcKey struct {
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

func b64urlDecode(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// NewOIDCVerifier builds a verifier from a JWKS document
// ({"keys":[{kty,kid,alg,n,e|x,y,crv}]}). RSA and EC P-256 keys are
// accepted; anything else is skipped.
func NewOIDCVerifier(issuer, audience string, jwks map[string]any) (*OIDCVerifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("oidc: issuer and audience are required")
	}
	keys, err := parseOIDCKeys(jwks)
	if err != nil {
		return nil, err
	}
	return &OIDCVerifier{Issuer: issuer, Audience: audience, keys: keys, clockSkew: 60 * time.Second}, nil
}

// parseOIDCKeys converts a JWKS document into verifier keys (RSA and EC
// P-256 only; anything else is skipped).
func parseOIDCKeys(jwks map[string]any) (map[string]oidcKey, error) {
	keys := map[string]oidcKey{}
	for _, raw := range AsSlice(jwks["keys"]) {
		jwk := AsMap(raw)
		kid := stringField(jwk, "kid")
		if kid == "" {
			continue
		}
		decode := func(field string) []byte {
			data, err := b64urlDecode(stringField(jwk, field))
			if err != nil {
				return nil
			}
			return data
		}
		switch stringField(jwk, "kty") {
		case "RSA":
			n, e := decode("n"), decode("e")
			if n == nil || e == nil {
				continue
			}
			keys[kid] = oidcKey{alg: "RS256", rsa: &rsa.PublicKey{
				N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64()),
			}}
		case "EC":
			if stringField(jwk, "crv") != "P-256" {
				continue
			}
			x, y := decode("x"), decode("y")
			if x == nil || y == nil {
				continue
			}
			curve := elliptic.P256()
			pointX, pointY := new(big.Int).SetBytes(x), new(big.Int).SetBytes(y)
			if !curve.IsOnCurve(pointX, pointY) {
				continue // invalid JWK point
			}
			keys[kid] = oidcKey{alg: "ES256", ec: &ecdsa.PublicKey{Curve: curve, X: pointX, Y: pointY}}
		}
	}
	if len(keys) == 0 {
		return nil, errors.New("oidc: JWKS contains no usable RSA or P-256 keys")
	}
	return keys, nil
}

// LoadOIDCJWKSFile reads a JWKS JSON file.
func LoadOIDCJWKSFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, fmt.Errorf("oidc jwks: %w", err)
	}
	jwks := AsMap(value)
	if jwks == nil {
		return nil, errors.New("oidc jwks: top level must be an object")
	}
	return jwks, nil
}

// Verify checks the JWT signature against the pinned JWKS and enforces
// iss, aud, exp, and nbf. The header's alg must be RS256/ES256 and match
// the key's type; "none" and HMAC algorithms are rejected outright.
func (v *OIDCVerifier) Verify(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("oidc: token is not a three-part JWT")
	}
	headerJSON, err := b64urlDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("oidc: header: %w", err)
	}
	payloadJSON, err := b64urlDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("oidc: payload: %w", err)
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("oidc: signature: %w", err)
	}
	header := AsMap(mustDecodeJSONValue(headerJSON))
	alg := stringField(header, "alg")
	kid := stringField(header, "kid")
	if alg != "RS256" && alg != "ES256" {
		return nil, fmt.Errorf("oidc: unsupported alg %q (RS256/ES256 only)", alg)
	}
	key, err := v.ensureKey(kid)
	if err != nil {
		return nil, err
	}
	if key.alg != alg {
		return nil, fmt.Errorf("oidc: alg %q does not match key type %q", alg, key.alg)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch alg {
	case "RS256":
		if err := rsa.VerifyPKCS1v15(key.rsa, crypto.SHA256, digest[:], signature); err != nil {
			return nil, errors.New("oidc: RS256 signature invalid")
		}
	case "ES256":
		if len(signature) != 64 {
			return nil, errors.New("oidc: ES256 signature must be 64 bytes")
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(key.ec, digest[:], r, s) {
			return nil, errors.New("oidc: ES256 signature invalid")
		}
	}
	claims := AsMap(mustDecodeJSONValue(payloadJSON))
	now := dateTimeNow()
	if stringField(claims, "iss") != v.Issuer {
		return nil, fmt.Errorf("oidc: issuer %q is not the pinned issuer", stringField(claims, "iss"))
	}
	if !audienceMatches(claims["aud"], v.Audience) {
		return nil, fmt.Errorf("oidc: audience does not include %q", v.Audience)
	}
	// OIDC Core §3.1.3.7: when azp is present it must name this client.
	if azp := stringField(claims, "azp"); azp != "" && azp != v.Audience {
		return nil, fmt.Errorf("oidc: azp %q does not match the expected client %q", azp, v.Audience)
	}
	exp, hasExp := numericDate(claims["exp"])
	if !hasExp || now.After(exp) {
		return nil, errors.New("oidc: token expired or missing exp")
	}
	if nbf, hasNbf := numericDate(claims["nbf"]); hasNbf && now.Add(v.clockSkew).Before(nbf) {
		return nil, errors.New("oidc: token not yet valid (nbf)")
	}
	if stringField(claims, "sub") == "" {
		return nil, errors.New("oidc: token has no subject")
	}
	return claims, nil
}

func audienceMatches(raw any, want string) bool {
	switch aud := raw.(type) {
	case string:
		return aud == want
	case []any:
		for _, item := range aud {
			if value, ok := item.(string); ok && value == want {
				return true
			}
		}
	}
	return false
}

func numericDate(raw any) (time.Time, bool) {
	switch value := raw.(type) {
	case json.Number:
		seconds, err := value.Int64()
		if err != nil {
			return time.Time{}, false
		}
		return time.Unix(seconds, 0).UTC(), true
	case float64:
		return time.Unix(int64(value), 0).UTC(), true
	}
	return time.Time{}, false
}

func mustDecodeJSONValue(data []byte) any {
	value, err := DecodeJSON(data)
	if err != nil {
		return map[string]any{}
	}
	return value
}

// NewOIDCVerifierWithJWKSURL builds a verifier that fetches the JWKS from
// jwksURL lazily (first verify, then on unknown kid, rate-limited by
// minRefetch=10s) instead of a pinned file. A fetch failure is reported and
// never discards the last-good keys.
func NewOIDCVerifierWithJWKSURL(issuer, audience, jwksURL string) (*OIDCVerifier, error) {
	if issuer == "" || audience == "" {
		return nil, errors.New("oidc: issuer and audience are required")
	}
	if jwksURL == "" {
		return nil, errors.New("oidc: jwks url is required")
	}
	if err := requireSecureSinkURL(jwksURL, "approval_oidc_jwks_url"); err != nil {
		return nil, err
	}
	return &OIDCVerifier{
		Issuer: issuer, Audience: audience,
		keys: map[string]oidcKey{}, clockSkew: 60 * time.Second,
		jwksURL: jwksURL, client: noRedirectClient(10 * time.Second),
		minRefetch: 10 * time.Second,
	}, nil
}

// refreshJWKS fetches and replaces the key set. Caller holds v.mu.
func (v *OIDCVerifier) refreshJWKS() error {
	resp, err := v.client.Get(v.jwksURL)
	if err != nil {
		return fmt.Errorf("oidc jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("oidc jwks fetch: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return fmt.Errorf("oidc jwks: %w", err)
	}
	jwks := AsMap(value)
	if jwks == nil {
		return errors.New("oidc jwks: top level must be an object")
	}
	keys, err := parseOIDCKeys(jwks)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keys = keys
	v.mu.Unlock()
	return nil
}

// ensureKey returns the key for kid, fetching the JWKS when it is not
// cached and the rate limit permits.
func (v *OIDCVerifier) ensureKey(kid string) (oidcKey, error) {
	now := dateTimeNow()
	v.mu.Lock()
	if key, ok := v.keys[kid]; ok {
		v.mu.Unlock()
		return key, nil
	}
	if v.jwksURL == "" {
		v.mu.Unlock()
		return oidcKey{}, fmt.Errorf("oidc: unknown kid %q", kid)
	}
	if !v.lastAttempt.IsZero() && now.Sub(v.lastAttempt) < v.minRefetch {
		v.mu.Unlock()
		return oidcKey{}, fmt.Errorf("oidc: unknown kid %q (JWKS refetch rate-limited)", kid)
	}
	// Reserve the attempt before releasing the lock: failures count too,
	// so a broken IdP cannot be hammered (or hold the lock for a timeout).
	v.lastAttempt = now
	v.mu.Unlock()
	if err := v.refreshJWKS(); err != nil {
		return oidcKey{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if key, ok := v.keys[kid]; ok {
		return key, nil
	}
	return oidcKey{}, fmt.Errorf("oidc: unknown kid %q after JWKS refresh", kid)
}

// noRedirectClient refuses redirects: a redirect could downgrade https to
// plaintext and either substitute JWKS keys or leak a bearer token.
func noRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
