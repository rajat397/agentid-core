package agentid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
	"time"
)

func oauthTestKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key, "test-kid"
}

func oauthEncodePart(value any) string {
	raw, _ := json.Marshal(value)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func oauthSignJWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := oauthEncodePart(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload := oauthEncodePart(claims)
	signingInput := header + "." + payload
	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func oauthSignJWTWithHeader(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	signingInput := oauthEncodePart(header) + "." + oauthEncodePart(claims)
	hash := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func oauthClaims(now time.Time, subject, audience string, extra map[string]any) map[string]any {
	claims := map[string]any{
		"iss": "https://issuer.example",
		"sub": subject,
		"aud": audience,
		"exp": now.Add(5 * time.Minute).Unix(),
		"nbf": now.Add(-1 * time.Minute).Unix(),
		"iat": now.Add(-2 * time.Minute).Unix(),
	}
	for key, value := range extra {
		claims[key] = value
	}
	return claims
}

func oauthValidExchange(t *testing.T, key *ecdsa.PrivateKey, kid string, now time.Time) TokenExchangeRequest {
	t.Helper()
	subject := oauthSignJWT(t, key, kid, oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example"},
	}))
	actor := oauthSignJWT(t, key, kid, oauthClaims(now, "agent@example", "rp1", nil))
	return TokenExchangeRequest{
		GrantType:        TokenExchangeGrantType,
		SubjectToken:     subject,
		SubjectTokenType: TokenTypeJWT,
		ActorToken:       actor,
		ActorTokenType:   TokenTypeJWT,
		Audience:         []string{"rp1"},
	}
}

func oauthExpectError(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error containing %q", fragment)
	}
	if !strings.Contains(err.Error(), fragment) {
		t.Fatalf("expected %q in error, got %q", fragment, err.Error())
	}
}

func TestVerifyTokenExchangeHappyPath(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	verified, err := VerifyTokenExchange(request, keys, "rp1", now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Subject != "user@example" {
		t.Fatalf("subject = %q", verified.Subject)
	}
	if verified.CurrentActor.Issuer != "https://issuer.example" || verified.CurrentActor.Subject != "agent@example" {
		t.Fatalf("current actor = %+v", verified.CurrentActor)
	}
	if len(verified.PriorActors) != 0 {
		t.Fatalf("prior actors = %+v", verified.PriorActors)
	}
}

func TestVerifyTokenExchangeRejectsAudienceMismatch(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp2", now)
	oauthExpectError(t, err, "request target mismatch")
}

func TestVerifyTokenExchangeRejectsExpiredToken(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	claims := oauthClaims(now.Add(-10*time.Minute), "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example"},
	})
	request := oauthValidExchange(t, key, kid, now)
	request.SubjectToken = oauthSignJWT(t, key, kid, claims)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "token expired")
}

func TestVerifyTokenExchangeRejectsUnsupportedAlg(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	request.SubjectToken = oauthEncodePart(map[string]any{"alg": "none", "kid": kid}) + "." +
		oauthEncodePart(oauthClaims(now, "user@example", "rp1", nil)) + ".x"
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "unsupported alg")
}

func TestVerifyTokenExchangeRejectsForgedSignature(t *testing.T) {
	key, kid := oauthTestKey(t)
	other, _ := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	parts := strings.Split(request.ActorToken, ".")
	parts[2] = func() string {
		hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		r, s, err := ecdsa.Sign(rand.Reader, other, hash[:])
		if err != nil {
			t.Fatal(err)
		}
		signature := make([]byte, 64)
		r.FillBytes(signature[:32])
		s.FillBytes(signature[32:])
		return base64.RawURLEncoding.EncodeToString(signature)
	}()
	request.ActorToken = strings.Join(parts, ".")
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "invalid signature")
}

func TestVerifyTokenExchangeRequiresActorTokenTypePair(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	missing := oauthValidExchange(t, key, kid, now)
	missing.ActorTokenType = ""
	_, err := VerifyTokenExchange(missing, keys, "rp1", now)
	oauthExpectError(t, err, "actor_token_type required")

	orphan := oauthValidExchange(t, key, kid, now)
	orphan.ActorToken = ""
	_, err = VerifyTokenExchange(orphan, keys, "rp1", now)
	oauthExpectError(t, err, "actor_token_type must not be present")
}

func TestVerifyTokenExchangeRejectsMayActMismatchEvenWithNestedActor(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	claims := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent-a@example"},
		"act": map[string]any{
			"iss": "https://issuer.example",
			"sub": "agent-b@example",
		},
	})
	request := oauthValidExchange(t, key, kid, now)
	request.SubjectToken = oauthSignJWT(t, key, kid, claims)
	request.ActorToken = oauthSignJWT(t, key, kid, oauthClaims(now, "agent-b@example", "rp1", nil))
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "may_act mismatch")
}

func TestVerifyTokenExchangeRejectsTemporalClaimsInsideAct(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	claims := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example"},
		"act": map[string]any{
			"iss": "https://issuer.example",
			"sub": "agent@example",
			"exp": now.Add(time.Hour).Unix(),
		},
	})
	request := oauthValidExchange(t, key, kid, now)
	request.SubjectToken = oauthSignJWT(t, key, kid, claims)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "non-identity claim")
}

func TestVerifyTokenExchangeRequestValidationFailures(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	base := oauthValidExchange(t, key, kid, now)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
	tests := []struct {
		name     string
		mutate   func(*TokenExchangeRequest)
		expected string
	}{
		{"unsupported grant", func(r *TokenExchangeRequest) { r.GrantType = "other" }, "unsupported grant_type"},
		{"empty subject token", func(r *TokenExchangeRequest) { r.SubjectToken = "" }, "subject_token and subject_token_type required"},
		{"empty subject type", func(r *TokenExchangeRequest) { r.SubjectTokenType = "" }, "subject_token and subject_token_type required"},
		{"unsupported subject type", func(r *TokenExchangeRequest) { r.SubjectTokenType = TokenTypeAccessToken }, "unsupported subject token type"},
		{"unsupported actor type", func(r *TokenExchangeRequest) { r.ActorTokenType = TokenTypeAccessToken }, "unsupported actor token type"},
		{"unsupported requested type", func(r *TokenExchangeRequest) { r.RequestedTokenType = "urn:other" }, "unsupported requested token type"},
		{"invalid resource", func(r *TokenExchangeRequest) { r.Resource = []string{"https://rp.example/#frag"} }, "invalid resource"},
		{"no target", func(r *TokenExchangeRequest) { r.Audience = nil }, "request target mismatch"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			request := base
			tc.mutate(&request)
			_, err := VerifyTokenExchange(request, keys, "rp1", now)
			oauthExpectError(t, err, tc.expected)
		})
	}
	_, err := VerifyTokenExchange(base, keys, "", now)
	oauthExpectError(t, err, "expected audience required")
}

func TestVerifyTokenExchangeMayActFailures(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	base := oauthValidExchange(t, key, kid, now)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	wrongIssuer := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://other.example", "sub": "agent@example"},
	})
	request := base
	request.SubjectToken = oauthSignJWT(t, key, kid, wrongIssuer)
	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "may_act mismatch")

	temporal := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example", "exp": now.Add(time.Hour).Unix()},
	})
	request = base
	request.SubjectToken = oauthSignJWT(t, key, kid, temporal)
	_, err = VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "non-identity claim")
}

func TestVerifyJWTInvalidStructureFailures(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	validClaims := oauthClaims(now, "user@example", "rp1", nil)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	missingAud := oauthClaims(now, "user@example", "rp1", nil)
	delete(missingAud, "aud")
	invalidAud := oauthClaims(now, "user@example", "rp1", nil)
	invalidAud["aud"] = 123
	audArray := oauthClaims(now, "user@example", "rp1", nil)
	audArray["aud"] = []any{"other", "rp1"}
	invalidAudArray := oauthClaims(now, "user@example", "rp1", nil)
	invalidAudArray["aud"] = []any{123}
	missingExp := oauthClaims(now, "user@example", "rp1", nil)
	delete(missingExp, "exp")
	invalidExp := oauthClaims(now, "user@example", "rp1", nil)
	invalidExp["exp"] = "bad"
	futureNBF := oauthClaims(now, "user@example", "rp1", nil)
	futureNBF["nbf"] = now.Add(time.Hour).Unix()
	futureIAT := oauthClaims(now, "user@example", "rp1", nil)
	futureIAT["iat"] = now.Add(time.Hour).Unix()

	tests := []struct {
		name     string
		token    string
		keys     map[string]*ecdsa.PublicKey
		expected string
	}{
		{"malformed compact", "abc", keys, "invalid compact JWT"},
		{"bad header encoding", "!." + oauthEncodePart(validClaims) + ".x", keys, "invalid JWT header encoding"},
		{"bad header json", "bm90IGpzb24." + oauthEncodePart(validClaims) + ".x", keys, "invalid JWT header JSON"},
		{"unknown kid", oauthSignJWTWithHeader(t, key, map[string]any{"alg": "ES256", "kid": "other"}, validClaims), keys, "unknown signing key"},
		{"nil key", oauthSignJWT(t, key, kid, validClaims), map[string]*ecdsa.PublicKey{kid: nil}, "unknown signing key"},
		{"missing audience", oauthSignJWT(t, key, kid, missingAud), keys, "aud required"},
		{"invalid audience", oauthSignJWT(t, key, kid, invalidAud), keys, "aud required"},
		{"audience array", oauthSignJWT(t, key, kid, audArray), keys, ""},
		{"invalid audience array", oauthSignJWT(t, key, kid, invalidAudArray), keys, "aud required"},
		{"missing expiry", oauthSignJWT(t, key, kid, missingExp), keys, "missing claim: exp"},
		{"invalid expiry", oauthSignJWT(t, key, kid, invalidExp), keys, "invalid claim: exp"},
		{"future nbf", oauthSignJWT(t, key, kid, futureNBF), keys, "token not yet valid"},
		{"future iat", oauthSignJWT(t, key, kid, futureIAT), keys, "invalid issued at"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyJWT(tc.token, tc.keys, "rp1", now)
			if tc.expected == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestVerifyJOSESignatureRFC7515Vector(t *testing.T) {
	token := "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
	xBytes, err := base64.RawURLEncoding.DecodeString("f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU")
	if err != nil {
		t.Fatal(err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString("x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0")
	if err != nil {
		t.Fatal(err)
	}
	publicKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}
	parts := strings.Split(token, ".")
	if !VerifyJOSESignature(publicKey, []byte(parts[0]+"."+parts[1]), parts[2]) {
		t.Fatal("RFC 7515 Appendix A.3 ES256 vector did not verify")
	}
}

func TestVerifyJWTRejectsLegacyDERSignature(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	header := oauthEncodePart(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload := oauthEncodePart(oauthClaims(now, "user@example", "rp1", nil))
	signingInput := header + "." + payload
	signature, err := SignRaw(key, []byte(signingInput))
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyJWT(signingInput+"."+signature, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now)
	oauthExpectError(t, err, "invalid signature")
}

func TestVerifyJWTAllowsMissingOptionalTimeClaims(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	claims := oauthClaims(now, "user@example", "rp1", nil)
	delete(claims, "nbf")
	delete(claims, "iat")
	token := oauthSignJWT(t, key, kid, claims)

	verified, err := VerifyJWT(token, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.NotBefore != 0 || verified.IssuedAt != 0 {
		t.Fatalf("optional time claims not zero: %+v", verified)
	}
}

func TestVerifyJWTAllowsMissingIssuerAndSubject(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	claims := oauthClaims(now, "user@example", "rp1", nil)
	delete(claims, "iss")
	delete(claims, "sub")
	token := oauthSignJWT(t, key, kid, claims)

	if _, err := VerifyJWT(token, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTokenExchangeRequiresIssuerAndSubject(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	claims := oauthClaims(now, "agent@example", "rp1", nil)
	delete(claims, "sub")
	request.ActorToken = oauthSignJWT(t, key, kid, claims)

	_, err := VerifyTokenExchange(request, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now)
	oauthExpectError(t, err, "iss and sub required for token exchange")
}

func TestVerifyTokenExchangeRequiresActorToken(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	request.ActorToken = ""
	request.ActorTokenType = ""

	_, err := VerifyTokenExchange(request, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now)
	oauthExpectError(t, err, "actor_token required for delegation")
}

func TestVerifyTokenExchangeAllowsMayActSubjectOnly(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	request := oauthValidExchange(t, key, kid, now)
	claims := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"sub": "agent@example"},
	})
	request.SubjectToken = oauthSignJWT(t, key, kid, claims)

	if _, err := VerifyTokenExchange(request, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyTokenExchangeAcceptsResourceAsTarget(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	target := "https://rp1.example/api"
	subject := oauthSignJWT(t, key, kid, oauthClaims(now, "user@example", target, map[string]any{
		"may_act": map[string]any{"sub": "agent@example"},
	}))
	actor := oauthSignJWT(t, key, kid, oauthClaims(now, "agent@example", target, nil))
	request := TokenExchangeRequest{
		GrantType:        TokenExchangeGrantType,
		SubjectToken:     subject,
		SubjectTokenType: TokenTypeJWT,
		ActorToken:       actor,
		ActorTokenType:   TokenTypeJWT,
		Resource:         []string{target},
	}

	if _, err := VerifyTokenExchange(request, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, target, now); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyJWTRejectsEmptyActClaim(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	for _, act := range []any{nil, map[string]any{}} {
		claims := oauthClaims(now, "user@example", "rp1", map[string]any{"act": act})
		token := oauthSignJWT(t, key, kid, claims)
		_, err := VerifyJWT(token, map[string]*ecdsa.PublicKey{kid: &key.PublicKey}, "rp1", now)
		oauthExpectError(t, err, "invalid act claim")
	}
}

func TestVerifyTokenExchangeEnforcesDepthCap(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := time.Unix(1_800_000_000, 0)
	chain := map[string]any{"iss": "https://issuer.example", "sub": "actor-3"}
	chain = map[string]any{"iss": "https://issuer.example", "sub": "actor-2", "act": chain}
	chain = map[string]any{"iss": "https://issuer.example", "sub": "actor-1", "act": chain}
	chain = map[string]any{"iss": "https://issuer.example", "sub": "actor-0", "act": chain}
	claims := oauthClaims(now, "user@example", "rp1", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example"},
		"act":     chain,
	})
	request := oauthValidExchange(t, key, kid, now)
	request.SubjectToken = oauthSignJWT(t, key, kid, claims)
	keys := map[string]*ecdsa.PublicKey{kid: &key.PublicKey}

	_, err := VerifyTokenExchange(request, keys, "rp1", now)
	oauthExpectError(t, err, "actor chain depth exceeds 3")
}
