package api

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func oauthAPIJWT(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]any{"alg": "ES256", "kid": kid, "typ": "JWT"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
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

func TestOAuthTokenExchangePublicWrapper(t *testing.T) {
	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privateKey, err := ParsePrivatePEM(privatePEM)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := ParsePublicPEM(publicPEM)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	claims := func(subject string, extra map[string]any) map[string]any {
		result := map[string]any{
			"iss": "https://issuer.example",
			"sub": subject,
			"aud": "rp1",
			"exp": now.Add(5 * time.Minute).Unix(),
			"nbf": now.Add(-1 * time.Minute).Unix(),
			"iat": now.Add(-2 * time.Minute).Unix(),
		}
		for key, value := range extra {
			result[key] = value
		}
		return result
	}
	subjectToken := oauthAPIJWT(t, privateKey, "api-kid", claims("user@example", map[string]any{
		"may_act": map[string]any{"iss": "https://issuer.example", "sub": "agent@example"},
	}))
	actorToken := oauthAPIJWT(t, privateKey, "api-kid", claims("agent@example", nil))
	request := TokenExchangeRequest{
		GrantType:        TokenExchangeGrantType,
		SubjectToken:     subjectToken,
		SubjectTokenType: TokenTypeJWT,
		ActorToken:       actorToken,
		ActorTokenType:   TokenTypeJWT,
		Audience:         []string{"rp1"},
	}

	verified, err := VerifyTokenExchange(request, map[string]*ecdsa.PublicKey{"api-kid": publicKey}, "rp1", now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.CurrentActor.Subject != "agent@example" {
		t.Fatalf("current actor = %+v", verified.CurrentActor)
	}
}
