package api

import (
	"crypto/ecdsa"
	"testing"
	"time"
)

func TestOIDCVerifierPublicWrapper(t *testing.T) {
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
	claims := map[string]any{
		"iss":       "https://issuer.example",
		"sub":       "user@example",
		"aud":       "client-123",
		"exp":       now.Add(5 * time.Minute).Unix(),
		"iat":       now.Add(-time.Minute).Unix(),
		"auth_time": now.Add(-30 * time.Second).Unix(),
		"nonce":     "nonce-1",
		"acr":       "urn:example:silver",
	}
	token := oauthAPIJWT(t, privateKey, "oidc-kid", claims)
	options := OIDCVerifierOptions{
		ExpectedIssuer:   "https://issuer.example",
		ExpectedClientID: "client-123",
		ExpectedNonce:    "nonce-1",
		MaxAge:           300,
		ExpectedACR:      "urn:example:silver",
	}

	verified, err := VerifyIDToken(token, map[string]*ecdsa.PublicKey{"oidc-kid": publicKey}, options, now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Subject != "user@example" {
		t.Fatalf("subject = %q", verified.Subject)
	}
}
