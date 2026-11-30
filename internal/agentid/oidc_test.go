package agentid

import (
	"crypto/ecdsa"
	"strings"
	"testing"
	"time"
)

func oidcNow() time.Time { return time.Unix(1_800_000_000, 0) }

func oidcOptions() OIDCVerifierOptions {
	return OIDCVerifierOptions{
		ExpectedIssuer:   "https://issuer.example",
		ExpectedClientID: "client-123",
		ExpectedNonce:    "nonce-1",
		MaxAge:           300,
		ExpectedACR:      "urn:example:silver",
	}
}

func oidcClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss":       "https://issuer.example",
		"sub":       "user@example",
		"aud":       "client-123",
		"exp":       now.Add(5 * time.Minute).Unix(),
		"iat":       now.Add(-1 * time.Minute).Unix(),
		"auth_time": now.Add(-30 * time.Second).Unix(),
		"nonce":     "nonce-1",
		"acr":       "urn:example:silver",
		"amr":       []any{"pwd", "otp"},
	}
}

func oidcKeys(key *ecdsa.PrivateKey, kid string) map[string]*ecdsa.PublicKey {
	return map[string]*ecdsa.PublicKey{kid: &key.PublicKey}
}

func TestVerifyIDTokenHappyPath(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	token := oauthSignJWT(t, key, kid, oidcClaims(now))

	verified, err := VerifyIDToken(token, oidcKeys(key, kid), oidcOptions(), now)
	if err != nil {
		t.Fatal(err)
	}
	if verified.Issuer != "https://issuer.example" || verified.Subject != "user@example" {
		t.Fatalf("identity = %+v", verified)
	}
	if verified.Nonce != "nonce-1" || verified.ACR != "urn:example:silver" {
		t.Fatalf("auth context = %+v", verified)
	}
}

func TestVerifyIDTokenRequiredClaims(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	tests := []struct {
		name     string
		remove   string
		expected string
	}{
		{"issuer", "iss", "iss required"},
		{"subject", "sub", "sub required"},
		{"audience", "aud", "aud required"},
		{"expiry", "exp", "exp required"},
		{"issued at", "iat", "iat required"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := oidcClaims(now)
			delete(claims, tc.remove)
			token := oauthSignJWT(t, key, kid, claims)
			_, err := VerifyIDToken(token, oidcKeys(key, kid), oidcOptions(), now)
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestVerifyIDTokenIssuerShape(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	for _, issuer := range []string{"http://issuer.example", "https://issuer.example?x=1", "https://issuer.example#frag"} {
		claims := oidcClaims(now)
		claims["iss"] = issuer
		token := oauthSignJWT(t, key, kid, claims)
		_, err := VerifyIDToken(token, oidcKeys(key, kid), oidcOptions(), now)
		oauthExpectError(t, err, "invalid issuer")
	}
}

func TestVerifyIDTokenSubjectRules(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	tests := []struct {
		name     string
		subject  string
		expected string
	}{
		{"too long", strings.Repeat("a", 256), "subject too long"},
		{"non ascii", "üser@example", "subject must be ASCII"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			claims := oidcClaims(now)
			claims["sub"] = tc.subject
			token := oauthSignJWT(t, key, kid, claims)
			_, err := VerifyIDToken(token, oidcKeys(key, kid), oidcOptions(), now)
			oauthExpectError(t, err, tc.expected)
		})
	}
}

func TestVerifyIDTokenAudienceRules(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()

	missing := oidcClaims(now)
	missing["aud"] = []any{"other"}
	_, err := VerifyIDToken(oauthSignJWT(t, key, kid, missing), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "audience mismatch")

	untrusted := oidcClaims(now)
	untrusted["aud"] = []any{"client-123", "other"}
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, untrusted), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "untrusted audience")

	opts := oidcOptions()
	opts.TrustedAudiences = []string{"other"}
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, untrusted), oidcKeys(key, kid), opts, now)
	if err != nil {
		t.Fatal(err)
	}

	wrongAZP := oidcClaims(now)
	wrongAZP["azp"] = "other"
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, wrongAZP), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "azp mismatch")
}

func TestVerifyIDTokenNonceRules(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()

	wrong := oidcClaims(now)
	wrong["nonce"] = "other"
	_, err := VerifyIDToken(oauthSignJWT(t, key, kid, wrong), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "nonce mismatch")

	opts := oidcOptions()
	opts.ExpectedNonce = ""
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, oidcClaims(now)), oidcKeys(key, kid), opts, now)
	oauthExpectError(t, err, "nonce without expected value")
}

func TestVerifyIDTokenAuthTimeAndACR(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()

	missingAuthTime := oidcClaims(now)
	delete(missingAuthTime, "auth_time")
	_, err := VerifyIDToken(oauthSignJWT(t, key, kid, missingAuthTime), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "auth_time required")

	stale := oidcClaims(now)
	stale["auth_time"] = now.Add(-10 * time.Minute).Unix()
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, stale), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "authentication too old")

	future := oidcClaims(now)
	future["auth_time"] = now.Add(time.Minute).Unix()
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, future), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "auth_time in future")

	wrongACR := oidcClaims(now)
	wrongACR["acr"] = "urn:example:bronze"
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, wrongACR), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "acr mismatch")

	zero := oidcClaims(now)
	zero["acr"] = "0"
	opts := oidcOptions()
	opts.ExpectedACR = "0"
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, zero), oidcKeys(key, kid), opts, now)
	oauthExpectError(t, err, "acr 0 rejected")
}

func TestVerifyIDTokenRejectsExtremeAuthTime(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	claims := oidcClaims(now)
	claims["auth_time"] = int64(-9223372036854775808)
	token := oauthSignJWT(t, key, kid, claims)
	_, err := VerifyIDToken(token, oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "authentication too old")
}

func TestVerifyIDTokenTimeAndSignature(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()

	expired := oidcClaims(now)
	expired["exp"] = now.Add(-time.Minute).Unix()
	_, err := VerifyIDToken(oauthSignJWT(t, key, kid, expired), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "token expired")

	futureIAT := oidcClaims(now)
	futureIAT["iat"] = now.Add(time.Minute).Unix()
	_, err = VerifyIDToken(oauthSignJWT(t, key, kid, futureIAT), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "iat in future")

	noneToken := oauthEncodePart(map[string]any{"alg": "none", "kid": kid}) + "." +
		oauthEncodePart(oidcClaims(now)) + ".x"
	_, err = VerifyIDToken(noneToken, oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "unsupported alg")
}

func TestVerifyIDTokenAMRShape(t *testing.T) {
	key, kid := oauthTestKey(t)
	now := oidcNow()
	claims := oidcClaims(now)
	claims["amr"] = "pwd"
	_, err := VerifyIDToken(oauthSignJWT(t, key, kid, claims), oidcKeys(key, kid), oidcOptions(), now)
	oauthExpectError(t, err, "invalid amr")
}
