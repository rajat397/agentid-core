package agentid

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// TokenExchangeProvider mints scoped credentials via an RFC 6749
// client-credentials token endpoint (the transport half of D-17;
// RFC 8693 token-exchange verification for the inbound side shipped
// earlier as VerifyTokenExchange). Each ExchangeSecret call performs
// a fresh exchange — exchanged lease secrets are never shared across
// leases — and reports the token lifetime so the broker caps lease
// TTL at min(requested, token expiry).
type TokenExchangeProvider struct {
	TokenURL   string
	ClientID   string
	SecretEnv  string
	Scope      string
	HTTPClient *http.Client
}

// NewTokenExchangeProvider validates exchange config with the same
// URL standard as the OAuth connector (HTTPS, loopback excepted)
// before any secret-bearing POST is possible.
func NewTokenExchangeProvider(tokenURL, clientID, secretEnv, scope string) (*TokenExchangeProvider, error) {
	if tokenURL == "" || clientID == "" || secretEnv == "" {
		return nil, fmt.Errorf("token exchange provider needs token URL, client id and secret env")
	}
	if err := validateHTTPSOrLoopbackURL("exchange token URL", tokenURL); err != nil {
		return nil, err
	}
	return &TokenExchangeProvider{TokenURL: tokenURL, ClientID: clientID, SecretEnv: secretEnv, Scope: scope}, nil
}

func (p *TokenExchangeProvider) ExchangeSecret(ctx context.Context, credentialEnv string) (string, time.Duration, error) {
	if p == nil || p.TokenURL == "" || p.ClientID == "" || p.SecretEnv == "" {
		return "", 0, fmt.Errorf("token exchange provider not configured")
	}
	if err := validateHTTPSOrLoopbackURL("exchange token URL", p.TokenURL); err != nil {
		return "", 0, err
	}
	secret := os.Getenv(p.SecretEnv)
	if secret == "" {
		return "", 0, fmt.Errorf("connector credential %s is not configured", p.SecretEnv)
	}
	// Mirror the connector: never follow a redirect to a plaintext
	// endpoint (Go would replay the secret-bearing POST body). Clone
	// a caller-supplied client instead of mutating it in place
	// (concurrent ExchangeSecret calls race on the shared field).
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: SafeRedirect}
	if p.HTTPClient != nil {
		clone := *p.HTTPClient
		clone.CheckRedirect = SafeRedirect
		client = &clone
	}
	token, err := postTokenGrant(ctx, client, p.TokenURL, p.ClientID, secret, p.Scope)
	if err != nil {
		return "", 0, err
	}
	return token.AccessToken, time.Duration(token.ExpiresIn) * time.Second, nil
}

// postTokenGrant performs one client-credentials token POST and
// decodes the token response. Shared by the connector's cached
// exchange and the broker's per-lease exchange (credential value
// never enters any body besides this authenticated grant request).
func postTokenGrant(ctx context.Context, client *http.Client, tokenURL, clientID, secret, scope string) (oauthToken, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", secret)
	if scope != "" {
		form.Set("scope", scope)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return oauthToken{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return oauthToken{}, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return oauthToken{}, err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return oauthToken{}, fmt.Errorf("token endpoint HTTP %d", response.StatusCode)
	}
	var token oauthToken
	if err := DecodeJSONInto(body, &token); err != nil {
		return oauthToken{}, fmt.Errorf("token endpoint returned invalid JSON")
	}
	if token.AccessToken == "" {
		return oauthToken{}, fmt.Errorf("token endpoint returned no access token")
	}
	if token.ExpiresIn <= 0 {
		token.ExpiresIn = 300
	}
	return token, nil
}
