package agentid

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// OAuthConnectorConfig describes a client-credentials token broker and the
// downstream tool endpoint. The secret is read from SecretEnv on every
// exchange and never stored in the config, receipt or tool arguments.
type OAuthConnectorConfig struct {
	TokenURL   string
	ClientID   string
	SecretEnv  string
	Scope      string
	Downstream string
	HTTPClient *http.Client
}

type oauthToken struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
}

// OAuthConnector is a reusable downstream transport adapter. It performs
// client-credentials exchanges with a broker, caches the token until shortly
// before expiry, and retries once with a fresh token on a 401.
// Connector is the downstream transport adapter interface: the gate
// executes the call itself (executor shape) after policy allow. The split
// ResolveCredential/CallWithCredential pair is mandatory so the gate can
// resolve credentials before consuming approvals (P9-R02).
type Connector interface {
	Call(ctx context.Context, action map[string]any) (string, error)
	ResolveCredential(ctx context.Context) (string, error)
	CallWithCredential(ctx context.Context, action map[string]any, credential string) (string, error)
}

type OAuthConnector struct {
	config OAuthConnectorConfig
	client *http.Client

	mu          sync.Mutex
	accessToken string
	validUntil  time.Time
}

// SafeRedirect refuses any redirect to a plaintext endpoint. Go replays
// POST bodies on 307/308, so following one would expose bearer credentials
// or secret-bearing token forms. Loopback remains allowed for local brokers.
func SafeRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme == "https" || req.URL.Hostname() == "127.0.0.1" || req.URL.Hostname() == "localhost" {
		return nil
	}
	return errors.New("refuses redirect to non-HTTPS endpoint")
}

func NewOAuthConnector(config OAuthConnectorConfig) (*OAuthConnector, error) {
	if config.TokenURL == "" || config.ClientID == "" || config.SecretEnv == "" || config.Downstream == "" {
		return nil, errors.New("connector needs token URL, client id, secret env and downstream URL")
	}
	for name, raw := range map[string]string{"token URL": config.TokenURL, "downstream URL": config.Downstream} {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			return nil, fmt.Errorf("connector %s is not a valid URL", name)
		}
		if parsed.Scheme != "https" && parsed.Hostname() != "127.0.0.1" && parsed.Hostname() != "localhost" {
			return nil, fmt.Errorf("connector %s must use HTTPS (loopback excepted for local brokers)", name)
		}
	}
	client := config.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	// Never follow a redirect to a plaintext endpoint: Go replays POST
	// bodies on 307/308, which would expose the secret-bearing token form.
	// A caller-supplied client's redirect policy is tightened in place.
	client.CheckRedirect = SafeRedirect
	return &OAuthConnector{config: config, client: client}, nil
}

func (c *OAuthConnector) exchange(ctx context.Context) (string, error) {
	secret := os.Getenv(c.config.SecretEnv)
	if secret == "" {
		return "", fmt.Errorf("connector credential %s is not configured", c.config.SecretEnv)
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", c.config.ClientID)
	form.Set("client_secret", secret)
	if c.config.Scope != "" {
		form.Set("scope", c.config.Scope)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.config.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := c.client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return "", err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("token endpoint HTTP %d", response.StatusCode)
	}
	var token oauthToken
	if err := DecodeJSONInto(body, &token); err != nil {
		return "", errors.New("token endpoint returned invalid JSON")
	}
	if token.AccessToken == "" {
		return "", errors.New("token endpoint returned no access token")
	}
	if token.ExpiresIn <= 0 {
		token.ExpiresIn = 300
	}
	c.mu.Lock()
	c.accessToken = token.AccessToken
	c.validUntil = time.Now().Add(time.Duration(token.ExpiresIn) * time.Second).Add(-30 * time.Second)
	c.mu.Unlock()
	return token.AccessToken, nil
}

func (c *OAuthConnector) token(ctx context.Context) (string, error) {
	c.mu.Lock()
	cached, valid := c.accessToken, time.Now().Before(c.validUntil)
	c.mu.Unlock()
	if valid {
		return cached, nil
	}
	return c.exchange(ctx)
}

// ResolveCredential resolves (or returns the cached) access token without
// making the downstream call — lets the gate consume approvals only after
// credential resolution succeeds (P9-R02).
func (c *OAuthConnector) ResolveCredential(ctx context.Context) (string, error) {
	return c.token(ctx)
}

// Call sends one canonical action envelope to the downstream. The token is
// refreshed once on a 401; no credential value ever enters the body.
func (c *OAuthConnector) Call(ctx context.Context, action map[string]any) (string, error) {
	token, err := c.token(ctx)
	if err != nil {
		return "", err
	}
	return c.CallWithCredential(ctx, action, token)
}

// CallWithCredential sends the envelope with a pre-resolved credential,
// refreshing once on a 401 via a fresh exchange.
func (c *OAuthConnector) CallWithCredential(ctx context.Context, action map[string]any, token string) (string, error) {
	usedTokens := []string{token}
	payload, err := CanonicalJSON(action)
	if err != nil {
		return "", err
	}
	for attempt := 0; attempt < 2; attempt++ {
		request, err := http.NewRequestWithContext(ctx, http.MethodPost,
			c.config.Downstream, bytes.NewReader(payload))
		if err != nil {
			return "", err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := c.client.Do(request)
		if err != nil {
			return "", err
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
		response.Body.Close()
		if err != nil {
			return "", err
		}
		if response.StatusCode == http.StatusUnauthorized && attempt == 0 {
			freshToken, err := c.exchange(ctx)
			if err != nil {
				return "", err
			}
			usedTokens = append(usedTokens, freshToken)
			token = freshToken
			continue
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return "", fmt.Errorf("downstream HTTP %d", response.StatusCode)
		}
		return RedactSecrets(strings.TrimSpace(string(body)), usedTokens...), nil
	}
	return "", errors.New("downstream rejected refreshed token")
}
