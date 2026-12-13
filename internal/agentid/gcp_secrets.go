package agentid

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// GCPSecretManagerProvider resolves secrets via the Google Cloud Secret
// Manager API (:access on the latest version), using an OAuth access
// token from GOOGLE_ACCESS_TOKEN and project from GOOGLE_CLOUD_PROJECT
// at resolve time. No Google SDK dependency — plain stdlib HTTPS.
// The secret ID is the lowercased credential env name; Endpoint
// overrides the API base (tests, private service connect).
type GCPSecretManagerProvider struct {
	Endpoint string
}

// Provider exposes the struct as a SecretProvider func.
func (p GCPSecretManagerProvider) Provider() SecretProvider { return p.Resolve }

// Resolve fetches the latest version of the secret named by credentialEnv.
func (p GCPSecretManagerProvider) Resolve(credentialEnv string) (string, error) {
	if err := validateSecretEnvName(credentialEnv); err != nil {
		return "", err
	}
	project := os.Getenv("GOOGLE_CLOUD_PROJECT")
	if project == "" {
		return "", fmt.Errorf("GOOGLE_CLOUD_PROJECT is not set")
	}
	token := os.Getenv("GOOGLE_ACCESS_TOKEN")
	if token == "" {
		return "", fmt.Errorf("GOOGLE_ACCESS_TOKEN is not set")
	}
	endpoint := strings.TrimSuffix(p.Endpoint, "/")
	if endpoint == "" {
		endpoint = "https://secretmanager.googleapis.com"
	}
	secretID := strings.ToLower(credentialEnv)
	u := endpoint + "/v1/projects/" + url.PathEscape(project) +
		"/secrets/" + url.PathEscape(secretID) + "/versions/latest:access"
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("gcpsecretmanager get %s: %w", credentialEnv, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("gcpsecretmanager get %s: HTTP %d: %s", credentialEnv, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var doc struct {
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("gcpsecretmanager get %s: invalid response: %w", credentialEnv, err)
	}
	if doc.Payload.Data == "" {
		return "", fmt.Errorf("gcpsecretmanager get %s: empty payload data", credentialEnv)
	}
	raw, err := base64.StdEncoding.DecodeString(doc.Payload.Data)
	if err != nil {
		return "", fmt.Errorf("gcpsecretmanager get %s: invalid base64 payload: %w", credentialEnv, err)
	}
	if len(raw) == 0 {
		return "", fmt.Errorf("gcpsecretmanager get %s: empty secret payload", credentialEnv)
	}
	return string(raw), nil
}
