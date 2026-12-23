package agentid

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var secretEnvNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validateSecretEnvName(env string) error {
	if !secretEnvNamePattern.MatchString(env) {
		return fmt.Errorf("invalid secret env name %q", env)
	}
	return nil
}

// FileSecretProvider resolves secrets from <dir>/<ENV_NAME> files
// (trimmed). The env name is validated to a plain identifier, so it can
// never escape dir via traversal.
func FileSecretProvider(dir string) SecretProvider {
	return func(credentialEnv string) (string, error) {
		if err := validateSecretEnvName(credentialEnv); err != nil {
			return "", err
		}
		data, err := os.ReadFile(filepath.Join(dir, credentialEnv))
		if err != nil {
			return "", err
		}
		secret := strings.TrimSpace(string(data))
		if secret == "" {
			return "", fmt.Errorf("secret file for %s is empty", credentialEnv)
		}
		return secret, nil
	}
}

// CommandSecretProvider resolves secrets by executing a helper command
// with the env name as its single argument (no shell). This is the
// vault/KMS seam: any CLI secret manager can sit behind it
// (e.g. `vault kv get -field=value secret/agentid` wrapped per name).
func CommandSecretProvider(commandPath string) SecretProvider {
	return func(credentialEnv string) (string, error) {
		if err := validateSecretEnvName(credentialEnv); err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, commandPath, credentialEnv)
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("secret command failed for %s: %w", credentialEnv, err)
		}
		secret := strings.TrimSpace(string(out))
		if secret == "" {
			return "", fmt.Errorf("secret command returned empty for %s", credentialEnv)
		}
		return secret, nil
	}
}

// ChainSecretProvider tries providers in order; first success wins.
func ChainSecretProvider(providers ...SecretProvider) SecretProvider {
	return func(credentialEnv string) (string, error) {
		var errs []error
		for _, p := range providers {
			if p == nil {
				continue
			}
			secret, err := p(credentialEnv)
			if err == nil && secret != "" {
				return secret, nil
			}
			if err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) == 0 {
			return "", errors.New("no secret providers configured")
		}
		return "", fmt.Errorf("all secret providers failed for %s: %v", credentialEnv, errs[0])
	}
}

// VaultOptions configures the Vault KVv2 provider.
type VaultOptions struct {
	Addr   string       // e.g. https://127.0.0.1:8200
	Prefix string       // mount+path prefix, e.g. secret/agentid
	Field  string       // KVv2 field name (default "value")
	Client *http.Client // optional; 5s timeout default
}

// VaultSecretProvider resolves secrets from HashiCorp Vault KVv2:
// GET <Addr>/v1/<Prefix>/<lowercase env name> with X-Vault-Token from
// the VAULT_TOKEN env var, returning data.data[field]. This is the
// native HTTP seam for Vault; other KMS CLIs use the command provider.
func VaultSecretProvider(opts VaultOptions) SecretProvider {
	addr := strings.TrimSuffix(opts.Addr, "/")
	prefix := strings.Trim(opts.Prefix, "/")
	field := opts.Field
	if field == "" {
		field = "value"
	}
	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return func(credentialEnv string) (string, error) {
		if err := validateSecretEnvName(credentialEnv); err != nil {
			return "", err
		}
		token := os.Getenv("VAULT_TOKEN")
		if token == "" {
			return "", fmt.Errorf("VAULT_TOKEN is not set")
		}
		url := addr + "/v1/" + prefix + "/" + strings.ToLower(credentialEnv)
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("X-Vault-Token", token)
		resp, err := client.Do(req)
		if err != nil {
			return "", fmt.Errorf("vault get %s: %w", credentialEnv, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", fmt.Errorf("vault get %s: HTTP %d", credentialEnv, resp.StatusCode)
		}
		var doc struct {
			Data struct {
				Data map[string]any `json:"data"`
			} `json:"data"`
		}
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return "", fmt.Errorf("vault get %s: %w", credentialEnv, err)
		}
		if err := DecodeJSONInto(respBody, &doc); err != nil {
			return "", fmt.Errorf("vault get %s: invalid response: %w", credentialEnv, err)
		}
		raw, ok := doc.Data.Data[field]
		if !ok {
			return "", fmt.Errorf("vault secret %s has no field %q", credentialEnv, field)
		}
		secret, ok := raw.(string)
		if !ok || secret == "" {
			return "", fmt.Errorf("vault secret %s field %q is not a non-empty string", credentialEnv, field)
		}
		return secret, nil
	}
}
