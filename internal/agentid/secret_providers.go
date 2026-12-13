package agentid

import (
	"context"
	"errors"
	"fmt"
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
