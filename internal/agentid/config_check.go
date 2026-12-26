package agentid

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// CheckMCPConfigFile validates an MCP wrapper configuration file without
// touching the network or any downstream credential. It returns a summary
// on success or an error naming the exact bad location.
var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var toolNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func CheckMCPConfigFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("config invalid: config file: path required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("config invalid: config file: %w", err)
	}
	if value, derr := DecodeJSON(data); derr == nil {
		if unknown := unknownConfigKeys(AsMap(value)); len(unknown) > 0 {
			return "", fmt.Errorf("AC-E001: unknown config key(s) %s (misspelled keys are refused, never silently ignored)", strings.Join(unknown, ", "))
		}
	}
	var file MCPConfigFile
	if err := DecodeJSONInto(data, &file); err != nil {
		return "", fmt.Errorf("config invalid: config file: invalid JSON: %w", err)
	}
	mode := file.Mode
	if mode == "" {
		mode = OperatorModeEnforce
	}
	if mode != OperatorModeEnforce && mode != OperatorModeShadow {
		return "", errors.New("config invalid: mode: must be enforce or shadow")
	}
	if len(file.Tools) == 0 {
		return "", errors.New("config invalid: tools: at least one tool required")
	}
	if err := checkToolMappings(file.Tools); err != nil {
		return "", err
	}
	for i, mapping := range file.Tools {
		if err := checkToolMapping(i, mapping); err != nil {
			return "", err
		}
	}
	for _, item := range []struct {
		field string
		value string
	}{
		{"delegations", file.Delegations},
		{"profile", file.Profile},
		{"root_key", file.RootKey},
		{"signer_key", file.SignerKey},
	} {
		if item.value == "" {
			return "", fmt.Errorf("config invalid: %s: file path required", item.field)
		}
		if _, err := os.Stat(item.value); err != nil {
			return "", fmt.Errorf("config invalid: %s: cannot read file: %v", item.field, err)
		}
	}
	if _, err := LoadMCPWrapper(path); err != nil {
		return "", fmt.Errorf("config invalid: delegations/profile/keys: %w", err)
	}
	fleet := file.Fleet
	if fleet == "" {
		fleet = "default"
	}
	toolWord := "tools"
	if len(file.Tools) == 1 {
		toolWord = "tool"
	}
	return fmt.Sprintf("config ok: %d %s, mode %s, fleet %s", len(file.Tools), toolWord, mode, fleet), nil
}

func checkToolMapping(index int, mapping ToolMapping) error {
	label := fmt.Sprintf("tools[%d]", index)
	if mapping.Name != "" {
		label = fmt.Sprintf("tools[%d] (%s)", index, mapping.Name)
	}
	required := []struct {
		field string
		value string
	}{
		{"name", mapping.Name},
		{"action", mapping.Action},
		{"system", mapping.System},
		{"resource_type", mapping.ResourceType},
		{"stage", mapping.Stage},
		{"provenance", mapping.Provenance},
		{"credential_env", mapping.CredentialEnv},
	}
	for _, item := range required {
		if item.value == "" {
			return fmt.Errorf("config invalid: %s: %s is required", label, item.field)
		}
	}
	if !StageIsValid(mapping.Stage) {
		return fmt.Errorf("config invalid: %s: stage must be one of plan, read, write, side_effect", label)
	}
	if mapping.Provenance != ProvenanceTrusted && mapping.Provenance != ProvenanceUntrusted {
		return fmt.Errorf("config invalid: %s: provenance must be trusted or untrusted", label)
	}
	if !envNamePattern.MatchString(mapping.CredentialEnv) {
		return fmt.Errorf("config invalid: %s: credential_env must be an environment variable name", label)
	}
	if len(mapping.AllowedArgs) == 0 {
		return fmt.Errorf("config invalid: %s: allowed_args must not be empty", label)
	}
	for _, arg := range mapping.AllowedArgs {
		if arg == "" {
			return fmt.Errorf("config invalid: %s: allowed_args must not contain empty names", label)
		}
	}
	if mapping.Stage == StageSideEffect && mapping.DownstreamURL == "" {
		return fmt.Errorf("config invalid: %s: downstream_url is required for side_effect tools", label)
	}
	if !toolNamePattern.MatchString(mapping.Name) {
		return fmt.Errorf("config invalid: %s: name must match ^[a-z][a-z0-9_]*$ and be <=64 chars", label)
	}
	if len(mapping.Name) > 64 {
		return fmt.Errorf("config invalid: %s: name must be <=64 chars", label)
	}
	// Empty effect is filled fail-closed at load (stage-aware default in
	// NewMCPWrapper); config-check only refuses out-of-set values so the
	// diagnostic surface agrees with the loader.
	if !validEffectClass(mapping.Effect) {
		return fmt.Errorf("config invalid: %s: effect class %q not in closed set (read|write|spend|deploy|delete|export|privilege)", label, mapping.Effect)
	}
	return nil
}

func checkToolMappings(mappings []ToolMapping) error {
	seen := make(map[string]int, len(mappings))
	for i, m := range mappings {
		if prev, ok := seen[m.Name]; ok {
			return fmt.Errorf("config invalid: tools[%d] (%s): duplicate name also at tools[%d]", i, m.Name, prev)
		}
		seen[m.Name] = i
	}
	if len(mappings) > 50 {
		for i, m := range mappings {
			prefix := ""
			if m.System != "" {
				prefix = strings.ReplaceAll(m.System, "-", "_") + "__"
			}
			if !strings.HasPrefix(m.Name, prefix) {
				return fmt.Errorf("config invalid: tools[%d] (%s): for >50 tools, name must be namespaced as <system>__<tool> (expected prefix %q)", i, m.Name, prefix)
			}
		}
	}
	return nil
}
