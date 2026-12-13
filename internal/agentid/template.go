package agentid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Template is one signed starter configuration in the template library
// (design §9 Developer setup): a draft mandate plus tools registry that
// must verify against an explicitly trusted signer before use. The
// signature covers schema_version, name, description, mandate, and tools
// (never the signature itself).
type Template struct {
	SchemaVersion int            `json:"schema_version"`
	Name          string         `json:"name"`
	Description   string         `json:"description,omitempty"`
	Mandate       map[string]any `json:"mandate"`
	Tools         []ToolMapping  `json:"tools"`
	Signature     *Signature     `json:"signature,omitempty"`
}

const templateSchemaVersion = 1

// unsigned is the signed payload. It is normalized through JSON +
// DecodeJSON (json.Number) so in-memory values sign identically to values
// reloaded from disk, and so no float64 reaches the canonicalizer.
func (t Template) unsigned() map[string]any {
	out := map[string]any{
		"schema_version": t.SchemaVersion,
		"name":           t.Name,
		"mandate":        t.Mandate,
		"tools":          t.Tools,
	}
	if t.Description != "" {
		out["description"] = t.Description
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		return out
	}
	return AsMap(value)
}

// validate checks structural rules: version, name, a well-formed mandate,
// and at least one valid, uniquely named/actioned tool.
func (t Template) validate() error {
	if t.SchemaVersion != templateSchemaVersion {
		return fmt.Errorf("template: unsupported schema_version %d", t.SchemaVersion)
	}
	if t.Name == "" {
		return errors.New("template: name is required")
	}
	mandateRaw, err := json.Marshal(t.Mandate)
	if err != nil {
		return err
	}
	var mandate Mandate
	if err := json.Unmarshal(mandateRaw, &mandate); err != nil {
		return fmt.Errorf("template mandate: %w", err)
	}
	if err := validateMandate(&mandate); err != nil {
		return fmt.Errorf("template mandate: %w", err)
	}
	if len(t.Tools) == 0 {
		return errors.New("template: at least one tool is required")
	}
	names := map[string]bool{}
	actions := map[string]bool{}
	for i, tool := range t.Tools {
		if tool.Name == "" || tool.Action == "" || tool.System == "" {
			return fmt.Errorf("template tool[%d]: name, action, and system are required", i)
		}
		if !StageIsValid(tool.Stage) {
			return fmt.Errorf("template tool[%d] %q: invalid stage %q", i, tool.Name, tool.Stage)
		}
		if names[tool.Name] {
			return fmt.Errorf("template tool[%d]: duplicate tool name %q", i, tool.Name)
		}
		if actions[tool.Action] {
			return fmt.Errorf("template tool[%d]: duplicate action %q", i, tool.Action)
		}
		names[tool.Name] = true
		actions[tool.Action] = true
	}
	return nil
}

// LoadTemplate reads and structurally validates a template file. It does
// not verify the signature (VerifyTemplate does that with a trusted key).
func LoadTemplate(path string) (Template, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Template{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return Template{}, fmt.Errorf("template: %w", err)
	}
	if AsMap(value) == nil {
		return Template{}, errors.New("template: top level must be an object")
	}
	var template Template
	decoder := json.NewDecoder(bytes.NewReader(data))
	// Unknown fields are rejected: a template is a trust-bearing artifact,
	// so a misspelled or future field must fail loudly, not be ignored.
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&template); err != nil {
		return Template{}, fmt.Errorf("template: %w", err)
	}
	if err := template.validate(); err != nil {
		return Template{}, err
	}
	return template, nil
}

// SignTemplate signs the template with signer. It refuses an already
// signed template and an invalid one.
func SignTemplate(template *Template, signer Signer) error {
	if template == nil {
		return errors.New("template: nil")
	}
	if signer == nil {
		return errors.New("template: nil signer")
	}
	if template.Signature != nil {
		return errors.New("template is already signed")
	}
	if err := template.validate(); err != nil {
		return err
	}
	signature, err := signer.Sign(template.unsigned())
	if err != nil {
		return err
	}
	template.Signature = &signature
	return nil
}

// VerifyTemplate checks the template's signature against an explicitly
// trusted public key (PEM). There is no implicit trust: an unsigned
// template or an unknown key always fails. Signature.Kid is a label only:
// trust comes from the supplied PEM, never from the kid, so a mismatched
// kid cannot downgrade verification.
func VerifyTemplate(template Template, trustedPublicPEM string) error {
	if err := template.validate(); err != nil {
		return err
	}
	if template.Signature == nil {
		return errors.New("template is not signed")
	}
	if trustedPublicPEM == "" {
		return errors.New("template verification requires a trusted signer key")
	}
	if !VerifySignature(template.Signature.Alg, trustedPublicPEM, template.unsigned(), template.Signature.Value) {
		return fmt.Errorf("template signature invalid for kid %q (or key untrusted)", template.Signature.Kid)
	}
	return nil
}

// UseTemplate verifies the template against the trusted key, then writes
// mandate.json and tools.json into outDir for a later `agentid compile`.
func UseTemplate(template Template, trustedPublicPEM, outDir string) error {
	if err := VerifyTemplate(template, trustedPublicPEM); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	mandateData, err := json.MarshalIndent(template.Mandate, "", "  ")
	if err != nil {
		return err
	}
	toolsData, err := json.MarshalIndent(template.Tools, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "mandate.json"), append(mandateData, '\n'), 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "tools.json"), append(toolsData, '\n'), 0o644)
}
