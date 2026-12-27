package agentid

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// ReputationFile is a signed, digest-pinned package/URL reputation
// list consumed by the gate pre-policy (R7 slices c/d). The security
// owner signs it; the gate verifies against explicitly trusted keys
// (no implicit trust, kid is a label). Deny entries block matching
// calls with a receipted reputation_denied; allow entries are scoped
// exception records (appeals): they must carry an expiry (and may pin
// a version) so an appeal can never become a standing allow.
type ReputationFile struct {
	SchemaVersion int               `json:"schema_version"`
	Entries       []ReputationEntry `json:"entries"`
	Signature     *Signature        `json:"signature,omitempty"`
}

type ReputationEntry struct {
	Pattern   string `json:"pattern"`
	Kind      string `json:"kind"`    // package | url
	Verdict   string `json:"verdict"` // deny | allow (exception)
	Version   string `json:"version,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
}

func (f *ReputationFile) unsigned() map[string]any {
	raw, err := json.Marshal(f.Entries)
	if err != nil {
		return map[string]any{"schema_version": f.SchemaVersion, "entries": []any{}}
	}
	return map[string]any{
		"schema_version": f.SchemaVersion,
		"entries":        AsSlice(mustDecodeJSONValue(raw)),
	}
}

func (f *ReputationFile) validate() error {
	if f == nil {
		return errors.New("reputation file is nil")
	}
	if f.SchemaVersion != 1 {
		return fmt.Errorf("reputation: unsupported schema_version %d", f.SchemaVersion)
	}
	for i, e := range f.Entries {
		if e.Pattern == "" {
			return fmt.Errorf("reputation: entries[%d] pattern is required", i)
		}
		if e.Kind != "package" && e.Kind != "url" {
			return fmt.Errorf("reputation: entries[%d] kind %q must be package or url", i, e.Kind)
		}
		if e.Verdict != "deny" && e.Verdict != "allow" {
			return fmt.Errorf("reputation: entries[%d] verdict %q must be deny or allow", i, e.Verdict)
		}
		if e.Verdict == "allow" {
			if e.Version == "" {
				return fmt.Errorf("reputation: entries[%d] allow (exception) requires a version pin — unversioned appeals widen by name alone", i)
			}
			if e.ExpiresAt == "" {
				return fmt.Errorf("reputation: entries[%d] allow (exception) requires expires_at — appeals never stand permanently", i)
			}
			if _, err := time.Parse(timeLayout, e.ExpiresAt); err != nil {
				return fmt.Errorf("reputation: entries[%d] expires_at: %w", i, err)
			}
		}
	}
	return nil
}

// SignReputationFile signs the file with signer. It refuses an already
// signed file and an invalid one.
func SignReputationFile(file *ReputationFile, signer Signer) error {
	if file == nil || signer == nil {
		return errors.New("reputation: nil file or signer")
	}
	if file.Signature != nil {
		return errors.New("reputation file is already signed")
	}
	if err := file.validate(); err != nil {
		return err
	}
	signature, err := signer.Sign(file.unsigned())
	if err != nil {
		return err
	}
	file.Signature = &signature
	return nil
}

// VerifyReputationFile checks the file signature against an explicitly
// trusted public key (PEM). No implicit trust.
func VerifyReputationFile(file *ReputationFile, trustedPublicPEM string) error {
	if file == nil {
		return errors.New("reputation: nil file")
	}
	if err := file.validate(); err != nil {
		return err
	}
	if file.Signature == nil {
		return errors.New("reputation file is not signed")
	}
	if trustedPublicPEM == "" {
		return errors.New("reputation verification requires a trusted signer key")
	}
	if !VerifySignature(file.Signature.Alg, trustedPublicPEM, file.unsigned(), file.Signature.Value) {
		return fmt.Errorf("reputation signature invalid for kid %q (or key untrusted)", file.Signature.Kid)
	}
	return nil
}

// LoadReputationFile reads, strictly decodes, validates, and verifies
// a reputation file against kid→PEM trusted keys. Any failure is an
// error (the gate fails closed at load).
func LoadReputationFile(path string, trustedKeys map[string]string) (*ReputationFile, error) {
	data, err := readBoundedFile(path, maxBundleBytes)
	if err != nil {
		return nil, err
	}
	// Strict first pass (duplicate keys / trailing data refused by
	// the project decoder), then the unknown-field-strict struct pass.
	if _, err := DecodeJSON(data); err != nil {
		return nil, fmt.Errorf("reputation: %w", err)
	}
	var file ReputationFile
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("reputation: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("reputation: trailing data after first JSON document")
	}
	if err := file.validate(); err != nil {
		return nil, err
	}
	if file.Signature == nil {
		return nil, errors.New("reputation file is not signed")
	}
	pemKey, ok := trustedKeys[file.Signature.Kid]
	if !ok || pemKey == "" {
		return nil, fmt.Errorf("reputation: no trusted key for kid %q", file.Signature.Kid)
	}
	if err := VerifyReputationFile(&file, pemKey); err != nil {
		return nil, err
	}
	return &file, nil
}

// splitNameVersion splits "name@version" / "name==version" candidates;
// scoped names (@scope/name@1.0) split at the last separator.
func splitNameVersion(candidate string) (name, version string) {
	for _, sep := range []string{"@", "==", "="} {
		if idx := strings.LastIndex(candidate, sep); idx > 0 {
			suffix := candidate[idx+len(sep):]
			if suffix != "" && !strings.Contains(suffix, "/") {
				return candidate[:idx], suffix
			}
		}
	}
	return candidate, ""
}

// reputationKindMatches enforces entry kind at match time: url
// entries only match URL-shaped candidates (containing "://"),
// package entries only non-URL candidates — a cross-kind entry can
// neither deny nor except the other shape.
func reputationKindMatches(kind, candidate string) bool {
	isURL := strings.Contains(candidate, "://")
	switch kind {
	case "url":
		return isURL
	case "package":
		return !isURL
	default:
		return false
	}
}

func reputationPatternMatches(pattern, candidate string) bool {
	if strings.Contains(pattern, "*") {
		if ok, err := path.Match(pattern, candidate); err == nil && ok {
			return true
		}
		name, _ := splitNameVersion(candidate)
		ok, err := path.Match(pattern, name)
		return err == nil && ok
	}
	name, _ := splitNameVersion(candidate)
	return candidate == pattern || name == pattern
}

// ReputationDenied reports whether any candidate is denied by the
// file and not covered by a live scoped exception. Returns the
// matched deny pattern for the receipt.
func (f *ReputationFile) ReputationDenied(candidates []string, now time.Time) (bool, string) {
	if f == nil {
		return false, ""
	}
	for _, candidate := range candidates {
		_, version := splitNameVersion(candidate)
		deniedBy := ""
		for _, e := range f.Entries {
			if e.Verdict != "deny" || !reputationKindMatches(e.Kind, candidate) || !reputationPatternMatches(e.Pattern, candidate) {
				continue
			}
			deniedBy = e.Pattern
			break
		}
		if deniedBy == "" {
			continue
		}
		excepted := false
		for _, e := range f.Entries {
			if e.Verdict != "allow" || !reputationKindMatches(e.Kind, candidate) || !reputationPatternMatches(e.Pattern, candidate) {
				continue
			}
			if e.Version != "" && e.Version != version {
				continue
			}
			expiry, err := time.Parse(timeLayout, e.ExpiresAt)
			if err != nil || !now.Before(expiry) {
				continue
			}
			excepted = true
			break
		}
		if !excepted {
			return true, deniedBy
		}
	}
	return false, ""
}

// collectStringLeaves flattens all string leaves of an arguments value
// (bounded), for reputation candidate scanning.
func collectStringLeaves(value any) []string {
	var out []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 8 || len(out) >= 200 {
			return
		}
		switch t := v.(type) {
		case string:
			out = append(out, t)
		case map[string]any:
			for _, item := range t {
				walk(item, depth+1)
			}
		case []any:
			for _, item := range t {
				walk(item, depth+1)
			}
		}
	}
	walk(value, 0)
	return out
}
