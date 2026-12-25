package agentid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// loadApproverRegistryFile reads a runtime approver registry document
// ({id, version, entries}) and validates the fields the pin names. Unknown
// members are kept: they are covered by the digest, never dropped.
func loadApproverRegistryFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, fmt.Errorf("approver registry %s: %w", path, err)
	}
	doc := AsMap(value)
	if doc == nil {
		return nil, fmt.Errorf("approver registry %s: the document must be a JSON object", path)
	}
	if id, _ := doc["id"].(string); id == "" {
		return nil, fmt.Errorf("approver registry %s: id is required", path)
	}
	version, err := intField(doc, "version")
	if err != nil {
		return nil, fmt.Errorf("approver registry %s: %w", path, err)
	}
	if version < 1 {
		return nil, fmt.Errorf("approver registry %s: version must be a positive integer", path)
	}
	if _, ok := doc["entries"].([]any); !ok {
		return nil, fmt.Errorf("approver registry %s: entries must be an array", path)
	}
	return doc, nil
}

// approverRegistryDigest is the value a mandate pins in
// approver_registry.digest: SHA-256 over the canonical JSON of the whole
// registry document (id, version and entries), so any content, id or version
// change is a different pin while formatting and key order are not.
func approverRegistryDigest(doc map[string]any) (string, error) {
	data, err := CanonicalJSON(doc)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// registryRefFromDoc converts the decoded approver_registry member back into
// its typed form; absent is nil.
func registryRefFromDoc(raw any) (*RegistryRef, error) {
	if raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}
	var ref RegistryRef
	if err := json.Unmarshal(data, &ref); err != nil {
		return nil, fmt.Errorf("approver_registry: %w", err)
	}
	return &ref, nil
}

// loadVerifiedApproverRegistry reads the runtime approver registry document
// ONCE, verifies its canonical digest against the mandate pin (P1-R11), and
// returns identity -> role and identity -> public key from the verified bytes.
// Every malformed entry fails closed. With no source it returns nil maps.
func loadVerifiedApproverRegistry(pinned *RegistryRef, sourcePath string) (map[string]string, map[string]string, error) {
	if sourcePath == "" {
		return nil, nil, nil
	}
	doc, err := loadApproverRegistryFile(sourcePath)
	if err != nil {
		return nil, nil, err
	}
	digest, err := approverRegistryDigest(doc)
	if err != nil {
		return nil, nil, err
	}
	if pinned == nil {
		return nil, nil, fmt.Errorf("approver registry %s is configured but the mandate pins no approver_registry (P1-R11)", sourcePath)
	}
	if digest != pinned.Digest {
		return nil, nil, fmt.Errorf("approver registry digest mismatch: %s digests to %s but the mandate pins %s for %s version %d (P1-R11)", sourcePath, digest, pinned.Digest, pinned.ID, pinned.Version)
	}
	roles := map[string]string{}
	keys := map[string]string{}
	seen := map[string]bool{}
	for i, raw := range AsSlice(doc["entries"]) {
		entry := AsMap(raw)
		if entry == nil {
			return nil, nil, fmt.Errorf("approver registry %s: entries[%d] must be an object", sourcePath, i)
		}
		id, ok := entry["id"].(string)
		if !ok || strings.TrimSpace(id) == "" {
			return nil, nil, fmt.Errorf("approver registry %s: entries[%d].id is required", sourcePath, i)
		}
		if seen[id] {
			return nil, nil, fmt.Errorf("approver registry %s: duplicate entry id %q", sourcePath, id)
		}
		seen[id] = true
		if roleRaw, present := entry["role"]; present && roleRaw != nil {
			role, ok := roleRaw.(string)
			if !ok || strings.TrimSpace(role) == "" {
				return nil, nil, fmt.Errorf("approver registry %s: entries[%d].role must be a non-empty string", sourcePath, i)
			}
			roles[id] = role
		}
		if keyRaw, present := entry["public_key"]; present && keyRaw != nil {
			key, ok := keyRaw.(string)
			if !ok || strings.TrimSpace(key) == "" {
				return nil, nil, fmt.Errorf("approver registry %s: entries[%d].public_key must be a non-empty string", sourcePath, i)
			}
			if _, err := ParsePublicPEM([]byte(key)); err != nil {
				return nil, nil, fmt.Errorf("approver registry %s: entries[%d].public_key is not a valid public key: %w", sourcePath, i, err)
			}
			keys[id] = key
		}
	}
	return roles, keys, nil
}

// checkApproverRegistryPin enforces P1-R11 at the gate: when a runtime
// registry source is configured, its canonical digest must equal the digest
// pinned in the signed mandate. With no source the pin still travels in the
// signed mandate and bundle digest; it is carried but not compared.
func checkApproverRegistryPin(pinned *RegistryRef, sourcePath string) error {
	_, _, err := loadVerifiedApproverRegistry(pinned, sourcePath)
	return err
}

// loadStringMapFile reads a JSON object of string values (approver key/role maps).
func loadStringMapFile(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	doc := AsMap(value)
	if doc == nil {
		return nil, fmt.Errorf("%s: the document must be a JSON object", path)
	}
	out := map[string]string{}
	for key, raw := range doc {
		text, ok := raw.(string)
		if !ok || key == "" || text == "" {
			return nil, fmt.Errorf("%s: every entry needs a non-empty string key and value", path)
		}
		out[key] = text
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: must contain at least one entry", path)
	}
	return out, nil
}
