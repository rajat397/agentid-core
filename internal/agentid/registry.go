package agentid

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ToolRegistration is the signed registration record (P16 §P16.3). State is
// derived: tombstoned_at set -> tombstoned; last record for a tool with a
// schema digest differing from the active digest -> drifted.
type ToolRegistration struct {
	HarnessID      string     `json:"harness_id"`
	Server         string     `json:"server"`
	ToolName       string     `json:"tool_name"`
	SchemaDigest   string     `json:"schema_digest"`
	ManifestDigest string     `json:"manifest_digest"`
	Effect         string     `json:"effect_class"`
	Stage          string     `json:"stage"`
	Source         string     `json:"source"`
	Provenance     string     `json:"provenance"`
	APIScopes      []string   `json:"api_scopes,omitempty"`
	DiscoveredAt   string     `json:"discovered_at"`
	TombstonedAt   string     `json:"tombstoned_at,omitempty"`
	Signature      *Signature `json:"signature,omitempty"`
}

// registrationBody is the signed canonical body of a registration.
func (r ToolRegistration) registrationBody() map[string]any {
	return map[string]any{
		"harness_id": r.HarnessID, "server": r.Server, "tool_name": r.ToolName,
		"schema_digest": r.SchemaDigest, "manifest_digest": r.ManifestDigest,
		"effect_class": r.Effect, "stage": r.Stage, "source": r.Source,
		"provenance": r.Provenance, "api_scopes": r.APIScopes,
		"discovered_at": r.DiscoveredAt,
	}
}

func (r ToolRegistration) key() string {
	return r.HarnessID + "|" + r.Server + "|" + r.ToolName
}

// RegistrationStore is an append-only in-memory (+optional file) inventory
// of tool registrations with drift/tombstone states (P16-R01/R06/R08/R09).
type RegistrationStore struct {
	mu        sync.Mutex
	path      string
	records   []ToolRegistration
	drifted   map[string]string // key -> drifted schema digest
	active    map[string]ToolRegistration
	byKeyList map[string][]int
}

// NewRegistrationStore creates a store; when dir is non-empty it loads
// <dir>/registrations.json if present and persists mutations there.
func NewRegistrationStore(dir string) *RegistrationStore {
	store := &RegistrationStore{
		drifted:   map[string]string{},
		active:    map[string]ToolRegistration{},
		byKeyList: map[string][]int{},
	}
	if dir != "" {
		store.path = filepath.Join(dir, "registrations.json")
		if data, err := readBoundedFile(store.path, maxBundleBytes); err == nil {
			if value, derr := DecodeJSON(data); derr == nil {
				for _, raw := range AsSlice(value) {
					var rec ToolRegistration
					if err := decodeRegistration(AsMap(raw), &rec); err == nil {
						store.appendLocked(rec)
					}
				}
			}
		}
	}
	return store
}

func decodeRegistration(m map[string]any, rec *ToolRegistration) error {
	rec.HarnessID = stringField(m, "harness_id")
	rec.Server = stringField(m, "server")
	rec.ToolName = stringField(m, "tool_name")
	rec.SchemaDigest = stringField(m, "schema_digest")
	rec.ManifestDigest = stringField(m, "manifest_digest")
	rec.Effect = stringField(m, "effect_class")
	rec.Stage = stringField(m, "stage")
	rec.Source = stringField(m, "source")
	rec.Provenance = stringField(m, "provenance")
	rec.DiscoveredAt = stringField(m, "discovered_at")
	rec.TombstonedAt = stringField(m, "tombstoned_at")
	for _, scope := range AsSlice(m["api_scopes"]) {
		rec.APIScopes = append(rec.APIScopes, stringValue(scope))
	}
	if sig := AsMap(m["signature"]); len(sig) > 0 {
		value := signatureFromMap(sig)
		rec.Signature = &value
	}
	return nil
}

func (s *RegistrationStore) appendLocked(rec ToolRegistration) {
	s.records = append(s.records, rec)
	idx := len(s.records) - 1
	s.byKeyList[rec.key()] = append(s.byKeyList[rec.key()], idx)
	if rec.TombstonedAt == "" {
		if _, drifted := s.drifted[rec.key()]; !drifted {
			s.active[rec.key()] = rec
		}
	} else {
		delete(s.active, rec.key())
	}
}

// Apply registers (or re-registers) a tool. A schema-digest change against
// the active record marks the tool drifted (blocked) until the same new
// digest registers again (reclassification, P16-R06). Signed records must
// verify against trustedKeys (TL-E004); unsigned auto records apply with
// untrusted provenance only.
func (s *RegistrationStore) Apply(rec ToolRegistration, trustedKeys map[string]string) error {
	if rec.Effect != "" && !validEffectClass(rec.Effect) {
		return fmt.Errorf("TL-E002: effect class %q not in closed set", rec.Effect)
	}
	if rec.SchemaDigest == "" {
		return fmt.Errorf("TL-E001: registration without schema digest refused")
	}
	if rec.Signature != nil {
		material := trustedKeys[rec.Signature.Kid]
		if material == "" || !VerifySignature(rec.Signature.Alg, material, rec.registrationBody(), rec.Signature.Value) {
			return fmt.Errorf("TL-E004: registration signature invalid or untrusted key")
		}
		rec.Provenance = ProvenanceTrusted
	}
	if rec.DiscoveredAt == "" {
		rec.DiscoveredAt = time.Now().UTC().Format(timeLayout)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := rec.key()
	if current, ok := s.active[key]; ok && current.SchemaDigest != rec.SchemaDigest {
		if _, already := s.drifted[key]; !already {
			s.drifted[key] = rec.SchemaDigest
			delete(s.active, key)
			s.appendLocked(rec) // drift-marker record retained in inventory
			return s.persistLocked()
		}
	}
	if _, drifted := s.drifted[key]; drifted {
		if s.drifted[key] == rec.SchemaDigest {
			// Second sighting at the new digest: reclassified active.
			delete(s.drifted, key)
			s.appendLocked(rec)
			return s.persistLocked()
		}
		// Still drifting at a third digest: stay blocked, update marker.
		s.drifted[key] = rec.SchemaDigest
		s.appendLocked(rec)
		return s.persistLocked()
	}
	if current, ok := s.active[key]; ok && current.SchemaDigest == rec.SchemaDigest {
		return nil // idempotent re-registration at same digest
	}
	s.appendLocked(rec)
	return s.persistLocked()
}

// Tombstone marks the active registration for a tool as removed (P16-R09):
// inventory retains history; reappearance registers anew via Apply.
func (s *RegistrationStore) Tombstone(harnessID, server, toolName, at string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := harnessID + "|" + server + "|" + toolName
	current, ok := s.active[key]
	if !ok {
		if _, drifted := s.drifted[key]; !drifted {
			return nil // already gone; idempotent
		}
		delete(s.drifted, key)
	}
	current.TombstonedAt = at
	s.records = append(s.records, current)
	s.byKeyList[key] = append(s.byKeyList[key], len(s.records)-1)
	delete(s.active, key)
	return s.persistLocked()
}

// IsDrifted reports whether the tool is blocked pending reclassification.
func (s *RegistrationStore) IsDrifted(harnessID, server, toolName string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.drifted[harnessID+"|"+server+"|"+toolName]
	return ok
}

// Active returns non-drifted, non-tombstoned registrations.
func (s *RegistrationStore) Active() []ToolRegistration {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ToolRegistration, 0, len(s.active))
	for _, rec := range s.active {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// Inventory returns every record including drifted/tombstoned history.
func (s *RegistrationStore) Inventory() []ToolRegistration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]ToolRegistration{}, s.records...)
}

func (s *RegistrationStore) persistLocked() error {
	if s.path == "" {
		return nil
	}
	items := make([]any, 0, len(s.records))
	for _, rec := range s.records {
		m := map[string]any{
			"harness_id": rec.HarnessID, "server": rec.Server, "tool_name": rec.ToolName,
			"schema_digest": rec.SchemaDigest, "manifest_digest": rec.ManifestDigest,
			"effect_class": rec.Effect, "stage": rec.Stage, "source": rec.Source,
			"provenance": rec.Provenance, "discovered_at": rec.DiscoveredAt,
			"tombstoned_at": rec.TombstonedAt,
		}
		if len(rec.APIScopes) > 0 {
			m["api_scopes"] = rec.APIScopes
		}
		if rec.Signature != nil {
			m["signature"] = map[string]any{"alg": rec.Signature.Alg, "kid": rec.Signature.Kid, "value": rec.Signature.Value}
		}
		items = append(items, m)
	}
	data, err := CanonicalJSON(items)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

var _ = strings.Contains
