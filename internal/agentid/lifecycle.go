package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// P4-B/C lifecycle stores (P4-R06/R07/R10). Each store persists signed
// records in a caller-owned directory and re-reads at the gate so the next
// consequential call sees current state.
//
// P4-C trust rule: authority-ENABLING transitions (break-glass grant
// consumption, kill-switch re-enable, recertification clearing due) verify
// ONLY against pinned TrustedKeys; empty pins fail closed. A carried public
// key is never trusted for enabling. Kill-switch ACTIVATION is fail-safe
// (deny-only): when no pins are configured it may verify against the carried
// key so a self-asserted forged activation can only deny, never enable.

// verifyRecordSignature verifies against pinned keys when configured, else
// falls back to the carried public key. Use only for fail-safe deny-side
// records (kill activation). Never for enabling transitions.
func verifyRecordSignature(sig Signature, carriedPublic string, trusted map[string]string, body any) error {
	if sig.Value == "" || sig.Kid == "" {
		return errors.New("record signature missing")
	}
	if len(trusted) > 0 {
		pem, ok := trusted[sig.Kid]
		if !ok {
			return fmt.Errorf("record signer %q is not a trusted key", sig.Kid)
		}
		if carriedPublic != "" && !SamePublicKey(carriedPublic, pem) {
			return errors.New("carried signer public key does not match pinned key")
		}
		if !VerifySignature(sig.Alg, pem, body, sig.Value) {
			return errors.New("record signature invalid")
		}
		return nil
	}
	if carriedPublic == "" {
		return errors.New("record carries no signer public key and no trusted keys are configured")
	}
	if !VerifySignature(sig.Alg, carriedPublic, body, sig.Value) {
		return errors.New("record signature invalid")
	}
	return nil
}

// verifyRecordSignaturePinned verifies ONLY against pinned trusted keys.
// Empty pins or a missing/mismatched key fails closed.
func verifyRecordSignaturePinned(sig Signature, carriedPublic string, trusted map[string]string, body any) error {
	if sig.Value == "" || sig.Kid == "" {
		return errors.New("record signature missing")
	}
	if len(trusted) == 0 {
		return errors.New("no pinned trusted keys configured (fail closed)")
	}
	pem, ok := trusted[sig.Kid]
	if !ok {
		return fmt.Errorf("record signer %q is not a trusted key", sig.Kid)
	}
	if carriedPublic != "" && !SamePublicKey(carriedPublic, pem) {
		return errors.New("carried signer public key does not match pinned key")
	}
	if !VerifySignature(sig.Alg, pem, body, sig.Value) {
		return errors.New("record signature invalid")
	}
	return nil
}

func trustedSignerPublic(signer Signer, trusted map[string]string) (string, error) {
	pub, err := signerPublicOf(signer)
	if err != nil {
		return "", err
	}
	if len(trusted) == 0 {
		return "", errors.New("no pinned trusted keys configured (fail closed)")
	}
	pem, ok := trusted[signer.Kid()]
	if !ok || !SamePublicKey(pem, pub) {
		return "", fmt.Errorf("signer %q is not a pinned trusted key", signer.Kid())
	}
	return pub, nil
}

func verifyBreakGlassSignatures(sigs []BreakGlassSignature, body map[string]any, trusted map[string]string) error {
	if len(trusted) == 0 {
		return errors.New("no pinned trusted keys configured (fail closed)")
	}
	if len(sigs) < 2 {
		return errors.New("LC-E008: break-glass grant requires two distinct signatures")
	}
	kids := map[string]bool{}
	pubs := map[string]bool{}
	idents := map[string]bool{}
	for _, sig := range sigs {
		if sig.Identity == "" {
			return errors.New("LC-E008: break-glass signature missing identity")
		}
		authKid := sig.Signature.Kid
		if authKid == "" {
			return errors.New("LC-E008: break-glass signature missing authenticated kid")
		}
		if sig.Kid != "" && sig.Kid != authKid {
			return fmt.Errorf("LC-E008: break-glass outer kid %q does not match signature kid %q", sig.Kid, authKid)
		}
		pem, ok := trusted[authKid]
		if !ok {
			return fmt.Errorf("LC-E008: break-glass signer %q is not a trusted key", authKid)
		}
		pub := sig.PublicKey
		if pub == "" {
			pub = pem
		}
		if !SamePublicKey(pub, pem) {
			return fmt.Errorf("LC-E008: break-glass signer %q key does not match pinned key", authKid)
		}
		fp, err := CanonicalPublicKeyFingerprint(pem)
		if err != nil {
			return fmt.Errorf("LC-E008: break-glass signer %q pinned key invalid: %w", authKid, err)
		}
		if kids[authKid] || pubs[fp] || idents[sig.Identity] {
			return errors.New("LC-E008: break-glass signatures must be distinct keys and identities")
		}
		kids[authKid] = true
		pubs[fp] = true
		idents[sig.Identity] = true
		if err := verifyRecordSignaturePinned(sig.Signature, pub, trusted, body); err != nil {
			return fmt.Errorf("break-glass signature by %q invalid: %w", sig.Identity, err)
		}
	}
	return nil
}

func signerPublicOf(signer Signer) (string, error) {
	if signer == nil {
		return "", errors.New("a signer is required")
	}
	return signer.PublicKey(signer.Kid())
}

func principalBody(p PrincipalRef) map[string]any { return p.ToMap() }

// --- Kill switches (P4-R07) --------------------------------------------------

// KillSwitchRecord is one signed kill-switch state for a scope. State is
// "active" or "re_enabled"; the activation fields are retained after
// re-enable so the record itself is the audit trail.
type KillSwitchRecord struct {
	Scope        string        `json:"scope"`
	State        string        `json:"state"`
	ActivatedBy  PrincipalRef  `json:"activated_by"`
	ActivatedAt  time.Time     `json:"activated_at"`
	ReEnabledBy  *PrincipalRef `json:"re_enabled_by,omitempty"`
	ReEnabledAt  *time.Time    `json:"re_enabled_at,omitempty"`
	ReceiptID    string        `json:"receipt_id"`
	Signature    Signature     `json:"signature"`
	SignerPublic string        `json:"signer_public"`
}

func (r KillSwitchRecord) body() map[string]any {
	body := map[string]any{
		"scope": r.Scope, "state": r.State,
		"activated_by": principalBody(r.ActivatedBy),
		"activated_at": r.ActivatedAt.Format(time.RFC3339),
	}
	if r.ReEnabledBy != nil {
		body["re_enabled_by"] = principalBody(*r.ReEnabledBy)
	}
	if r.ReEnabledAt != nil {
		body["re_enabled_at"] = r.ReEnabledAt.Format(time.RFC3339)
	}
	return body
}

func killSwitchReceiptID(r KillSwitchRecord) string {
	data, err := CanonicalJSON(map[string]any{"body": r.body(), "signature": r.Signature})
	if err != nil {
		return ""
	}
	return "ks_" + DigestSHA256(data)[:16]
}

// KillSwitchStore persists signed kill-switch records. Dir empty keeps them
// in memory (tests). TrustedKeys, when set, pins the acceptable signer keys.
type KillSwitchStore struct {
	Dir         string
	TrustedKeys map[string]string

	mu      sync.Mutex
	now     func() time.Time
	records []KillSwitchRecord
}

func NewKillSwitchStore(dir string, trustedKeys map[string]string) *KillSwitchStore {
	s := &KillSwitchStore{Dir: dir, TrustedKeys: trustedKeys, now: dateTimeNow}
	records, err := s.loadFromDisk()
	if err == nil {
		s.records = records
	}
	return s
}

func (s *KillSwitchStore) path() string { return filepath.Join(s.Dir, "kill-switches.json") }

type killSwitchDoc struct {
	Records []KillSwitchRecord `json:"records"`
}

func (s *KillSwitchStore) loadFromDisk() ([]KillSwitchRecord, error) {
	if s.Dir == "" {
		return s.records, nil
	}
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc killSwitchDoc
	if err := DecodeJSONInto(data, &doc); err != nil {
		return nil, fmt.Errorf("kill-switch state unreadable: %w", err)
	}
	return doc.Records, nil
}

func (s *KillSwitchStore) saveLocked(records []KillSwitchRecord) error {
	if s.Dir == "" {
		s.records = records
		return nil
	}
	data, err := json.Marshal(killSwitchDoc{Records: records})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(s.path(), data, 0o600); err != nil {
		return err
	}
	s.records = records
	return nil
}

// loadLocked re-reads the persisted state when Dir-backed so an activation
// is visible at the next call. Caller holds mu.
func (s *KillSwitchStore) loadLocked() ([]KillSwitchRecord, error) {
	return s.loadFromDisk()
}

func validateKillScope(scope string) error {
	switch {
	case scope == "fleet":
		return nil
	case strings.HasPrefix(scope, "agent:") && strings.TrimSpace(strings.TrimPrefix(scope, "agent:")) != "":
		return nil
	case strings.HasPrefix(scope, "mandate:") && strings.TrimSpace(strings.TrimPrefix(scope, "mandate:")) != "":
		return nil
	default:
		return fmt.Errorf("kill switch scope %q must be agent:<id>, mandate:<digest> or fleet", scope)
	}
}

// Activate signs and persists an active kill switch for scope.
func (s *KillSwitchStore) Activate(scope string, by PrincipalRef, signer Signer) (KillSwitchRecord, error) {
	if err := validateKillScope(scope); err != nil {
		return KillSwitchRecord{}, err
	}
	if err := by.validate(); err != nil {
		return KillSwitchRecord{}, err
	}
	pub, err := signerPublicOf(signer)
	if err != nil {
		return KillSwitchRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadLocked()
	if err != nil {
		return KillSwitchRecord{}, err
	}
	for _, r := range records {
		if r.Scope == scope && r.State == "active" {
			return KillSwitchRecord{}, fmt.Errorf("kill switch %q is already active", scope)
		}
	}
	rec := KillSwitchRecord{Scope: scope, State: "active", ActivatedBy: by,
		ActivatedAt: s.now().UTC(), SignerPublic: pub}
	sig, err := signer.Sign(rec.body())
	if err != nil {
		return KillSwitchRecord{}, err
	}
	rec.Signature = sig
	rec.ReceiptID = killSwitchReceiptID(rec)
	records = append(records, rec)
	if err := s.saveLocked(records); err != nil {
		return KillSwitchRecord{}, err
	}
	return rec, nil
}

// ReEnable clears an active switch. Dual control (rotation-ceremony pattern):
// the re-enabler must be a distinct identity AND use a distinct key from the
// activator. Re-enable is authority-enabling, so it requires pinned trusted
// keys and a pinned signer (P4-C: no self-asserted carried keys).
func (s *KillSwitchStore) ReEnable(scope string, by PrincipalRef, signer Signer) (KillSwitchRecord, error) {
	if err := validateKillScope(scope); err != nil {
		return KillSwitchRecord{}, err
	}
	if err := by.validate(); err != nil {
		return KillSwitchRecord{}, err
	}
	pub, err := trustedSignerPublic(signer, s.TrustedKeys)
	if err != nil {
		return KillSwitchRecord{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadLocked()
	if err != nil {
		return KillSwitchRecord{}, err
	}
	idx := -1
	for i, r := range records {
		if r.Scope == scope && r.State == "active" {
			idx = i
		}
	}
	if idx < 0 {
		return KillSwitchRecord{}, fmt.Errorf("kill switch %q is not active", scope)
	}
	rec := records[idx]
	if err := verifyRecordSignaturePinned(rec.Signature, rec.SignerPublic, s.TrustedKeys, rec.body()); err != nil {
		return KillSwitchRecord{}, fmt.Errorf("active kill-switch record unverifiable against pinned keys: %w", err)
	}
	if by.Subject == rec.ActivatedBy.Subject {
		return KillSwitchRecord{}, errors.New("re-enable requires an actor distinct from the activator")
	}
	// Distinctness is by authenticated key material as well as kid: two ids
	// aliased to the same key (in any PEM encoding) are the same key and cannot
	// satisfy dual control. The activator's key is derived from the pinned map
	// by the authenticated signature kid, never from the nullable carried field.
	activatorPEM, ok := s.TrustedKeys[rec.Signature.Kid]
	if !ok {
		return KillSwitchRecord{}, errors.New("active kill-switch record signer is not pinned")
	}
	if signer.Kid() == rec.Signature.Kid || SamePublicKey(pub, activatorPEM) {
		return KillSwitchRecord{}, errors.New("re-enable requires a key distinct from the activator's key")
	}
	now := s.now().UTC()
	rec.State = "re_enabled"
	rec.ReEnabledBy = &by
	rec.ReEnabledAt = &now
	rec.SignerPublic = pub
	sig, err := signer.Sign(rec.body())
	if err != nil {
		return KillSwitchRecord{}, err
	}
	rec.Signature = sig
	rec.ReceiptID = killSwitchReceiptID(rec)
	records[idx] = rec
	if err := s.saveLocked(records); err != nil {
		return KillSwitchRecord{}, err
	}
	return rec, nil
}

// Check reports the active switch covering any of agentIDs or the mandate
// digest (fleet covers all). Unreadable state or any record whose signature
// does not verify is an error: unknown state denies (LC-E006 at the gate).
func (s *KillSwitchStore) Check(agentIDs []string, mandateDigest string) (KillSwitchRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadLocked()
	if err != nil {
		return KillSwitchRecord{}, false, err
	}
	for _, r := range records {
		if err := verifyRecordSignature(r.Signature, r.SignerPublic, s.TrustedKeys, r.body()); err != nil {
			return KillSwitchRecord{}, false, fmt.Errorf("kill-switch record for %q unverifiable: %w", r.Scope, err)
		}
	}
	for _, r := range records {
		if r.State != "active" {
			continue
		}
		if killSwitchMatches(r.Scope, agentIDs, mandateDigest) {
			return r, true, nil
		}
	}
	return KillSwitchRecord{}, false, nil
}

func killSwitchMatches(scope string, agentIDs []string, mandateDigest string) bool {
	switch {
	case scope == "fleet":
		return true
	case strings.HasPrefix(scope, "agent:"):
		id := strings.TrimPrefix(scope, "agent:")
		for _, a := range agentIDs {
			if a == id {
				return true
			}
		}
	case strings.HasPrefix(scope, "mandate:"):
		return mandateDigest != "" && strings.TrimPrefix(scope, "mandate:") == mandateDigest
	}
	return false
}

// Records returns the stored records (ops surface).
func (s *KillSwitchStore) Records() []KillSwitchRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadLocked()
	if err != nil {
		return nil
	}
	out := make([]KillSwitchRecord, len(records))
	copy(out, records)
	return out
}

func killSwitchDir(s *KillSwitchStore) string {
	if s == nil {
		return ""
	}
	return s.Dir
}

// --- Break-glass (P4-R06) ----------------------------------------------------

// BreakGlassSignature is one distinct signer's signature over the grant body.
type BreakGlassSignature struct {
	Kid       string    `json:"kid"`
	Identity  string    `json:"identity"`
	PublicKey string    `json:"public_key"`
	Signature Signature `json:"signature"`
}

// BreakGlassGrant lifecycle: requested -> granted -> active -> expired ->
// review_pending -> closed. No other transition is accepted.
type BreakGlassGrant struct {
	ID              string                `json:"id"`
	Scope           string                `json:"scope"`
	Role            string                `json:"role,omitempty"`
	Justification   string                `json:"justification"`
	RequestedBy     PrincipalRef          `json:"requested_by"`
	State           string                `json:"state"`
	ExpiresAt       time.Time             `json:"expires_at"`
	Signatures      []BreakGlassSignature `json:"signatures,omitempty"`
	ReviewReceiptID string                `json:"review_receipt_id,omitempty"`
}

func (g BreakGlassGrant) body() map[string]any {
	return map[string]any{
		"id": g.ID, "scope": g.Scope, "role": g.Role, "justification": g.Justification,
		"requested_by": principalBody(g.RequestedBy),
		"expires_at":   g.ExpiresAt.Format(time.RFC3339),
	}
}

// BreakGlassSignatureFor signs one grant body as identity. Granting requires
// at least two signatures from distinct keys AND distinct identities.
func BreakGlassSignatureFor(signer Signer, identity string, grant BreakGlassGrant) (BreakGlassSignature, error) {
	if identity == "" {
		return BreakGlassSignature{}, errors.New("break-glass signature needs an identity")
	}
	pub, err := signerPublicOf(signer)
	if err != nil {
		return BreakGlassSignature{}, err
	}
	sig, err := signer.Sign(grant.body())
	if err != nil {
		return BreakGlassSignature{}, err
	}
	return BreakGlassSignature{Kid: sig.Kid, Identity: identity, PublicKey: pub, Signature: sig}, nil
}

// DefaultMaxBreakGlassTTL bounds how long one break-glass grant can stay
// active. A grant longer than this is refused at request time; deployments
// that need a different bound set BreakGlassStore.MaxTTL explicitly.
const DefaultMaxBreakGlassTTL = 24 * time.Hour

// LoadLifecycleTrustedKeys reads a JSON file mapping key id -> public PEM
// (the path named by mcp.json lifecycle_trusted_keys). Empty ids/materials and
// aliasing one key under two ids are rejected: distinctness is by key
// material, so an alias must never satisfy dual control.
func LoadLifecycleTrustedKeys(path string) (map[string]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, err
	}
	keys := map[string]string{}
	seen := map[string]string{}
	for kid, material := range AsMap(value) {
		pem := stringValue(material)
		if kid == "" || pem == "" {
			return nil, errors.New("lifecycle_trusted_keys entries need a non-empty key id and public PEM")
		}
		fp, err := CanonicalPublicKeyFingerprint(pem)
		if err != nil {
			return nil, fmt.Errorf("lifecycle_trusted_keys entry %q is not a valid public key: %w", kid, err)
		}
		if other, dup := seen[fp]; dup {
			return nil, fmt.Errorf("lifecycle_trusted_keys aliases one key under %q and %q", other, kid)
		}
		seen[fp] = kid
		keys[kid] = pem
	}
	if len(keys) == 0 {
		return nil, errors.New("lifecycle_trusted_keys must contain at least one key")
	}
	return keys, nil
}

// BreakGlassStore persists break-glass grants.
type BreakGlassStore struct {
	Dir         string
	TrustedKeys map[string]string
	MaxTTL      time.Duration

	mu     sync.Mutex
	now    func() time.Time
	grants map[string]*BreakGlassGrant
}

func NewBreakGlassStore(dir string, trustedKeys map[string]string) *BreakGlassStore {
	s := &BreakGlassStore{Dir: dir, TrustedKeys: trustedKeys, now: dateTimeNow,
		grants: map[string]*BreakGlassGrant{}}
	s.loadFromDiskLocked()
	return s
}

func (s *BreakGlassStore) path() string { return filepath.Join(s.Dir, "break-glass.json") }

type breakGlassDoc struct {
	Grants []BreakGlassGrant `json:"grants"`
}

func (s *BreakGlassStore) loadFromDiskLocked() error {
	if s.Dir == "" {
		return nil
	}
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		s.grants = map[string]*BreakGlassGrant{}
		return nil
	}
	if err != nil {
		s.grants = map[string]*BreakGlassGrant{}
		return fmt.Errorf("break-glass state unreadable: %w", err)
	}
	var doc breakGlassDoc
	if err := DecodeJSONInto(data, &doc); err != nil {
		s.grants = map[string]*BreakGlassGrant{}
		return fmt.Errorf("break-glass state unreadable: %w", err)
	}
	s.grants = map[string]*BreakGlassGrant{}
	for i := range doc.Grants {
		g := doc.Grants[i]
		s.grants[g.ID] = &g
	}
	return nil
}

func (s *BreakGlassStore) saveLocked() error {
	if s.Dir == "" {
		return nil
	}
	doc := breakGlassDoc{}
	for _, g := range s.grants {
		doc.Grants = append(doc.Grants, *g)
	}
	sort.Slice(doc.Grants, func(i, j int) bool { return doc.Grants[i].ID < doc.Grants[j].ID })
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(s.path(), data, 0o600)
}

// Get returns one persisted grant by id (ops/CLI surface).
func (s *BreakGlassStore) Get(id string) (BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	g, ok := s.grants[id]
	if !ok {
		return BreakGlassGrant{}, fmt.Errorf("unknown break-glass grant %q", id)
	}
	return *g, nil
}

// expireLocked applies the structural expiry transition. Caller holds mu.
func (s *BreakGlassStore) expireLocked(g *BreakGlassGrant) {
	if (g.State == "granted" || g.State == "active") && !s.now().Before(g.ExpiresAt) {
		g.State = "expired"
	}
}

// Request opens a grant in `requested`. Scope, role, justification and a
// future structural expiry within the maximum TTL are all required.
func (s *BreakGlassStore) Request(id, scope, role, justification string, by PrincipalRef, expiresAt time.Time) (BreakGlassGrant, error) {
	if id == "" || scope == "" || role == "" || justification == "" {
		return BreakGlassGrant{}, errors.New("break-glass grant needs id, scope, role and justification")
	}
	if err := by.validate(); err != nil {
		return BreakGlassGrant{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	if expiresAt.IsZero() || !expiresAt.After(s.now()) {
		return BreakGlassGrant{}, errors.New("LC-E005: break-glass grant needs a structural expiry in the future")
	}
	maxTTL := s.MaxTTL
	if maxTTL <= 0 {
		maxTTL = DefaultMaxBreakGlassTTL
	}
	if expiresAt.After(s.now().Add(maxTTL)) {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass grant expiry exceeds maximum TTL %s", maxTTL)
	}
	if _, exists := s.grants[id]; exists {
		return BreakGlassGrant{}, fmt.Errorf("break-glass grant %q already exists", id)
	}
	g := &BreakGlassGrant{ID: id, Scope: scope, Role: role, Justification: justification,
		RequestedBy: by, State: "requested", ExpiresAt: expiresAt.UTC()}
	s.grants[id] = g
	if err := s.saveLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	return *g, nil
}

// Grant verifies >=2 distinct-key, distinct-identity signatures and moves
// requested -> granted. One signature (or a duplicate) is LC-E008.
func (s *BreakGlassStore) Grant(id string, sigs []BreakGlassSignature) (BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	g, ok := s.grants[id]
	if !ok {
		return BreakGlassGrant{}, fmt.Errorf("unknown break-glass grant %q", id)
	}
	s.expireLocked(g)
	if g.State != "requested" {
		return BreakGlassGrant{}, fmt.Errorf("break-glass grant %q is %q, not requested", id, g.State)
	}
	if err := verifyBreakGlassSignatures(sigs, g.body(), s.TrustedKeys); err != nil {
		return BreakGlassGrant{}, err
	}
	g.Signatures = sigs
	g.State = "granted"
	if err := s.saveLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	return *g, nil
}

// Activate moves granted -> active. An expired grant is LC-E005 and can
// never be reactivated.
func (s *BreakGlassStore) Activate(id string) (BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	g, ok := s.grants[id]
	if !ok {
		return BreakGlassGrant{}, fmt.Errorf("unknown break-glass grant %q", id)
	}
	s.expireLocked(g)
	if g.State == "expired" || g.State == "review_pending" || g.State == "closed" {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass grant %q is %s and cannot be activated", id, g.State)
	}
	if g.State != "granted" {
		return BreakGlassGrant{}, fmt.Errorf("break-glass grant %q is %q, not granted", id, g.State)
	}
	g.State = "active"
	if err := s.saveLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	return *g, nil
}

// BeginReview moves expired -> review_pending.
func (s *BreakGlassStore) BeginReview(id string) (BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	g, ok := s.grants[id]
	if !ok {
		return BreakGlassGrant{}, fmt.Errorf("unknown break-glass grant %q", id)
	}
	s.expireLocked(g)
	if g.State != "expired" {
		return BreakGlassGrant{}, fmt.Errorf("break-glass grant %q is %q, not expired; review starts after expiry", id, g.State)
	}
	g.State = "review_pending"
	if err := s.saveLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	return *g, nil
}

// Close moves review_pending -> closed and requires the review receipt.
// Closing anything else (including an unreviewed expired grant) is LC-E005.
func (s *BreakGlassStore) Close(id, reviewReceiptID string) (BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	g, ok := s.grants[id]
	if !ok {
		return BreakGlassGrant{}, fmt.Errorf("unknown break-glass grant %q", id)
	}
	s.expireLocked(g)
	if g.State != "review_pending" {
		return BreakGlassGrant{}, fmt.Errorf("LC-E005: break-glass grant %q is %q; closure requires expiry and review", id, g.State)
	}
	if reviewReceiptID == "" {
		return BreakGlassGrant{}, errors.New("LC-E005: break-glass closure requires a review receipt")
	}
	g.State = "closed"
	g.ReviewReceiptID = reviewReceiptID
	if err := s.saveLocked(); err != nil {
		return BreakGlassGrant{}, err
	}
	return *g, nil
}

// ActiveFor returns the active grant covering the call context, or an
// LC-E005 error when a covering grant exists but is expired/unreviewed.
// Active grants are preferred: a stale or role-mismatched covering grant is
// reported only when no active matching grant exists. Nil, nil means no
// covering grant.
func (s *BreakGlassStore) ActiveFor(action, system string, agentIDs []string, mandateDigest string) (*BreakGlassGrant, error) {
	return s.ActiveForRole(action, system, "", agentIDs, mandateDigest)
}

// ActiveForRole is ActiveFor restricted to a grant role (the mandate's
// break_glass.role). With an empty role any active grant matches; otherwise a
// role-mismatched active grant is skipped in favour of a matching active grant.
func (s *BreakGlassStore) ActiveForRole(action, system, role string, agentIDs []string, mandateDigest string) (*BreakGlassGrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.loadFromDiskLocked(); err != nil {
		return nil, fmt.Errorf("LC-E005: break-glass state unverifiable: %w", err)
	}
	ids := make([]string, 0, len(s.grants))
	for id := range s.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var stale, roleMismatch *BreakGlassGrant
	for _, id := range ids {
		g := s.grants[id]
		s.expireLocked(g)
		if !breakGlassScopeMatches(g.Scope, action, system, agentIDs, mandateDigest) {
			continue
		}
		switch g.State {
		case "active":
			if err := verifyBreakGlassSignatures(g.Signatures, g.body(), s.TrustedKeys); err != nil {
				return nil, fmt.Errorf("LC-E005: break-glass grant %q signature verification failed: %w", g.ID, err)
			}
			if role != "" && g.Role != role {
				roleMismatch = g
				continue
			}
			out := *g
			return &out, nil
		case "expired", "review_pending":
			stale = g
		}
	}
	if stale != nil {
		return nil, fmt.Errorf("LC-E005: break-glass grant %q (%s) is %s", stale.ID, stale.Scope, stale.State)
	}
	if roleMismatch != nil {
		return nil, fmt.Errorf("LC-E005: break-glass grant %q role %q does not match mandate break_glass role %q",
			roleMismatch.ID, roleMismatch.Role, role)
	}
	return nil, nil
}

// breakGlassScopeMatches supports fleet, system:<system>, action:<action>,
// action:<action>@<system>, agent:<id> and mandate:<digest> scopes.
func breakGlassScopeMatches(scope, action, system string, agentIDs []string, mandateDigest string) bool {
	switch {
	case scope == "fleet":
		return true
	case strings.HasPrefix(scope, "system:"):
		return strings.TrimPrefix(scope, "system:") == system
	case strings.HasPrefix(scope, "action:"):
		rest := strings.TrimPrefix(scope, "action:")
		if at := strings.Index(rest, "@"); at >= 0 {
			return rest[:at] == action && rest[at+1:] == system
		}
		return rest == action
	case strings.HasPrefix(scope, "agent:"):
		id := strings.TrimPrefix(scope, "agent:")
		for _, a := range agentIDs {
			if a == id {
				return true
			}
		}
	case strings.HasPrefix(scope, "mandate:"):
		return mandateDigest != "" && strings.TrimPrefix(scope, "mandate:") == mandateDigest
	}
	return false
}

func breakGlassDir(s *BreakGlassStore) string {
	if s == nil {
		return ""
	}
	return s.Dir
}

// --- Recertification (P4-R10) -------------------------------------------------

// RecertificationRecord is one signed recertification decision referencing a
// mandate by digest+version. It never mutates the signed mandate history.
type RecertificationRecord struct {
	MandateDigest  string       `json:"mandate_digest"`
	MandateVersion int          `json:"mandate_version"`
	Decision       string       `json:"decision"`
	DecidedBy      PrincipalRef `json:"decided_by"`
	DecidedAt      time.Time    `json:"decided_at"`
	Signature      Signature    `json:"signature"`
	SignerPublic   string       `json:"signer_public"`
}

func (r RecertificationRecord) body() map[string]any {
	return map[string]any{
		"mandate_digest": r.MandateDigest, "mandate_version": r.MandateVersion,
		"decision": r.Decision, "decided_by": principalBody(r.DecidedBy),
		"decided_at": r.DecidedAt.Format(time.RFC3339),
	}
}

// VerifyRecertification checks the record's signature and that it names the
// expected mandate digest (and version, when version is non-zero). A record
// for a stale/other mandate digest is rejected here.
func VerifyRecertification(rec RecertificationRecord, mandateDigest string, mandateVersion int, trustedKeys map[string]string) error {
	if rec.MandateDigest != mandateDigest {
		return fmt.Errorf("recertification record names mandate %q, want %q", rec.MandateDigest, mandateDigest)
	}
	if rec.MandateVersion != mandateVersion {
		return fmt.Errorf("recertification record names mandate version %d, want %d", rec.MandateVersion, mandateVersion)
	}
	return verifyRecordSignaturePinned(rec.Signature, rec.SignerPublic, trustedKeys, rec.body())
}

// DefaultRecertMaxFutureSkew is the tolerance for a recertification decision
// timestamp slightly ahead of the local clock. A decision further in the
// future is rejected at record time and fails closed at read time.
const DefaultRecertMaxFutureSkew = 30 * time.Second

// RecertificationStore persists signed recertification decisions.
type RecertStore struct {
	Dir           string
	TrustedKeys   map[string]string
	MaxFutureSkew time.Duration

	mu      sync.Mutex
	now     func() time.Time
	records []RecertificationRecord
}

func (s *RecertStore) maxFutureSkew() time.Duration {
	if s.MaxFutureSkew > 0 {
		return s.MaxFutureSkew
	}
	return DefaultRecertMaxFutureSkew
}

// NewRecertStore builds the store (also named RecertificationStore in prose).
func NewRecertStore(dir string, trustedKeys map[string]string) *RecertStore {
	s := &RecertStore{Dir: dir, TrustedKeys: trustedKeys, now: dateTimeNow}
	if records, err := s.loadFromDisk(); err == nil {
		s.records = records
	}
	return s
}

func (s *RecertStore) path() string { return filepath.Join(s.Dir, "recertifications.json") }

type recertDoc struct {
	Records []RecertificationRecord `json:"records"`
}

func (s *RecertStore) loadFromDisk() ([]RecertificationRecord, error) {
	if s.Dir == "" {
		return s.records, nil
	}
	data, err := os.ReadFile(s.path())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc recertDoc
	if err := DecodeJSONInto(data, &doc); err != nil {
		return nil, fmt.Errorf("recertification state unreadable: %w", err)
	}
	return doc.Records, nil
}

func (s *RecertStore) saveLocked(records []RecertificationRecord) error {
	if s.Dir == "" {
		s.records = records
		return nil
	}
	data, err := json.Marshal(recertDoc{Records: records})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(s.path(), data, 0o600); err != nil {
		return err
	}
	s.records = records
	return nil
}

// Record appends one signed recertification decision ("recertified" or
// "rejected") for a mandate digest+version at the given time (zero = now).
func (s *RecertStore) Record(mandateDigest string, mandateVersion int, decision string, by PrincipalRef, signer Signer, at time.Time) (RecertificationRecord, error) {
	if mandateDigest == "" {
		return RecertificationRecord{}, errors.New("recertification record needs a mandate digest")
	}
	if decision != "recertified" && decision != "rejected" {
		return RecertificationRecord{}, fmt.Errorf("recertification decision %q must be recertified or rejected", decision)
	}
	if err := by.validate(); err != nil {
		return RecertificationRecord{}, err
	}
	pub, err := trustedSignerPublic(signer, s.TrustedKeys)
	if err != nil {
		return RecertificationRecord{}, err
	}
	if at.IsZero() {
		at = s.now()
	}
	if at.After(s.now().Add(s.maxFutureSkew())) {
		return RecertificationRecord{}, errors.New("recertification decision timestamp is in the future beyond allowed clock skew")
	}
	rec := RecertificationRecord{MandateDigest: mandateDigest, MandateVersion: mandateVersion,
		Decision: decision, DecidedBy: by, DecidedAt: at.UTC(), SignerPublic: pub}
	sig, err := signer.Sign(rec.body())
	if err != nil {
		return RecertificationRecord{}, err
	}
	rec.Signature = sig
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadFromDisk()
	if err != nil {
		return RecertificationRecord{}, err
	}
	records = append(records, rec)
	if err := s.saveLocked(records); err != nil {
		return RecertificationRecord{}, err
	}
	return rec, nil
}

// LatestDecision returns the newest verified recertification decision for
// the mandate. Records naming other digests are ignored (a shared store may
// hold many mandates); a record naming this mandate whose signature fails or
// is dated in the future beyond the allowed skew is an error (fail closed at
// the gate).
func (s *RecertStore) LatestDecision(mandateDigest string, mandateVersion int) (RecertificationRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	records, err := s.loadFromDisk()
	if err != nil {
		return RecertificationRecord{}, false, err
	}
	var latest RecertificationRecord
	found := false
	for _, rec := range records {
		if rec.MandateDigest != mandateDigest {
			continue
		}
		if err := VerifyRecertification(rec, mandateDigest, mandateVersion, s.TrustedKeys); err != nil {
			return RecertificationRecord{}, false, err
		}
		if rec.DecidedAt.After(s.now().Add(s.maxFutureSkew())) {
			return RecertificationRecord{}, false, errors.New("recertification record is dated in the future beyond allowed clock skew")
		}
		if !found || !rec.DecidedAt.Before(latest.DecidedAt) {
			latest, found = rec, true
		}
	}
	return latest, found, nil
}

// LastRecertified returns the latest verified "recertified" decision time
// for the mandate only when the newest decision is "recertified"; a newer
// "rejected" decision re-dues the mandate and yields found=false.
func (s *RecertStore) LastRecertified(mandateDigest string, mandateVersion int) (time.Time, bool, error) {
	latest, found, err := s.LatestDecision(mandateDigest, mandateVersion)
	if err != nil || !found || latest.Decision != "recertified" {
		return time.Time{}, false, err
	}
	return latest.DecidedAt, true, nil
}

// RecertDue reports whether a mandate is past its recertification window:
// the anchor is the later of issuance and the last recertification. A zero
// period declares no window (never due); a missing anchor with a declared
// period is due (freshness cannot be proven).
func RecertDue(issuedAt, lastRecertified time.Time, every time.Duration, now time.Time) bool {
	if every <= 0 {
		return false
	}
	anchor := issuedAt
	if lastRecertified.After(anchor) {
		anchor = lastRecertified
	}
	if anchor.IsZero() {
		return true
	}
	return !now.Before(anchor.Add(every))
}

func recertDir(s *RecertStore) string {
	if s == nil {
		return ""
	}
	return s.Dir
}
