package agentid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

// LeaseBroker issues short-lived, scoped credential leases (design §4.4).
// Secrets are resolved through a provider (env in the shipped wiring,
// vault/KMS in target deployments) and are never returned to agent-visible
// surfaces: the wrapper resolves a lease internally at call time and only
// the downstream sees the credential. Revoked systems fail closed.
type LeaseBroker struct {
	mu        sync.Mutex
	provider  func(credentialEnv string) (string, error)
	now       func() time.Time
	leases    map[string]*leaseRecord
	revoked   map[string]bool
	revokedAt map[string]bool
	// SessionScope is the mandate session scope (per_call|session|task):
	// per_call refuses session leases; wider scopes cap lease TTL.
	SessionScope string
	// MaxTTL caps every lease TTL regardless of caller request.
	MaxTTL time.Duration
	// Dir, when set, persists lease *metadata* (never secrets) to
	// <Dir>/leases.json so leases survive restart (§4.4 session leases).
	Dir string
	// Exchange, when set, enables IssueWithBindingExchanged (D-17);
	// nil refuses exchanged issue (fail closed, no static fallback).
	Exchange ExchangeSecretProvider
	loadErr  error
	// StatusCheck, when set, is the uniform live-status contract consulted
	// before every lease issue/resolve. An error fails closed.
	StatusCheck func() error
}

type leaseRecord struct {
	lease          Lease
	secret         string
	credentialEnv  string
	secretResolved bool
}

type persistedLease struct {
	Lease
	CredentialEnv string `json:"credential_env"`
}

// LeaseBinding binds a lease to the exact authorization it was issued
// for: envelope digest (per-call) or session id (session lease) (P9-R02/Q-E007).
// Sender-constraint binding kinds (R7 slice a / D-18): the lease
// Value is the expected proof digest (DPoP JKT thumbprint or mTLS
// client-cert digest); SecretForBinding resolves only on exact
// kind+digest equality, and plain SecretFor always refuses these.
const (
	LeaseBindingDPoPThumbprint = "dpop_thumbprint"
	LeaseBindingMTLSCertDigest = "mtls_cert_digest"
)

// leaseBindingKinds is the closed set of recognised binding kinds;
// issue refuses anything else instead of minting unresolvable leases.
var leaseBindingKinds = map[string]bool{
	"legacy": true, "legacy-session": true, "session": true, "envelope": true,
	LeaseBindingDPoPThumbprint: true, LeaseBindingMTLSCertDigest: true,
}

type LeaseBinding struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value,omitempty"`
}

// Lease is a scoped, expiring credential grant (canonical P9 §P9.3 shape).
// Single-action leases (Issue) carry Action; session leases
// (IssueSession) carry Actions. Scopes mirrors the covered actions.
type Lease struct {
	ID           string     `json:"id"`
	System       string     `json:"system"`
	Action       string     `json:"action"`
	Actions      []string   `json:"actions,omitempty"`
	Scopes       []string   `json:"scopes,omitempty"`
	BindingKind  string     `json:"binding_kind,omitempty"`
	BindingValue string     `json:"binding_value,omitempty"`
	IssuedAt     time.Time  `json:"issued_at"`
	TTLSeconds   int64      `json:"ttl_seconds"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Revoked      bool       `json:"revoked"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	// Exchanged marks leases minted through token exchange (R7 slice
	// b / D-17): their secret is an exchanged token, never the static
	// provider secret, and re-resolution re-exchanges.
	Exchanged bool `json:"exchanged,omitempty"`
}

// ExchangeSecretProvider mints a scoped credential via token
// exchange (R7 slice b / D-17), returning the token and its lifetime
// so the broker can cap lease TTL at min(requested, token expiry).
type ExchangeSecretProvider interface {
	ExchangeSecret(ctx context.Context, credentialEnv string) (secret string, expiresIn time.Duration, err error)
}

// SecretProvider resolves a credential value for a named env slot.
type SecretProvider func(credentialEnv string) (string, error)

// envSecretProvider resolves secrets from environment variables.
func envSecretProvider(credentialEnv string) (string, error) {
	if credentialEnv == "" {
		return "", errors.New("no credential env configured")
	}
	v := os.Getenv(credentialEnv)
	if v == "" {
		return "", fmt.Errorf("credential env %s is not set", credentialEnv)
	}
	return v, nil
}

func NewLeaseBroker(provider SecretProvider) *LeaseBroker {
	if provider == nil {
		provider = envSecretProvider
	}
	return &LeaseBroker{
		provider:  provider,
		now:       dateTimeNow,
		leases:    map[string]*leaseRecord{},
		revoked:   map[string]bool{},
		revokedAt: map[string]bool{},
	}
}

// NewLeaseBrokerWithDir is NewLeaseBroker plus metadata persistence:
// leases (without secrets) and system revocations survive restart;
// secrets re-resolve through the provider on first use after reload.
func NewLeaseBrokerWithDir(dir string, provider SecretProvider) *LeaseBroker {
	b := NewLeaseBroker(provider)
	b.Dir = dir
	b.loadPersisted()
	return b
}

func (b *LeaseBroker) leasesPath() string { return b.Dir + "/leases.json" }

// persistLocked rewrites the metadata file. Caller holds mu. Errors are
// returned: lease issuance and revocation must not report success when
// their evidence record was not persisted (P9-R06/R10).
func (b *LeaseBroker) persistLocked() error {
	if b.loadErr != nil {
		// Never overwrite a corrupt store: refuse to persist over evidence
		// we could not load (revocations would be silently dropped).
		return b.loadErr
	}
	if b.Dir == "" {
		return nil
	}
	doc := struct {
		Leases  []persistedLease `json:"leases"`
		Revoked []string         `json:"revoked_systems"`
	}{}
	for _, rec := range b.leases {
		doc.Leases = append(doc.Leases, persistedLease{Lease: rec.lease, CredentialEnv: rec.credentialEnv})
	}
	for system := range b.revoked {
		doc.Revoked = append(doc.Revoked, system)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(b.Dir, 0o700); err != nil {
		return err
	}
	// Atomic publish: temp file in the same dir, fsync, rename.
	var randBytes [4]byte
	_, _ = rand.Read(randBytes[:])
	tmpPath := fmt.Sprintf("%s.tmp-%d-%x", b.leasesPath(), os.Getpid(), randBytes)
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if _, err := tmpFile.Write(data); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, b.leasesPath()); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	// Fsync the directory so the rename itself is durable: without it a
	// crash can lose the publish (and resurrect a just-revoked lease).
	// Best-effort directory sync after rename: the rename has already
	// published the new state, so a sync failure must NOT roll back
	// in-memory state (memory would diverge from disk). Power-loss
	// durability of the rename itself is filesystem-dependent.
	if dirHandle, err := os.Open(b.Dir); err == nil {
		_ = dirHandle.Sync()
		dirHandle.Close()
	}
	return nil
}

// LoadError returns the sticky persistence load error, if any (corrupt or
// unreadable leases.json at startup). NewMCPWrapper refuses to start then.
func (b *LeaseBroker) LoadError() error { return b.loadErr }

func (b *LeaseBroker) loadPersisted() {
	if b.Dir == "" {
		return
	}
	data, err := os.ReadFile(b.leasesPath())
	if err != nil {
		if !os.IsNotExist(err) {
			b.loadErr = err
		}
		return
	}
	var doc struct {
		Leases  []persistedLease `json:"leases"`
		Revoked []string         `json:"revoked_systems"`
	}
	if err := DecodeJSONInto(data, &doc); err != nil {
		b.loadErr = err
		return
	}
	for _, pl := range doc.Leases {
		// Structural expiry at load (P4-R01): a persisted lease that cannot
		// name its expiry is not admitted, rather than merely expiring at use.
		// Unbound, scope-less, or identity-less persisted records are not
		// admitted (P9 §P9.4): binding, scope, id/system/issued/ttl required.
		if pl.BindingKind == "" || pl.BindingValue == "" || (pl.Action == "" && len(pl.Actions) == 0) ||
			pl.ID == "" || pl.System == "" || pl.IssuedAt.IsZero() || pl.TTLSeconds <= 0 {
			continue
		}
		if pl.ExpiresAt.IsZero() {
			continue
		}
		rec := &leaseRecord{lease: pl.Lease, credentialEnv: pl.CredentialEnv}
		b.leases[pl.ID] = rec
	}
	for _, system := range doc.Revoked {
		b.revoked[system] = true
		b.revokedAt[system] = true
	}
}

// resolveLocked returns the lease secret, resolving (and caching) via
// the provider when this record was reloaded without one. Caller holds mu.
func (b *LeaseBroker) resolveLocked(rec *leaseRecord) (string, error) {
	if rec.lease.Revoked || b.revoked[rec.lease.System] {
		return "", errors.New("lease revoked")
	}
	if !b.now().Before(rec.lease.ExpiresAt) {
		return "", errors.New("lease expired")
	}
	if rec.lease.Exchanged && b.Exchange == nil {
		return "", errors.New("exchanged lease requires an exchange provider to resolve")
	}
	if rec.secretResolved {
		return rec.secret, nil
	}
	if rec.lease.Exchanged {
		// P3-9: the exchange HTTP call must not run under b.mu (callers
		// hold it; a slow token endpoint would head-of-line block every
		// broker op). Drop the lock for the exchange, then re-verify
		// the record under lock before caching (double-check).
		leaseID, credentialEnv := rec.lease.ID, rec.credentialEnv
		b.mu.Unlock()
		secret, _, err := b.Exchange.ExchangeSecret(context.Background(), credentialEnv)
		b.mu.Lock()
		if err != nil {
			return "", err
		}
		current, ok := b.leases[leaseID]
		if !ok || current == nil {
			return "", errors.New("lease changed during exchange")
		}
		if current.lease.Revoked || b.revoked[current.lease.System] {
			return "", errors.New("lease revoked")
		}
		if !b.now().Before(current.lease.ExpiresAt) {
			return "", errors.New("lease expired")
		}
		if !current.secretResolved {
			current.secret = secret
			current.secretResolved = true
		}
		return current.secret, nil
	}
	secret, err := b.provider(rec.credentialEnv)
	if err != nil {
		return "", err
	}
	rec.secret = secret
	rec.secretResolved = true
	return rec.secret, nil
}

func (b *LeaseBroker) checkStatus() error {
	if b.StatusCheck != nil {
		return b.StatusCheck()
	}
	return nil
}

// issueLocked resolves the secret and records a lease. Caller holds mu
// via the public wrappers below (Issue/IssueSession lock separately).
func (b *LeaseBroker) effectiveTTL(requested time.Duration) time.Duration {
	ttl := requested
	var scopeCap time.Duration
	switch b.SessionScope {
	case "per_call":
		scopeCap = time.Minute
	case "session":
		scopeCap = 5 * time.Minute
	case "task":
		scopeCap = time.Hour
	case "":
		// Unset scope (direct broker API use): session default cap. The gate
		// path always normalizes scope at load/construction (per_call when
		// undeclared), so file configs never reach here unset.
		scopeCap = 5 * time.Minute
	default:
		// Unknown scope values fail closed to the tightest cap.
		scopeCap = time.Minute
	}
	if scopeCap > 0 && ttl > scopeCap {
		ttl = scopeCap
	}
	if b.MaxTTL > 0 && ttl > b.MaxTTL {
		ttl = b.MaxTTL
	}
	return ttl
}

func (b *LeaseBroker) validateBoundIssue(system, action string, ttl time.Duration, binding LeaseBinding) error {
	if b.loadErr != nil {
		return b.loadErr
	}
	if binding.Kind == "" || binding.Value == "" {
		return errors.New("lease binding required (envelope digest or session id)")
	}
	if !leaseBindingKinds[binding.Kind] {
		return fmt.Errorf("lease binding kind %q not recognised (closed set)", binding.Kind)
	}
	if system == "" || action == "" {
		return errors.New("lease needs system and action")
	}
	if ttl <= 0 {
		return errors.New("lease TTL must be positive")
	}
	return nil
}

func (b *LeaseBroker) issueBoundLocked(system, action string, actions []string, credentialEnv string, ttl time.Duration, binding LeaseBinding) (Lease, error) {
	if err := b.validateBoundIssue(system, action, ttl, binding); err != nil {
		return Lease{}, err
	}
	ttl = b.effectiveTTL(ttl)
	if err := b.checkStatus(); err != nil {
		return Lease{}, err
	}
	secret, err := b.provider(credentialEnv)
	if err != nil {
		return Lease{}, err
	}
	return b.mintBoundLocked(system, action, actions, credentialEnv, ttl, binding, secret, false)
}

// IssueWithBindingExchanged mints a lease whose secret is an exchanged
// token (R7 slice b / D-17): the exchange runs first, lease TTL is
// capped at min(requested, token expiry) then by effectiveTTL scope
// caps, and any exchange failure refuses issue — there is no static
// fallback. Requires b.Exchange to be configured.
func (b *LeaseBroker) IssueWithBindingExchanged(ctx context.Context, system, action, credentialEnv string, ttl time.Duration, binding LeaseBinding) (Lease, error) {
	if err := b.validateBoundIssue(system, action, ttl, binding); err != nil {
		return Lease{}, err
	}
	if b.Exchange == nil {
		return Lease{}, errors.New("exchanged lease refused: no exchange provider configured")
	}
	secret, expiresIn, err := b.Exchange.ExchangeSecret(ctx, credentialEnv)
	if err != nil {
		return Lease{}, err
	}
	if expiresIn > 0 && ttl > expiresIn {
		ttl = expiresIn
	}
	ttl = b.effectiveTTL(ttl)
	if err := b.checkStatus(); err != nil {
		return Lease{}, err
	}
	return b.mintBoundLocked(system, action, nil, credentialEnv, ttl, binding, secret, true)
}

// mintBoundLocked records a lease under the broker lock. Caller has
// already validated inputs, capped TTL, and checked status.
func (b *LeaseBroker) mintBoundLocked(system, action string, actions []string, credentialEnv string, ttl time.Duration, binding LeaseBinding, secret string, exchanged bool) (Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revoked[system] {
		return Lease{}, fmt.Errorf("system %s is revoked by broker", system)
	}
	if secret == "" {
		return Lease{}, fmt.Errorf("no credential resolved for system %s", system)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Lease{}, err
	}
	id := "lease_" + hex.EncodeToString(raw)[:16]
	now := b.now()
	scopes := actions
	if len(scopes) == 0 && action != "" {
		scopes = []string{action}
	}
	lease := Lease{
		ID: id, System: system, Action: action, Actions: actions, Scopes: scopes,
		BindingKind: binding.Kind, BindingValue: binding.Value,
		IssuedAt: now, TTLSeconds: ttlSecondsMin1(ttl), ExpiresAt: now.Add(ttl),
		Exchanged: exchanged,
	}
	b.leases[id] = &leaseRecord{lease: lease, secret: secret, credentialEnv: credentialEnv, secretResolved: true}
	if err := b.persistLocked(); err != nil {
		delete(b.leases, id)
		return Lease{}, err
	}
	return lease, nil
}

// Issue resolves the secret for credentialEnv and records a lease scoped
// to (system, action) with the given TTL. Legacy-bound: the lease carries
// binding {legacy, action} so every issued lease is bound (P9 §P9.4: an
// issued lease without a binding is invalid); envelope-bound callers must
// use IssueWithBinding.
func (b *LeaseBroker) Issue(system, action, credentialEnv string, ttl time.Duration) (Lease, error) {
	return b.issueBoundLocked(system, action, nil, credentialEnv, ttl, LeaseBinding{Kind: "legacy", Value: action})
}

// IssueWithBinding is Issue with an explicit envelope/session binding.
func (b *LeaseBroker) IssueWithBinding(system, action, credentialEnv string, ttl time.Duration, binding LeaseBinding) (Lease, error) {
	return b.issueBoundLocked(system, action, nil, credentialEnv, ttl, binding)
}

// IssueSessionWithBinding is IssueSession with an explicit session binding.
func (b *LeaseBroker) validateSessionLease(actions []string) ([]string, error) {
	if b.SessionScope == "per_call" {
		return nil, errors.New("session lease refused: mandate session scope is per_call")
	}
	if b.SessionScope != "" && b.SessionScope != "session" && b.SessionScope != "task" {
		return nil, fmt.Errorf("session lease refused: unknown mandate session scope %q", b.SessionScope)
	}
	if len(actions) == 0 {
		return nil, errors.New("session lease needs at least one action")
	}
	seen := map[string]bool{}
	uniq := make([]string, 0, len(actions))
	for _, a := range actions {
		if a == "" {
			return nil, errors.New("session lease action must be non-empty")
		}
		if !seen[a] {
			seen[a] = true
			uniq = append(uniq, a)
		}
	}
	return uniq, nil
}

func (b *LeaseBroker) IssueSessionWithBinding(system string, actions []string, credentialEnv string, ttl time.Duration, binding LeaseBinding) (Lease, error) {
	uniq, err := b.validateSessionLease(actions)
	if err != nil {
		return Lease{}, err
	}
	return b.issueBoundLocked(system, uniq[0], uniq, credentialEnv, ttl, binding)
}

// IssueSessionWithBindingExchanged is the session form of
// IssueWithBindingExchanged (R7 slice b wired into the gate): same
// validation, exchange-first secret resolution, TTL min-cap.
func (b *LeaseBroker) IssueSessionWithBindingExchanged(ctx context.Context, system string, actions []string, credentialEnv string, ttl time.Duration, binding LeaseBinding) (Lease, error) {
	uniq, err := b.validateSessionLease(actions)
	if err != nil {
		return Lease{}, err
	}
	if err := b.validateBoundIssue(system, uniq[0], ttl, binding); err != nil {
		return Lease{}, err
	}
	if b.Exchange == nil {
		return Lease{}, errors.New("exchanged lease refused: no exchange provider configured")
	}
	secret, expiresIn, err := b.Exchange.ExchangeSecret(ctx, credentialEnv)
	if err != nil {
		return Lease{}, err
	}
	if expiresIn > 0 && ttl > expiresIn {
		ttl = expiresIn
	}
	ttl = b.effectiveTTL(ttl)
	if err := b.checkStatus(); err != nil {
		return Lease{}, err
	}
	return b.mintBoundLocked(system, uniq[0], uniq, credentialEnv, ttl, binding, secret, true)
}

// IssueSession records one lease covering multiple actions on a system,
// resolved once and reused until expiry/revocation (wrapper session mode).
func (b *LeaseBroker) IssueSession(system string, actions []string, credentialEnv string, ttl time.Duration) (Lease, error) {
	return b.IssueSessionWithBinding(system, actions, credentialEnv, ttl, LeaseBinding{Kind: "legacy-session", Value: system})
}

// SecretFor returns the credential only when the lease's scope covers
// action (session Actions list, or the single legacy Action).
func (b *LeaseBroker) SecretFor(leaseID, action string) (string, error) {
	if err := b.checkStatus(); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.leases[leaseID]
	if !ok {
		return "", errors.New("unknown lease")
	}
	// Bound leases (envelope/session) must resolve via SecretForBinding;
	// SecretFor serves only legacy-bound leases.
	if rec.lease.BindingKind != "" && rec.lease.BindingKind != "legacy" && rec.lease.BindingKind != "legacy-session" {
		return "", fmt.Errorf("Q-E007: lease %s is %s-bound; SecretForBinding required", leaseID, rec.lease.BindingKind)
	}
	if rec.lease.Revoked || b.revoked[rec.lease.System] {
		return "", errors.New("lease revoked")
	}
	if !b.now().Before(rec.lease.ExpiresAt) {
		return "", errors.New("lease expired")
	}
	if len(rec.lease.Actions) > 0 {
		found := false
		for _, a := range rec.lease.Actions {
			if a == action {
				found = true
			}
		}
		if !found {
			return "", fmt.Errorf("lease does not cover action %s", action)
		}
	} else if rec.lease.Action != "" && rec.lease.Action != action {
		return "", fmt.Errorf("lease does not cover action %s", action)
	}
	return b.resolveLocked(rec)
}

// SecretForBinding is SecretFor plus binding enforcement (Q-E007): a
// per-call lease only resolves for its envelope digest, a session lease
// only for its session id. Empty binding matches only unbound leases.
func (b *LeaseBroker) SecretForBinding(leaseID, action string, binding LeaseBinding) (string, error) {
	if err := b.checkStatus(); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.leases[leaseID]
	if !ok {
		return "", errors.New("unknown lease")
	}
	if rec.lease.BindingKind != binding.Kind || rec.lease.BindingValue != binding.Value {
		return "", fmt.Errorf("Q-E007: lease binding mismatch (lease kind %s, presented kind %s)", rec.lease.BindingKind, binding.Kind)
	}
	// Scope + expiry/revocation checks mirror SecretFor.
	if rec.lease.Revoked || b.revoked[rec.lease.System] {
		return "", errors.New("lease revoked")
	}
	if !b.now().Before(rec.lease.ExpiresAt) {
		return "", errors.New("lease expired")
	}
	if len(rec.lease.Actions) > 0 {
		found := false
		for _, a := range rec.lease.Actions {
			if a == action {
				found = true
			}
		}
		if !found {
			return "", fmt.Errorf("lease does not cover action %s", action)
		}
	} else if rec.lease.Action != "" && rec.lease.Action != action {
		return "", fmt.Errorf("lease does not cover action %s", action)
	}
	return b.resolveLocked(rec)
}

// StaticSecret resolves the raw static credential for a system without a
// lease (declared fallback path only, P9-R08) through the same provider
// ladder as leases. When the provider is env-based it returns the env
// value; a token-exchange provider would return the long-lived static key
// for the static slot. The caller skips the retry when static == scoped.
func (b *LeaseBroker) StaticSecret(credentialEnv string) (string, error) {
	if err := b.checkStatus(); err != nil {
		return "", err
	}
	return b.provider(credentialEnv)
}

// Revoke kills one lease. Reports whether a live lease was revoked; a
// persistence failure is returned as an error (revocation not durable).
func (b *LeaseBroker) Revoke(leaseID string) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.leases[leaseID]
	if !ok || rec.lease.Revoked {
		return false, nil
	}
	prevRevokedAt := rec.lease.RevokedAt
	rec.lease.Revoked = true
	now := b.now()
	rec.lease.RevokedAt = &now
	if err := b.persistLocked(); err != nil {
		// Roll back: a failed revocation must stay retryable, not sticky.
		rec.lease.Revoked = false
		rec.lease.RevokedAt = prevRevokedAt
		return false, err
	}
	return true, nil
}

// RevokeSystem blocks new issues and invalidates outstanding leases for
// a system (kill switch; §4.9 failure semantics).
func (b *LeaseBroker) RevokeSystem(system string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	prevSystemRevoked := b.revoked[system]
	prevSystemRevokedAt := b.revokedAt[system]
	type leaseSnapshot struct {
		rec       *leaseRecord
		revoked   bool
		revokedAt *time.Time
	}
	var changed []leaseSnapshot
	b.revoked[system] = true
	b.revokedAt[system] = true
	now := b.now()
	for _, rec := range b.leases {
		if rec.lease.System == system && !rec.lease.Revoked {
			changed = append(changed, leaseSnapshot{rec: rec, revoked: rec.lease.Revoked, revokedAt: rec.lease.RevokedAt})
			rec.lease.Revoked = true
			rec.lease.RevokedAt = &now
		}
	}
	if err := b.persistLocked(); err != nil {
		// Roll back: a failed system revocation must stay retryable.
		b.revoked[system] = prevSystemRevoked
		b.revokedAt[system] = prevSystemRevokedAt
		for _, snap := range changed {
			snap.rec.lease.Revoked = snap.revoked
			snap.rec.lease.RevokedAt = snap.revokedAt
		}
		return err
	}
	return nil
}

// Leases returns snapshots of all leases ever issued (test/ops surface).
func (b *LeaseBroker) Leases() []Lease {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Lease, 0, len(b.leases))
	for _, rec := range b.leases {
		l := rec.lease
		if b.revoked[l.System] {
			l.Revoked = true
		}
		out = append(out, l)
	}
	return out
}

func ttlSecondsMin1(ttl time.Duration) int64 {
	seconds := int64(ttl / time.Second)
	if seconds == 0 && ttl > 0 {
		return 1
	}
	return seconds
}
