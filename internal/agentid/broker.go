package agentid

import (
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
	// Dir, when set, persists lease *metadata* (never secrets) to
	// <Dir>/leases.json so leases survive restart (§4.4 session leases).
	Dir string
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

// Lease is a scoped, expiring credential grant. Single-action leases
// (Issue) carry Action; session leases (IssueSession) carry Actions.
type Lease struct {
	ID        string
	System    string
	Action    string
	Actions   []string
	ExpiresAt time.Time
	Revoked   bool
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
// non-fatal to the in-memory broker (best-effort mirroring).
func (b *LeaseBroker) persistLocked() {
	if b.Dir == "" {
		return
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
		return
	}
	if err := os.MkdirAll(b.Dir, 0o700); err != nil {
		return
	}
	_ = os.WriteFile(b.leasesPath(), data, 0o600)
}

func (b *LeaseBroker) loadPersisted() {
	if b.Dir == "" {
		return
	}
	data, err := os.ReadFile(b.leasesPath())
	if err != nil {
		return
	}
	var doc struct {
		Leases  []persistedLease `json:"leases"`
		Revoked []string         `json:"revoked_systems"`
	}
	if err := DecodeJSONInto(data, &doc); err != nil {
		return
	}
	for _, pl := range doc.Leases {
		// Structural expiry at load (P4-R01): a persisted lease that cannot
		// name its expiry is not admitted, rather than merely expiring at use.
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
	if !rec.secretResolved {
		secret, err := b.provider(rec.credentialEnv)
		if err != nil {
			return "", err
		}
		rec.secret = secret
		rec.secretResolved = true
	}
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
func (b *LeaseBroker) issueLocked(system, action string, actions []string, credentialEnv string, ttl time.Duration) (Lease, error) {
	if system == "" || action == "" {
		return Lease{}, errors.New("lease needs system and action")
	}
	if ttl <= 0 {
		return Lease{}, errors.New("lease TTL must be positive")
	}
	if err := b.checkStatus(); err != nil {
		return Lease{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.revoked[system] {
		return Lease{}, fmt.Errorf("system %s is revoked by broker", system)
	}
	secret, err := b.provider(credentialEnv)
	if err != nil {
		return Lease{}, err
	}
	if secret == "" {
		return Lease{}, fmt.Errorf("no credential resolved for system %s", system)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return Lease{}, err
	}
	id := "lease_" + hex.EncodeToString(raw)[:16]
	lease := Lease{
		ID: id, System: system, Action: action, Actions: actions,
		ExpiresAt: b.now().Add(ttl),
	}
	b.leases[id] = &leaseRecord{lease: lease, secret: secret, credentialEnv: credentialEnv, secretResolved: true}
	b.persistLocked()
	return lease, nil
}

// Issue resolves the secret for credentialEnv and records a lease scoped
// to (system, action) with the given TTL.
func (b *LeaseBroker) Issue(system, action, credentialEnv string, ttl time.Duration) (Lease, error) {
	return b.issueLocked(system, action, nil, credentialEnv, ttl)
}

// IssueSession records one lease covering multiple actions on a system,
// resolved once and reused until expiry/revocation (wrapper session mode).
func (b *LeaseBroker) IssueSession(system string, actions []string, credentialEnv string, ttl time.Duration) (Lease, error) {
	if len(actions) == 0 {
		return Lease{}, errors.New("session lease needs at least one action")
	}
	seen := map[string]bool{}
	uniq := make([]string, 0, len(actions))
	for _, a := range actions {
		if a == "" {
			return Lease{}, errors.New("session lease action must be non-empty")
		}
		if !seen[a] {
			seen[a] = true
			uniq = append(uniq, a)
		}
	}
	return b.issueLocked(system, uniq[0], uniq, credentialEnv, ttl)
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

// Secret returns the credential bound to a live lease. Expired, revoked,
// system-revoked, or unknown leases fail closed.
func (b *LeaseBroker) Secret(leaseID string) (string, error) {
	if err := b.checkStatus(); err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.leases[leaseID]
	if !ok {
		return "", errors.New("unknown lease")
	}
	return b.resolveLocked(rec)
}

// Revoke kills one lease. Reports whether a live lease was revoked.
func (b *LeaseBroker) Revoke(leaseID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.leases[leaseID]
	if !ok || rec.lease.Revoked {
		return false
	}
	rec.lease.Revoked = true
	b.persistLocked()
	return true
}

// RevokeSystem blocks new issues and invalidates outstanding leases for
// a system (kill switch; §4.9 failure semantics).
func (b *LeaseBroker) RevokeSystem(system string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revoked[system] = true
	b.revokedAt[system] = true
	b.persistLocked()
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
