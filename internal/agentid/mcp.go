package agentid

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"encoding/base64"
	"strings"
	"time"
)

// ToolMapping is operator-owned configuration. Authority fields come from the
// mapping, never from the agent's tool arguments.
type ToolMapping struct {
	Name            string   `json:"name"`
	Action          string   `json:"action"`
	System          string   `json:"system"`
	ResourceType    string   `json:"resource_type"`
	ResourceIDField string   `json:"resource_id_field"`
	AllowedArgs     []string `json:"allowed_args"`
	Stage           string   `json:"stage"`
	// Effect is the tool's effect classification from the closed mandate
	// taxonomy (read|write|spend|deploy|delete|export|privilege). Empty
	// means unclassified (legacy behavior); any other value is an effect
	// class unknown to this schema version and is never allowed (P1-R03).
	Effect           string `json:"effect,omitempty"`
	Provenance       string `json:"provenance"`
	SensitivityTier  string `json:"sensitivity_tier"`
	BudgetKey        string `json:"budget_key"`
	DownstreamURL    string `json:"downstream_url"`
	DownstreamMethod string `json:"downstream_method"`
	CredentialEnv    string `json:"credential_env"`
	// SessionScoped reuses one broker session lease per system across
	// calls instead of issuing a fresh lease per call.
	SessionScoped bool `json:"session_scoped,omitempty"`
	// FallbackPolicy is the declared per-system downstream-rejection policy
	// (P9-R08): "" or "deny" never broadens; "static_key" retries once with
	// the broker-held static credential and records the fallback.
	FallbackPolicy          string `json:"fallback_policy,omitempty"`
	StaticCredentialEnv     string `json:"static_credential_env,omitempty"`
	DownstreamMaxTTLSeconds int    `json:"downstream_max_ttl_seconds,omitempty"`
	ToolSchema              any    `json:"tool_schema,omitempty"`
	ToolSchemaDigest        string `json:"tool_schema_digest,omitempty"`
	// Connector is an optional real transport adapter. When set, the gate
	// delegates delivery to it (after the policy decision) instead of the
	// static bearer call used for local/reference downstreams.
	Connector Connector `json:"-"`
}

// MCPWrapperConfig supplies the evidence and policy inputs to the wrapper.
type MCPWrapperConfig struct {
	Mode    string
	Metrics *Metrics
	Tools   []ToolMapping
	// P8 config integrity: loader path, digest pin (NB-E004), shadow expiry
	// (P8-R06) and the configured hook binary (NB-E005).
	ConfigPath             string
	ConfigDigestPin        string
	ApproverRegistrySource string
	LifecycleDirs          []string
	ShadowExpiresAt        string
	ShadowReportPath       string
	// Now, when set, is the injected decision clock (P11-R01 determinism);
	// nil means the real clock.
	Now func() time.Time
	// DownstreamTimeout bounds one downstream HTTP call; expiry classifies
	// as unknown (P12-R05/CN-E003), never failed-with-release.
	DownstreamTimeout time.Duration
	// EvidenceRetention (Go duration) is the operator/mandate retention
	// horizon; object-lock retain-until must cover it at load (P15-R01).
	EvidenceRetention string `json:"evidence_retention,omitempty"`
	// ApprovalStoreDir persists durable approval-consumption markers;
	// production consequential paths require it or a durable workflow (P12-R08).
	ApprovalStoreDir string
	// TaintStoreDir persists per-principal provenance taint across
	// restarts (R2 slice b; empty = in-memory only).
	TaintStoreDir string
	// DataClasses is the mandate's declared sensitivity classes (R2
	// slice c): reads observed at a tier outside this set taint the
	// principal by tier. Empty = no tier constraint.
	DataClasses []string
	// ReputationFile/ReputationTrustedKeys load a signed package/URL
	// reputation list checked pre-policy (R7 slices c/d).
	ReputationFile        string
	ReputationTrustedKeys map[string]string
	// PackDigest is the applied pack's digest stamped at compile
	// (R4 slice b); receipts carry it when set.
	PackDigest string
	// ApprovalEscalation is the per-role aged-pending policy (R3
	// slice d), resolved from file config at load.
	ApprovalEscalation           map[string]ApprovalEscalationRule
	ApprovalEscalationWebhookEnv map[string]string
	// SinkMaxBytes bounds the local receipt spool (RC-E004 fail-closed);
	// 0 = unbounded.
	SinkMaxBytes int64
	// MaxConcurrentCalls bounds in-flight gate calls; excess calls shed
	// as explicit OP-E002 denials with receipts (P18-R03). 0 = default 128.
	MaxConcurrentCalls int
	// RegistrationDir, when set, persists the tool registration
	// inventory (registrations.json) for the proxy (P16-R08/R09).
	RegistrationDir string
	// Consumption, when set, overrides replay-key claims (P12 §P12.3);
	// nil uses the ledger (with ApprovalStoreDir durability).
	Consumption       ConsumptionStore
	SessionScope      string
	HookBinary        string
	AgentUID          int
	AgentUIDSet       bool
	KeyPaths          []string
	IntegrityKeyPaths []string
	ExecutablePaths   []string
	Chain             []Delegation
	Profile           Profile
	RootKeyPEM        []byte
	Signer            Signer
	PQSigner          Signer
	// PQAsync defers the PQ leg to a durable queue (D3); PQQueueDir is
	// required when enabled.
	PQAsync    bool
	PQQueueDir string
	// AutoRegisterTools registers tools discovered in tools/list responses
	// of the wrapped server (wrap mode) under AutoRegisterSystem.
	// Explicit config mappings always win; discovered tools are untrusted
	// with fail-closed stage classification.
	AutoRegisterTools  bool
	AutoRegisterSystem string
	// AutoRegisterTrustAnnotations opts in to server-declared annotation
	// stages; the default is side_effect for every auto-registered tool.
	AutoRegisterTrustAnnotations bool
	Fleet                        string
	StatusToken                  string
	StatusKeys                   map[string]string
	Approval                     map[string]any
	// Bundle freshness (P1-R12). Zero issued_at (legacy config) or zero
	// TTL disables the staleness check.
	BundleIssuedAt time.Time
	BundleTTL      time.Duration
	Ledger         *Ledger
	// BudgetStore, when set, enforces hierarchical budget reservation
	// (P2-R05): a spending call reserves on every ancestor key of its
	// budget key before the downstream effect and commits or releases after.
	// Its caps come from the chain's P2 `budgets` entries.
	BudgetStore      *BudgetStore
	Trace            *TraceContext
	PolicyProvider   func() (Profile, error)
	ApprovalWorkflow *ApprovalWorkflow
	// UnknownEffectRule is the mandate's catch-all for effect classes
	// unknown to the schema (P1-R03). Nil means an unknown effect class is
	// denied; set means it is routed to approval - never allowed.
	UnknownEffectRule *UnknownEffectRule
	// StrictUnmapped forces unmapped-tool denial on the hook adapter.
	// Default deny also applies when AllowUnmapped is false (the
	// shipped default since the mapped-or-deny flip); AllowUnmapped is
	// the explicit legacy opt-out back to allow-through.
	StrictUnmapped bool
	AllowUnmapped  bool
	// Broker, when set, resolves downstream credentials through scoped
	// leases (§4.4) instead of the static env credential.
	Broker *LeaseBroker
	// ApprovalReviewer signs approval artifacts on HTTP review
	// (nil = approve endpoint fails closed with 503).
	ApprovalReviewer Signer
	// OTelEndpoint, when set, emits one OTLP span per gate decision
	// (best-effort async; failures never affect decisions).
	OTelEndpoint string
	// ApprovalNotifier, when set, is invoked best-effort after an
	// approval request is created (§4.5 channel paging).
	ApprovalNotifier ApprovalNotifier
	// ApprovalSlackSecret verifies Slack interactive signatures
	// (resolved from env at load; empty disables the endpoint).
	ApprovalSlackSecret string
	// ApprovalHMACSecret, when set, accepts HMAC-signed approval
	// callbacks (X-Agentid-Timestamp/Signature) as alternate auth.
	ApprovalHMACSecret string
	// ApprovalAuthToken is the bearer token for the approval endpoints. It is
	// deliberately separate from the MCP client auth token so an agent that can
	// call tools cannot approve its own requests (P5-R01).
	ApprovalAuthToken string
	// P6 attestation gate configuration.
	TrustDomainAllowlist     []string
	RequireAttestation       bool
	MaxAttestationAgeSeconds int
	// AttestationBindingsFile, when set, persists committed attestation
	// bindings (JSONL) so replay protection survives process restarts.
	AttestationBindingsFile string
	// AttestorKeys maps sw-attest signer kid -> public PEM (P6-R06).
	AttestorKeys map[string]string
	// ApprovalOIDC, when set, also accepts verified OIDC bearer JWTs
	// on the approval endpoints and records the subject.
	ApprovalOIDC *OIDCVerifier
	// StatusFile, when set, is re-read on change (mtime/size) at each
	// HandleRPC call; a refreshed token replaces the lookup atomically.
	// Malformed refreshes keep the last-good token.
	StatusFile      string
	BrokerSecretDir string
	BundlePath      string
	// P4-B lifecycle (R06/R07/R10): the mandate identity this gate enforces
	// and the optional file-backed lifecycle stores. MandateIssuedAt is the
	// recertification issuance anchor (compile stamps the bundle issuance);
	// RecertifyEvery zero declares no recertification window.
	MandateDigest          string
	MandateVersion         int
	MandateIssuedAt        time.Time
	RecertifyEvery         time.Duration
	KillSwitches           *KillSwitchStore
	BreakGlass             *BreakGlassStore
	BreakGlassRule         *BreakGlassRule
	Recerts                *RecertStore
	RequireTrustedApprover bool
	TrustedApproverKeys    map[string]string
	// ApproverRoles maps an approver identity to its authorized role (from the
	// pinned approver registry or a configured roles file); cosign_above rules
	// carrying approver_role require an exact match (P5-R04).
	ApproverRoles map[string]string
	// AllowLegacyAmountApproval permits amount-only legacy approvals (demo/frozen vectors).
	AllowLegacyAmountApproval bool
}

// MCPWrapper is the policy enforcement point for an MCP tool surface.
// ShadowTrial is a time-boxed shadow trial record (P8-R06).
type ShadowTrial struct {
	ID            string   `json:"id"`
	MandateDigest string   `json:"mandate_digest,omitempty"`
	Scope         []string `json:"scope"`
	EffectClasses []string `json:"effect_classes"`
	StartsAt      string   `json:"starts_at"`
	ExpiresAt     string   `json:"expires_at"`
	Status        string   `json:"status"` // active | expired
}

// ShadowTrials returns shadow trial records with status evaluated now.
func (w *MCPWrapper) ShadowTrials() []ShadowTrial {
	out := make([]ShadowTrial, len(w.shadowTrials))
	copy(out, w.shadowTrials)
	for i := range out {
		if out[i].Status != "active" {
			continue // concluded records are terminal, never rewritten to expired
		}
		if expiry, err := time.Parse(time.RFC3339, out[i].ExpiresAt); err == nil && w.now().UTC().After(expiry) {
			out[i].Status = "expired"
		}
	}
	return out
}

type MCPWrapper struct {
	config          MCPWrapperConfig
	configDigest    string
	configIntegrity bool
	shadowTrials    []ShadowTrial
	metrics         *Metrics
	ledger          *Ledger
	statusLookup    func(uri string, idx int) (int, error)
	// statusVersion/statusDigest pin the last accepted status list
	// (P4-R04): an older version, or the same version with different
	// content, is rejected and the last-good list keeps serving.
	statusVersion    uint64
	statusVersionSet bool
	statusDigest     string
	statusMod        time.Time
	statusSize       int64
	sessionsMu       sync.Mutex
	sessions         map[string]string
	sessionIDs       map[string]string
	// attested binds an attestation digest to the delegation/session that
	// first presented it (P6-R05 replay prevention).
	attMu        sync.Mutex
	attested     map[string]attestationBinding
	attPending   map[string]attestationBinding
	attFile      string
	otelExporter *OTLPExporter
	httpClient   *http.Client
	// taints holds per-principal provenance taint (R2; persisted when
	// config.TaintStoreDir is set, fail-closed on load error).
	taintMu      sync.Mutex
	taints       map[string]*ProvenanceTracker
	taintTiers   map[string]map[string]bool
	taintLoadErr bool
	reputation   *ReputationFile
	// sem bounds in-flight calls for overload shedding (P18-R03).
	sem       chan struct{}
	mu        sync.RWMutex
	authToken string
	// approvalAuthTokenOverride is a process-level approval credential (set
	// via SetApprovalAuthToken, e.g. mcp-serve --approval-auth-token-env);
	// applyReload preserves it across configuration reloads.
	approvalAuthTokenOverride string
	pqMu                      sync.Mutex
	// reloadMu guards the reloadable authority state (the config below and
	// everything derived from it). Calls hold the read side for their whole
	// decision; a reload swaps under the write side, so no call sees a
	// mixture of two configurations (see reload.go).
	reloadMu sync.RWMutex
	// reloadSeq serializes reload attempts so an older load can never
	// overwrite a newer one.
	reloadSeq sync.Mutex
	// configPath is the configuration file this wrapper was loaded from;
	// Reload re-reads exactly this path. Immutable after load.
	configPath string
	// bundlePolicy is the verified canonical unsigned policy body of the
	// signed bundle (P1-R06); nil when the config names no bundle.
	bundlePolicy map[string]any
	// tools is an immutable snapshot of config.Tools (atomic swap only):
	// auto-registration replaces the whole slice, readers never see a
	// torn slice. config.Tools itself is load-time config and is not
	// mutated after NewMCPWrapper.
	tools atomic.Value // []ToolMapping
}

// toolSnapshot returns the current immutable tool list.
func (w *MCPWrapper) toolSnapshot() []ToolMapping {
	if value := w.tools.Load(); value != nil {
		return value.([]ToolMapping)
	}
	return w.config.Tools
}

// setToolSnapshot atomically publishes a new immutable tool list.
func (w *MCPWrapper) setToolSnapshot(tools []ToolMapping) {
	w.tools.Store(tools)
}

// NewMCPWrapper validates configuration and installs fail-closed revocation
// lookup when the leaf delegation carries a status list.
func NewMCPWrapper(config MCPWrapperConfig) (*MCPWrapper, error) {
	// P8-R04/NB-E003/NB-E004/NB-E005: startup integrity refusals (fail closed
	// on writable/unreadable config, pin mismatch, missing hook binary).
	// An absent pin on a hand-written file config does not refuse startup but
	// fails the coverage integrity predicate (ConfigPinned=false).
	if ok, reason := checkConfigIntegrityStartup(config); !ok && !strings.Contains(reason, "no digest pin") {
		return nil, errors.New(reason)
	}
	if config.ConfigPath != "" {
		writable, err := fileGroupOrWorldWritable(config.ConfigPath)
		if err != nil {
			return nil, fmt.Errorf("NB-E003: gate config is unreadable: %w", err)
		}
		if writable {
			return nil, errors.New("NB-E003: gate config is group/world-writable; refusing to start")
		}
	}
	effectiveDigest := EffectiveConfigDigest(config)
	if config.ConfigDigestPin != "" && config.ConfigDigestPin != effectiveDigest {
		return nil, fmt.Errorf("NB-E004: config digest pin mismatch (want %s, effective %s); refusing to start", config.ConfigDigestPin, effectiveDigest)
	}
	if config.HookBinary != "" {
		if err := checkHookBinaryPresent(config.HookBinary); err != nil {
			return nil, err
		}
	}
	if len(config.Chain) == 0 || len(config.RootKeyPEM) == 0 {
		return nil, errors.New("MCP wrapper needs a delegation chain and root key")
	}
	if config.Signer == nil {
		return nil, errors.New("MCP wrapper needs a signer for receipts")
	}
	if config.BreakGlassRule != nil {
		if strings.TrimSpace(config.BreakGlassRule.Role) == "" {
			return nil, errors.New("break_glass.role is required when break_glass is configured")
		}
		if !config.BreakGlassRule.Dual || !config.BreakGlassRule.ReviewRequired {
			return nil, errors.New("break_glass requires dual control and review_required")
		}
	}
	config.Tools = append([]ToolMapping{}, config.Tools...)
	for i := range config.Tools {
		if config.Tools[i].Effect == "" {
			// Fail-closed default (P16 §P16.3): empty effect registers as
			// write, unless the operator-declared stage is read.
			if config.Tools[i].Stage == StageRead {
				config.Tools[i].Effect = "read"
			} else {
				config.Tools[i].Effect = "write"
			}
		} else if !validEffectClass(config.Tools[i].Effect) {
			return nil, fmt.Errorf("TL-E002: tool %q effect class %q not in closed set (read|write|spend|deploy|delete|export|privilege)", config.Tools[i].Name, config.Tools[i].Effect)
		}
	}
	if config.Mode == OperatorModeShadow && config.ShadowExpiresAt == "" {
		return nil, errors.New("NB-E006: shadow mode requires shadow_expires_at (time-boxed trial)")
	}
	if config.ShadowExpiresAt != "" {
		if _, err := time.Parse(time.RFC3339, config.ShadowExpiresAt); err != nil {
			return nil, fmt.Errorf("NB-E006: shadow_expires_at is not RFC3339: %w", err)
		}
	}
	// P12-R08/CN-E007: production consequential actions require durable
	// approval consumption; an in-memory ledger alone silently loses
	// replay protection across restarts.
	if config.Fleet == "production" {
		consequential := false
		for _, tool := range config.Tools {
			if tool.Stage == StageSideEffect {
				consequential = true
				break
			}
		}
		durableApproval := config.ApprovalStoreDir != "" ||
			(config.Ledger != nil && config.Ledger.ApprovalStoreDir != "") ||
			(config.ApprovalWorkflow != nil && config.ApprovalWorkflow.durable != nil) ||
			isDurableConsumption(config.Consumption)
		if consequential && !durableApproval {
			return nil, errors.New("CN-E007: production consequential actions require a durable approval consumption store (approval_store_dir or durable approval workflow)")
		}
	}
	// P15-R01: retention horizon vs object-lock retain-until (constructor
	// placement so library configs cannot bypass the loader check).
	if config.EvidenceRetention != "" {
		retention, rerr := time.ParseDuration(config.EvidenceRetention)
		if rerr != nil {
			return nil, fmt.Errorf("evidence_retention must be a Go duration: %w", rerr)
		}
		lockMode, retainUntilStr := "", ""
		if config.Ledger != nil {
			lockMode, retainUntilStr = config.Ledger.ObjectLockMode, config.Ledger.ObjectLockRetainUntil
		}
		if lockMode == "" {
			return nil, fmt.Errorf("evidence_retention set but no object lock configured: retention is unenforceable without WORM storage (P15-R01)")
		}
		retainUntil, perr := time.Parse(timeLayout, retainUntilStr)
		if perr != nil || retainUntil.Before(time.Now().Add(retention)) {
			return nil, fmt.Errorf("object lock retain_until %s is shorter than evidence_retention %s: refusing shorter-than-policy retention (P15-R01)", retainUntilStr, config.EvidenceRetention)
		}
	}
	if config.Fleet == "production" {
		if signerIsDev(config.Signer) {
			return nil, errors.New("BR-E001: dev keys not allowed in production (including wrapped in RotatingSigner): use ExternalSigner or RotatingSigner via key rotation")
		}
		if config.PQSigner != nil {
			if def, derr := DefaultPQSigner(); derr == nil && def != nil && config.PQSigner == def {
				return nil, errors.New("BR-E001: default dev PQ signer not allowed in production: supply a custody PQSigner")
			}
		}
		// P6-R01: production refuses dev attestations at startup.
		for _, hop := range config.Chain {
			if hop.Attestation == nil {
				continue
			}
			if hop.Attestation.IsDev() {
				return nil, errors.New("WA-E005: production refuses dev attestation")
			}
			if !hop.Attestation.ProductionMethod() {
				return nil, fmt.Errorf("WA-E001: production attestation method %q is not allowlisted", hop.Attestation.Method)
			}
		}

		if config.Profile.AllowUnapprovedSideEffect {
			return nil, errors.New("allow_unapproved_side_effect is not allowed in production")
		}
		if config.Mode == OperatorModeShadow {
			return nil, errors.New("mode shadow is not allowed in production; shadow is trial-only")
		}
		// Founder decision 1 (P3-R08): production consequential spend REQUIRES
		// a durable budget store. A spend-capable production gate (chain
		// budget caps, a sum_max predicate, or a budget-key tool) without one
		// fails closed at load instead of silently relying on predicates
		// alone. Non-spend production gates and non-production fleets are
		// unaffected.
		if config.BudgetStore == nil {
			authority, err := productionSpendAuthority(config)
			if err != nil {
				return nil, fmt.Errorf("budget store: %w", err)
			}
			if authority != "" {
				return nil, fmt.Errorf("production spend requires a durable budget store: %s authorizes spend but no budget store is configured (PR-E006)", authority)
			}
		}

	}
	for _, domain := range config.TrustDomainAllowlist {
		if strings.TrimSpace(domain) == "" {
			return nil, errors.New("trust_domain_allowlist entries must be non-empty")
		}
	}
	if config.MaxAttestationAgeSeconds < 0 {
		return nil, errors.New("max_attestation_age_seconds must not be negative")
	}
	if config.Fleet == "production" && len(config.TrustDomainAllowlist) == 0 {
		for _, hop := range config.Chain {
			if hop.Attestation != nil {
				return nil, errors.New("WA-E003: production attestation requires a non-empty trust_domain_allowlist")
			}
		}
	}
	if config.RequireAttestation {
		if len(config.Chain) == 0 || config.Chain[len(config.Chain)-1].Attestation == nil {
			return nil, errors.New("WA-E001: attestation required but none is bound to the leaf delegation")
		}
	}
	ledger := config.Ledger
	if ledger == nil {
		ledger = &Ledger{}
	}
	if ledger.ApprovalStoreDir == "" && config.ApprovalStoreDir != "" {
		ledger.ApprovalStoreDir = config.ApprovalStoreDir
	}
	if ledger.SinkMaxBytes == 0 && config.SinkMaxBytes != 0 {
		ledger.SinkMaxBytes = config.SinkMaxBytes
	}
	if config.BudgetStore != nil {
		if err := config.BudgetStore.RegisterChainCaps(config.Chain); err != nil {
			return nil, fmt.Errorf("budget store: %w", err)
		}
		// On open, an abandoned hold is decided from receipt evidence; with no
		// evidence it stays charged as unresolved (never returned).
		if _, err := config.BudgetStore.ReconcileFromEvidence(budgetEvidenceFromLedger(ledger)); err != nil {
			return nil, fmt.Errorf("budget store reconcile: %w", err)
		}
	}
	if config.Metrics == nil {
		// Every gate gets a metric surface: reload outcomes and bundle
		// staleness must be observable, not inferred.
		config.Metrics = NewMetrics()
	}
	_, integrityReason := checkConfigIntegrity(config)
	wrapper := &MCPWrapper{config: config, configDigest: effectiveDigest, configIntegrity: integrityReason == "", metrics: config.Metrics, ledger: ledger, attFile: config.AttestationBindingsFile,
		sessions:   map[string]string{},
		httpClient: &http.Client{CheckRedirect: SafeRedirect, Timeout: config.DownstreamTimeout},
		sem:        newCallSemaphore(config.MaxConcurrentCalls)}
	if config.BudgetStore != nil {
		if count, err := config.BudgetStore.UnresolvedCount(); err == nil {
			wrapper.metrics.SetBudgetUnresolved(count)
		}
	}
	wrapper.setToolSnapshot(append([]ToolMapping(nil), config.Tools...))
	if config.Mode == OperatorModeShadow {
		scope := make([]string, 0, len(config.Tools))
		seenEffects := map[string]bool{}
		var effects []string
		for _, tool := range config.Tools {
			scope = append(scope, tool.Name)
			if tool.Effect != "" && !seenEffects[tool.Effect] {
				seenEffects[tool.Effect] = true
				effects = append(effects, tool.Effect)
			}
		}
		wrapper.shadowTrials = append(wrapper.shadowTrials, ShadowTrial{
			ID:            "shadow-" + effectiveDigest[:min(12, len(effectiveDigest))],
			MandateDigest: config.MandateDigest, Scope: scope, EffectClasses: effects,
			StartsAt: time.Now().UTC().Format(timeLayout), ExpiresAt: config.ShadowExpiresAt, Status: "active",
		})
		// No report write at construction: candidate construction during a
		// reload must not clobber the persisted history before apply gates
		// pass. Reports persist on reload-apply and via `agentid shadow report`.
	}
	if config.OTelEndpoint != "" {
		wrapper.otelExporter = &OTLPExporter{Endpoint: config.OTelEndpoint}
	}
	if config.StatusToken != "" {
		if len(config.StatusKeys) == 0 {
			return nil, errors.New("status token supplied without signing keys")
		}
		// Validate the token once at startup; the accepted version+content
		// digest seeds the monotonic check. A stale/unusable startup token
		// does NOT prevent the gate from starting: status-dependent
		// consequential calls fail closed (AT-E009) until a fresh token is
		// delivered by pull or /status/push, which keeps restart/push
		// recovery possible.
		version, digest, lookup, err := statusLookupFromTokenAt(config.StatusToken, config.StatusKeys,
			config.Profile.MaxStatusAge, config.Profile.MaxClockSkew, wrapper.now)
		if err != nil {
			wrapper.metrics.RecordVerificationFailure()
		} else {
			wrapper.statusVersion, wrapper.statusVersionSet, wrapper.statusDigest = version, true, digest
			wrapper.statusLookup = lookup
		}
	}
	// Only seed the status-file change detector when a live lookup is already
	// installed. With no/ stale startup token the file must be read on the
	// first call, so an already-present fresh status_file can recover the gate.
	if config.StatusFile != "" && wrapper.statusLookup != nil {
		if info, err := os.Stat(config.StatusFile); err == nil {
			wrapper.statusMod = info.ModTime()
			wrapper.statusSize = info.Size()
		}
	}
	// Scope normalization + tool-policy validation at construction (mirrors
	// the loader; applies with or without a broker configured).
	if config.SessionScope == "" {
		config.SessionScope = "per_call"
		for _, tool := range config.Tools {
			if tool.SessionScoped {
				config.SessionScope = "session"
				break
			}
		}
	}
	switch config.SessionScope {
	case "per_call", "session", "task":
	default:
		return nil, fmt.Errorf("session_scope must be per_call, session, or task, got %q", config.SessionScope)
	}
	for _, tool := range config.Tools {
		if tool.FallbackPolicy != "" && tool.FallbackPolicy != "deny" && tool.FallbackPolicy != "static_key" {
			return nil, fmt.Errorf("tools[%s]: fallback_policy must be empty, deny, or static_key", tool.Name)
		}
		if tool.FallbackPolicy == "static_key" {
			if tool.Connector != nil {
				return nil, fmt.Errorf("tools[%s]: fallback_policy static_key is not supported on connector tools", tool.Name)
			}
			if tool.StaticCredentialEnv == "" || tool.StaticCredentialEnv == tool.CredentialEnv {
				return nil, fmt.Errorf("tools[%s]: fallback_policy static_key requires a distinct static_credential_env", tool.Name)
			}
		}
		if config.SessionScope == "per_call" && tool.SessionScoped {
			return nil, fmt.Errorf("tools[%s] is session_scoped but session_scope is per_call", tool.Name)
		}
	}
	if config.Broker != nil {
		if err := config.Broker.LoadError(); err != nil {
			return nil, fmt.Errorf("broker lease store corrupt: %w", err)
		}
		config.Broker.SessionScope = config.SessionScope
	}
	wrapper.config.SessionScope = config.SessionScope
	if config.SessionScope != "" {
		wrapper.configDigest = EffectiveConfigDigest(wrapper.config)
	}
	if config.ApprovalWorkflow != nil && config.ApprovalWorkflow.NowFunc == nil && config.Now != nil {
		config.ApprovalWorkflow.NowFunc = config.Now
	}
	if config.Now != nil {
		if wrapper.config.BudgetStore != nil {
			wrapper.config.BudgetStore.now = config.Now
		}
		if wrapper.config.KillSwitches != nil {
			wrapper.config.KillSwitches.now = config.Now
		}
		if wrapper.config.BreakGlass != nil {
			wrapper.config.BreakGlass.now = config.Now
		}
		if wrapper.config.Recerts != nil {
			wrapper.config.Recerts.now = config.Now
		}
	}
	if config.Broker != nil && config.Broker.StatusCheck == nil {
		// The broker is an authority path too (lease issue/resolve): route its
		// status consultation through the same live-status contract as Act.
		// A caller-supplied check is preserved, never overwritten.
		config.Broker.StatusCheck = func() error { return wrapper.checkChainStatus() }
	}
	if err := wrapper.loadAttestationBindings(); err != nil {
		return nil, err
	}
	if _, err := wrapper.RecoverOrphanedIntents(); err != nil {
		return nil, fmt.Errorf("intent recovery: %w", err)
	}
	if wf := config.ApprovalWorkflow; wf != nil {
		if wf.Metrics == nil {
			wf.Metrics = wrapper.metrics
		}
		if wf.OnReject == nil {
			wf.OnReject = func(req *ApprovalRequest) error {
				reason := "approval rejected: " + req.ID
				if req.EnvelopeDigest != "" {
					reason += " envelope=" + req.EnvelopeDigest
				}
				if req.DelegationID != "" {
					reason += " delegation=" + req.DelegationID
				}
				if id := wrapper.appendDenialReceipt(req.Action, req.System, reason); id == "" {
					return errors.New("rejection receipt mint failed")
				}
				return nil
			}
		}
	}
	if config.ApprovalWorkflow != nil && config.ApprovalWorkflow.StatusCheck == nil {
		// Approval grant is an authority path too: consult the same live-status
		// contract before approving.
		config.ApprovalWorkflow.StatusCheck = func() error { return wrapper.checkChainStatus() }
	}
	wrapper.loadTaintStore()
	if config.ReputationFile != "" {
		repFile, err := LoadReputationFile(config.ReputationFile, config.ReputationTrustedKeys)
		if err != nil {
			return nil, fmt.Errorf("reputation: %w", err)
		}
		wrapper.reputation = repFile
	}
	return wrapper, nil
}

func checkStatusAtIssuedTime(token string, idx int, keys map[string]string, maxAge int) (int, error) {
	parts := splitToken(token)
	if len(parts) != 3 {
		return 0, errors.New("malformed status token")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return 0, err
	}
	payload, err := DecodeJSON(payloadJSON)
	if err != nil {
		return 0, err
	}
	return CheckStatus(token, idx, keys, maxAge, intValue(AsMap(payload)["iat"]))
}

// HandleRPC handles one JSON-RPC 2.0 request. Only tools/call reaches the
// downstream service; tools/list advertises names without credentials.
//
// The call holds the reload read lock for its whole decision: a concurrent
// reload waits for it, so every field it reads comes from one configuration.
// credentialEnvNames lists every configured downstream credential variable
// (static config plus auto-registered snapshot tools).
func (w *MCPWrapper) credentialEnvNames() []string {
	var names []string
	seen := map[string]bool{}
	for _, tool := range append(append([]ToolMapping{}, w.config.Tools...), w.toolSnapshot()...) {
		if tool.CredentialEnv != "" && !seen[tool.CredentialEnv] {
			seen[tool.CredentialEnv] = true
			names = append(names, tool.CredentialEnv)
		}
	}
	return names
}

// now returns the injected clock time or the real clock.
func (w *MCPWrapper) now() time.Time {
	if w.config.Now != nil {
		return w.config.Now()
	}
	return time.Now()
}

// shadowActive reports whether a shadow trial is currently running
// (mode shadow and not expired, P8-R06).
func (w *MCPWrapper) shadowActive() bool {
	if w.config.Mode != OperatorModeShadow {
		return false
	}
	if w.config.ShadowExpiresAt == "" {
		return false
	}
	expiry, err := time.Parse(time.RFC3339, w.config.ShadowExpiresAt)
	if err != nil {
		return false
	}
	return !w.now().UTC().After(expiry)
}

// shadowGuardBlocks reports whether shadow must not execute this tool:
// irreversible effect class or an uncovered path (P8-R06/NB-E006).
func (w *MCPWrapper) shadowGuardBlocks(mapping ToolMapping, action map[string]any) (bool, string) {
	if irreversibleEffectClass(mapping.Effect, mapping.Stage) ||
		irreversibleEffectClass(stringField(action, "effect"), "") {
		return true, "shadow trial must not apply to an irreversible effect class (NB-E006)"
	}
	if mapping.Effect == "" && stringField(action, "effect") == "" {
		return true, "shadow trial must not apply to an unclassified effect (NB-E006)"
	}
	// Gate-on-path is the shadow-relevant half of coverage: every tool here
	// reached the gate, but a failed config integrity voids the trial. (A
	// custody-less child-forward path still grades UNCOVERED in the coverage
	// report; it is not blocked from shadow trials, whose historical use is
	// precisely wrap/proxy interception.)
	if !w.configIntegrity {
		return true, "shadow trial must not apply to an uncovered path (NB-E006)"
	}
	return false, ""
}

// newCallSemaphore builds the overload bound (default 128 in-flight).
func newCallSemaphore(maxConcurrent int) chan struct{} {
	if maxConcurrent <= 0 {
		maxConcurrent = 128
	}
	return make(chan struct{}, maxConcurrent)
}

func (w *MCPWrapper) HandleRPC(ctx context.Context, request map[string]any) map[string]any {
	w.reloadMu.RLock()
	defer w.reloadMu.RUnlock()
	return w.handleRPC(ctx, request)
}

// shedOverload records and returns the explicit overload denial (OP-E002).
func (w *MCPWrapper) shedOverload(request map[string]any) map[string]any {
	if w.metrics != nil {
		w.metrics.RecordDecision("shed")
	}
	actionName, system := "", ""
	if params := AsMap(request["params"]); params != nil {
		if mapping, ok := w.tool(stringField(params, "name")); ok {
			actionName, system = mapping.Action, mapping.System
		}
	}
	receiptID := w.appendDenialReceipt(actionName, system, "OP-E002: overloaded; shed explicit denial")
	return rpcError(request["id"], -32000, "blocked: OP-E002 overloaded; shed explicit denial", receiptID)
}

// handleRPC is the unlocked decision path. Callers must hold reloadMu for
// reading (HandleRPC does; the proxy and hook entry points hold it across
// their own config reads and call this instead of re-entering HandleRPC,
// because a recursive read lock can deadlock behind a waiting writer).
func (w *MCPWrapper) handleRPC(ctx context.Context, request map[string]any) (response map[string]any) {
	// P18-R03/OP-E002: overload sheds as an explicit receipted denial at
	// every entrypoint (HandleRPC, hook Decide, proxy ProcessClient all
	// funnel here — acquiring in HandleRPC alone would bypass hook/proxy).
	if w.sem != nil {
		select {
		case w.sem <- struct{}{}:
			defer func() { <-w.sem }()
		default:
			return w.shedOverload(request)
		}
	}
	started := time.Now()
	// Async PQ drain (D3): best-effort after the call settles; the queue is
	// durable, so a failure here only delays the PQ leg, never loses it.
	if w.config.PQAsync {
		defer w.drainAsyncPQ()
	}
	defer func() {
		outcome := "allow"
		if AsMap(response["error"]) != nil {
			outcome = "deny"
			if w.shadowActive() {
				// Intentionally future-proof: no error path annotates a
				// verdict today, so this branch always yields shadow_error.
				// If a future path attaches agentid_shadow to an error, it
				// must count as shadow_deny, never enforce deny.
				if _, ok := shadowVerdictOf(response); ok {
					outcome = "shadow_deny"
				} else {
					// Drift, credential and downstream failures carry no
					// gate verdict; counting them as enforce denials would
					// pollute production dashboards from a trial run.
					outcome = "shadow_error"
				}
			}
		} else if verdict, ok := shadowVerdictOf(response); ok && w.shadowActive() {
			outcome = "shadow_" + verdict
		}
		if w.metrics != nil {
			w.metrics.RecordDecision(outcome)
			w.metrics.RecordDecisionLatency(outcome, time.Since(started))
		}
		w.mu.RLock()
		exporter := w.otelExporter
		var leaf Delegation
		if len(w.config.Chain) > 0 {
			leaf = w.config.Chain[len(w.config.Chain)-1]
		}
		w.mu.RUnlock()
		if exporter != nil {
			go w.emitDecisionSpan(exporter, request, response, outcome, leaf)
		}
	}()
	id := request["id"]
	method := stringField(request, "method")
	if method != "tools/call" && method != "tools/list" {
		return rpcError(id, -32601, "method not found: "+method, "")
	}
	if method == "tools/list" {
		tools := []any{}
		for _, tool := range w.toolSnapshot() {
			tools = append(tools, map[string]any{"name": tool.Name, "description": "gated by agentid"})
		}
		return map[string]any{"jsonrpc": "2.0", "id": id,
			"result": map[string]any{"tools": tools}}
	}
	params := AsMap(request["params"])
	name := stringField(params, "name")
	arguments := AsMap(params["arguments"])
	reservedAttempts := ReservedKeyAttempts(arguments)
	var denialObligations []any
	if len(reservedAttempts) > 0 {
		denialObligations = append(denialObligations, reservedKeyObligation(reservedAttempts))
	}
	mapping, ok := w.tool(name)
	if !ok {
		return rpcError(id, -32601, "blocked: denied_unknown_tool",
			w.appendDenialReceipt(name, "", "unknown tool: "+name, denialObligations...))
	}
	// R7 slices (c/d): reputation pre-policy check — a listed
	// package/URL denies before Act unless a live scoped exception
	// covers this exact candidate version.
	if w.reputation != nil {
		if denied, pattern := w.reputation.ReputationDenied(collectStringLeaves(arguments), w.now()); denied {
			msg := "blocked: reputation_denied " + pattern
			return rpcError(id, -32000, "blocked: reputation_denied",
				w.appendDenialReceipt(mapping.Action, mapping.System, msg))
		}
	}
	if implied := ImpliedActsForKey(arguments); implied != "" {
		msg := fmt.Sprintf("ID-E006: implied acts-for key %q is not authority; use a signed delegation link", implied)
		return rpcError(id, -32000, coarseBlockMessage(msg),
			w.appendDenialReceipt(mapping.Action, mapping.System, msg, denialObligations...))
	}
	action, err := w.actionFrom(mapping, arguments)
	if err != nil {
		return rpcError(id, -32602, coarseBlockMessage("invalid arguments: "+err.Error()),
			w.appendDenialReceipt(mapping.Action, mapping.System, "invalid arguments: "+err.Error(), denialObligations...))
	}
	if w.config.BundleTTL > 0 && !w.config.BundleIssuedAt.IsZero() {
		age := w.now().Sub(w.config.BundleIssuedAt)
		if w.metrics != nil {
			w.metrics.SetBundleAge(age.Seconds())
		}
		if bundleExpired(w.now(), w.config.BundleIssuedAt, w.config.BundleTTL) {
			msg := "bundle stale beyond TTL"
			return rpcError(id, -32000, coarseBlockMessage(msg),
				w.appendDenialReceipt(mapping.Action, mapping.System, msg, denialObligations...))
		}
	}
	// P4-R07: a kill switch denies every tools/call beneath its scope at the
	// next call, with a receipt naming the switch. Unreadable/corrupt switch
	// state denies too (unknown state). When the receipt signer is down the
	// denial stands and only the signed receipt is lost (P13-R01(a)).
	if w.config.KillSwitches != nil {
		rec, hit, kerr := w.config.KillSwitches.Check(w.chainAgentIDs(), w.config.MandateDigest)
		msg := ""
		switch {
		case kerr != nil:
			msg = fmt.Sprintf("LC-E006: kill switch state unreadable/corrupt: %v", kerr)
		case hit:
			msg = fmt.Sprintf("LC-E006: kill switch active scope=%s activated_by=%s activated_at=%s receipt=%s",
				rec.Scope, rec.ActivatedBy.Subject, rec.ActivatedAt.Format(time.RFC3339), rec.ReceiptID)
		}
		if msg != "" {
			return rpcError(id, -32000, coarseBlockMessage(msg),
				w.appendDenialReceipt(mapping.Action, mapping.System, msg, denialObligations...))
		}
	}
	policy := w.config.Profile
	if provider := w.policyProvider(); provider != nil {
		resolved, err := provider()
		if err != nil {
			w.recordVerificationFailure()
			return rpcError(id, -32000, coarseBlockMessage("policy unavailable: "+err.Error()), w.appendDenialReceipt(stringField(action, "action"), mapping.System, "policy unavailable: "+err.Error(), denialObligations...))
		}
		policy = resolved
	}
	// S2-01 F1: production consequential actions require approval; no opt-out in production.
	if w.config.Fleet == "production" {
		policy.RequireApprovalForSideEffect = true
		policy.AllowUnapprovedSideEffect = false
		// S2-07 strict: signed + trusted provenance + trusted approver; no legacy.
		policy.RequireSignedApprovals = true
		policy.RequireTrustedProvenance = true
		// policy.RequireTrustedApprover is set from w.config for production.
	}
	// The unknown-effect catch-all is decided on a fresh bundle with an
	// available policy: a stale bundle must not route requests to review.
	if response, decided := w.gateUnknownEffect(id, mapping, action, AsMap(params["arguments"]), denialObligations...); decided {
		return response
	}
	var approval map[string]any
	schemaDrift := false
	manifestDrift := false
	approvalRequestID := ""
	if approvalRequestID = stringField(AsMap(params["arguments"]), "approval_request_id"); approvalRequestID != "" && w.config.ApprovalWorkflow != nil {
		request, err := w.config.ApprovalWorkflow.Get(approvalRequestID)
		if err != nil || request.Status != "approved" {
			msg := "approval request is not approved"
			return rpcError(id, -32000, msg,
				w.appendDenialReceipt(mapping.Action, mapping.System, msg, denialObligations...))
		}
		approval = request.Approval
		schemaDrift = request.ToolSchemaDigest != "" && request.ToolSchemaDigest != stringField(action, "tool_schema_digest")
		manifestDrift = request.ToolManifestDigest != "" && request.ToolManifestDigest != stringField(action, "tool_manifest_digest")
	}
	// P4-R10: a mandate past its recertification window is recert_due and a
	// consequential (write or side-effect) call requires a recorded
	// re-approval — a valid signed recertification record, or an approved
	// recertification approval request bound to this envelope. The one
	// documented break-glass consumption (P4-R06): under a mandate break-glass
	// rule (dual + review required), an active scoped grant substitutes for
	// that re-approval only; it never bypasses permission, status, kill-switch,
	// budget or ordinary approval checks. An active grant matching the rule's
	// role is preferred; an expired/unreviewed/role-mismatched covering grant
	// denies with LC-E005 in the reason only when no active matching grant
	// exists. A consumed grant is recorded in the signed receipt's obligations
	// (P4-C F7: never silent).
	var breakGlassUsed *BreakGlassGrant
	if isConsequentialMutationStage(action) && w.recertificationDue() &&
		!w.recertificationSatisfied(action, approvalRequestID) {
		grant, bgErr := w.breakGlassAllowance(action)
		if grant == nil {
			reason := fmt.Sprintf("recert_due: mandate %s is past its recertification window and requires re-approval (P4-R10)", w.config.MandateDigest)
			if bgErr != nil {
				reason = bgErr.Error() + "; " + reason
			}
			msg := "blocked: " + reason
			response := rpcError(id, -32000, coarseBlockMessage(reason), w.appendDenialReceipt(mapping.Action, mapping.System, msg, denialObligations...))
			data := AsMap(AsMap(response["error"])["data"])
			data["obligation"] = "recertification"
			if w.config.ApprovalWorkflow != nil {
				req, created, err := w.config.ApprovalWorkflow.RequestFromAction(action,
					w.config.Chain[len(w.config.Chain)-1].ID, "recertification", reason,
					ApprovalContext{MandateHead: w.config.MandateDigest,
						ChainHead: w.config.Chain[len(w.config.Chain)-1].ID, ThresholdHit: "recertification window"})
				if err == nil {
					data["approval_request_id"] = req.ID
					if created && w.config.ApprovalNotifier != nil {
						_ = w.config.ApprovalNotifier.Notify(req)
					}
				}
			}
			return response
		}
		breakGlassUsed = grant
	}
	var extraObligations []any
	if breakGlassUsed != nil {
		extraObligations = append(extraObligations, map[string]any{
			"type": "break_glass", "grant_id": breakGlassUsed.ID, "scope": breakGlassUsed.Scope,
			"role": breakGlassUsed.Role, "expires_at": breakGlassUsed.ExpiresAt.UTC().Format(time.RFC3339),
			"status": "used",
		})
	}
	w.refreshStatusFileIfChanged()
	statusLookup := w.currentStatusLookup()
	// Serialize receipt minting: Act reads the current chain head and
	// appends; concurrent calls would interleave prev_hash and break the
	// hash chain. The returned receipt is authoritative — never read
	// len-1 after unlock. Downstream execution stays outside the lock.
	// P8-R06/NB-E006 + NB-E005 call-time hook check: before Act, so no
	// approval is consumed and no downstream result is needed for the block.
	if w.config.HookBinary != "" {
		if err := checkHookBinaryPresent(w.config.HookBinary); err != nil {
			msg := "blocked: " + err.Error()
			return rpcError(id, -32000, coarseBlockMessage(err.Error()), w.appendDenialReceipt(mapping.Action, mapping.System, msg))
		}
	}
	if w.shadowActive() {
		if blocks, why := w.shadowGuardBlocks(mapping, action); blocks {
			msg := "blocked: " + why
			return rpcError(id, -32000, coarseBlockMessage(why), w.appendDenialReceipt(mapping.Action, mapping.System, msg))
		}
	}
	var receipt *Receipt
	var result ValidationResult
	w.mu.Lock()
	func() {
		defer w.mu.Unlock()
		receipt, result, err = Act(w.ledger, w.config.Chain, action, policy,
			w.config.RootKeyPEM, ActOptions{
				Fleet: w.config.Fleet, Signer: w.config.Signer, PQSigner: w.config.PQSigner,
				PQAsync: w.config.PQAsync, PQQueueDir: w.config.PQQueueDir,
				Approval:            firstApproval(approval, w.config.Approval),
				StatusLookup:        statusLookup,
				ExtraObligations:    extraObligations,
				ReservedKeyAttempts: reservedAttempts,
				Trace:               w.config.Trace, SkipReplayConsume: true, // gate consumes replay keys post-verify in closure (P10-R06)
				RequireTrustedApprover: w.config.RequireTrustedApprover, TrustedApproverKeys: w.config.TrustedApproverKeys,
				ApproverRoles:             w.config.ApproverRoles,
				MandateHead:               w.config.MandateDigest,
				PackDigest:                w.config.PackDigest,
				ConfigDigest:              w.configDigest,
				At:                        w.now().UTC().Format(timeLayout),
				Consumption:               w.config.Consumption,
				AllowLegacyAmountApproval: w.config.AllowLegacyAmountApproval,
				TrustDomainAllowlist:      w.config.TrustDomainAllowlist,
				MaxAttestationAgeSeconds:  w.config.MaxAttestationAgeSeconds,
				RequireAttestation:        w.config.RequireAttestation,
				AttestationReplay:         w.replayAttestation,
				AttestationBind:           w.bindAttestations,
				AttestorKeys:              w.config.AttestorKeys,
				AttestationCommit:         w.commitAttestations,
				AttestationRelease:        w.releaseAttestations,
			})
	}()
	if err != nil {
		w.recordVerificationFailure()
		return rpcError(id, -32000, "receipt failed: "+err.Error(), "")
	}
	if receipt == nil {
		// Act minted no receipt (e.g. NormalizeSensitivity early return):
		// receipt the denial here so the gate never proceeds unreceipted.
		return rpcError(id, -32000, coarseBlockMessage(result.Reason),
			w.appendDenialReceipt(mapping.Action, mapping.System, result.Reason, denialObligations...))
	}
	if schemaDrift {
		if err := w.appendDownstreamResult(receipt, "not_executed", "not_executed", false, false); err != nil {
			return rpcError(id, -32000, "receipt failed: "+err.Error(), receipt.ID)
		}
		return rpcError(id, -32000, "blocked: drift_blocked", receipt.ID)
	}
	if manifestDrift {
		if err := w.appendDownstreamResult(receipt, "not_executed", "not_executed", false, false); err != nil {
			return rpcError(id, -32000, "receipt failed: "+err.Error(), receipt.ID)
		}
		return rpcError(id, -32000, "blocked: drift_blocked", receipt.ID)
	}
	// R2 slice (a): taint. A valid read joins its mapping provenance
	// into the principal's label set; a valid outward-effect call by a
	// principal with observed untrusted provenance is blocked before
	// consumption/downstream (enforce mode; shadow only observes).
	if result.Outcome == "valid" {
		effect := mapping.Effect
		if effect == "" {
			effect = stringField(action, "effect")
		}
		taintKey := w.taintPrincipalKey()
		if effect == "read" {
			w.observeTaint(taintKey, mapping.Provenance, mapping.SensitivityTier)
		} else if effect != "" && !w.shadowActive() && w.taintTierOutsideClasses(taintKey) {
			if err := w.appendDownstreamResult(receipt, "not_executed", "taint_blocked", false, false, "error_code:TN-E002"); err != nil {
				return rpcError(id, -32000, "receipt failed: "+err.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "blocked: taint_tier_outside_data_classes", receipt.ID)
		} else if effect != "" && !w.shadowActive() && w.taintUntrusted(taintKey) {
			if err := w.appendDownstreamResult(receipt, "not_executed", "taint_blocked", false, false, "error_code:TN-E001"); err != nil {
				return rpcError(id, -32000, "receipt failed: "+err.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "blocked: taint_untrusted_principal", receipt.ID)
		}
	}
	// Approval consumption: for broker-leased HTTP tools it is deferred
	// until after credential resolution succeeds, so a lease failure after
	// an allow releases the consumption instead of burning it (P9-R02).
	// P10-R06: verify the executing envelope digest BEFORE any approval
	// consumption or downstream effect, on every execution path.
	if err := verifyExecutingEnvelope(action, receipt); err != nil {
		if aerr := w.appendDownstreamResult(receipt, "not_executed", "envelope_mutated", false, false, "error_code:EN-E004"); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		return rpcError(id, -32000, "EN-E004: envelope mutated after decision", receipt.ID)
	}
	consumeApproval := func() error {
		if result.Outcome != "valid" {
			return nil
		}
		type replayKey struct {
			key   string
			nonce bool
		}
		var keys []replayKey
		if policy.RequireApprovalForSideEffect && stringField(action, "stage") == StageSideEffect && !policy.AllowUnapprovedSideEffect {
			if appr := firstApproval(approval, w.config.Approval); appr != nil {
				if rk := approvalReplayKey(appr); rk != "" {
					keys = append(keys, replayKey{key: rk})
				}
				if nk := approvalNonceKey(appr); nk != "" {
					keys = append(keys, replayKey{key: nk, nonce: true})
				}
			}
		}
		if approvalRequestID != "" && w.config.ApprovalWorkflow != nil {
			wf := w.config.ApprovalWorkflow
			if wf.durable != nil {
				// R3 slice b / D-19: workflow consume + replay claims in
				// one durable transaction — a replay failure cannot burn
				// the workflow approval.
				strKeys := make([]string, 0, len(keys))
				for _, k := range keys {
					strKeys = append(strKeys, k.key)
				}
				return wf.ConsumeWithKeys(approvalRequestID, strKeys)
			}
			if _, err := wf.Consume(approvalRequestID); err != nil {
				return err
			}
		}
		for _, k := range keys {
			if !w.claimReplayKey(k.key) {
				if k.nonce {
					return errors.New("approval replay: nonce already used")
				}
				return errors.New("approval replay: already used")
			}
		}
		return nil
	}
	deferApprovalConsume := (mapping.DownstreamURL != "" && mapping.Connector == nil) || w.connectorResolvable(mapping)
	if !deferApprovalConsume {
		if err := consumeApproval(); err != nil {
			return rpcError(id, -32000, err.Error(), receipt.ID)
		}
	}
	verdict := "allow"
	if result.Outcome != "valid" {
		verdict = "deny"
	}
	// S2-01 no-shadow: consequential-approval failure blocks downstream in
	// every mode, including shadow; shadow stays trial-only otherwise.
	s2_01Denied := false
	for _, ev := range result.ConstraintsEvaluated {
		m := AsMap(ev)
		if stringField(m, "constraint") == "require_approval_for_side_effect" && m["satisfied"] == false {
			s2_01Denied = true
			break
		}
	}
	// finding 3: any consequential S2-01 invalid in shadow must not forward.
	if result.Outcome != "valid" && policy.RequireApprovalForSideEffect &&
		stringField(action, "stage") == StageSideEffect {
		s2_01Denied = true
	}
	if (result.Outcome != "valid" && !w.shadowActive()) || s2_01Denied {
		// P11-R11: agent-facing denial is coarse (reason code only); the
		// full evaluated facts stay in the signed receipt.
		coarse := string(result.ReasonCode)
		if coarse == "" {
			coarse = "denied_indeterminate"
		}
		response := rpcError(id, -32000, "blocked: "+coarse, receipt.ID)
		if w.config.ApprovalWorkflow != nil {
			obligation := firstObligationType(result.Obligations)
			if obligation != "" {
				ctx := ApprovalContext{MandateHead: w.config.MandateDigest,
					ChainHead: w.config.Chain[len(w.config.Chain)-1].ID}
				for _, raw := range result.Obligations {
					ob := AsMap(raw)
					if stringField(ob, "type") == obligation {
						ctx.ApproverRole = stringField(ob, "approver_role")
						ctx.Dual = ob["dual"] == true
						ctx.ThresholdHit = stringField(ob, "value")
						break
					}
				}
				request, created, err := w.config.ApprovalWorkflow.RequestFromAction(action,
					w.config.Chain[len(w.config.Chain)-1].ID, obligation, result.Reason, ctx)
				if err == nil {
					AsMap(AsMap(response["error"])["data"])["approval_request_id"] = request.ID
					if created && w.config.ApprovalNotifier != nil {
						_ = w.config.ApprovalNotifier.Notify(request)
					}
				}
			}
		}
		return response
	}
	if mapping.DownstreamURL == "" && mapping.Connector == nil {
		if aerr := w.appendDownstreamResult(receipt, "not_executed", "no_downstream", false, false); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		success := map[string]any{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]any{
				"_meta": map[string]any{"receipt_id": receipt.ID},
			},
		}
		if w.shadowActive() {
			return withShadowVerdict(success, verdict, receipt.ID)
		}
		return success
	}
	// P2-R05: a spending call reserves on every ancestor budget key before
	// the downstream effect and settles after it - commit on success, release
	// on failure. A lost reservation is a hard block in every mode (like
	// S2-01): a budget race must never overspend just because the mode is
	// shadow.
	reservation, budgetErr := w.reserveActionBudget(action)
	if budgetErr != nil {
		if aerr := w.appendDownstreamResult(receipt, "not_executed", "budget_reservation_failed", false, false); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		return rpcError(id, -32000, coarseBlockMessage(budgetErr.Error()), receipt.ID)
	}
	// Write-ahead: the durable in-flight transition happens before the
	// downstream call, so a crash after the effect can never look untouched
	// and let the TTL return a real spend to available. A hold that cannot be
	// marked (it already elapsed) is a hard block, like a lost reservation.
	if reservation != nil {
		if err := w.config.BudgetStore.MarkInFlight(reservation.Token, reservation.EnvelopeDigest); err != nil {
			if aerr := w.appendDownstreamResult(receipt, "not_executed", "budget_reservation_failed", false, false); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, coarseBlockMessage(err.Error()), receipt.ID)
		}
	}
	// The heartbeat extends the reservation while the downstream runs, so a
	// successful call past the TTL is still charged (settle stops it first).
	stopHeartbeat := startBudgetHeartbeat(w.config.BudgetStore, reservation)
	settleBudget := func(succeeded bool) error {
		stopHeartbeat()
		if reservation == nil {
			return nil
		}
		if succeeded {
			return w.config.BudgetStore.Commit(reservation.Token, reservation.EnvelopeDigest)
		}
		return w.config.BudgetStore.Release(reservation.Token, reservation.EnvelopeDigest)
	}
	if mapping.Connector != nil {
		var responseBody string
		var err error
		connToken := ""
		connToken, err = mapping.Connector.ResolveCredential(ctx)
		if err != nil {
			_ = settleBudget(false)
			if aerr := w.appendDownstreamResult(receipt, "not_executed", "connector_credential_failed", false, false); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "downstream credential unavailable", receipt.ID)
		}
		if cerr := consumeApproval(); cerr != nil {
			_ = settleBudget(false)
			if aerr := w.appendDownstreamResult(receipt, "not_executed", "approval_consume_failed", false, false); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, cerr.Error(), receipt.ID)
		}
		envForPayload, berr := BuildEnvelope(action)
		if berr != nil {
			_ = settleBudget(false)
			if aerr := w.appendDownstreamResult(receipt, "not_executed", "envelope_mutated", false, false, "error_code:EN-E004"); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "EN-E004: envelope mutated after decision", receipt.ID)
		}
		flatForConnector := envForPayload.ToFlatAction()
		connStarted := time.Now()
		responseBody, err = mapping.Connector.CallWithCredential(ctx, flatForConnector, connToken)
		if w.metrics != nil {
			w.metrics.RecordDownstreamLatency(time.Since(connStarted))
		}
		if err != nil {
			if isDownstreamTimeout(err) {
				stopHeartbeat()
				if aerr := w.appendUnknownResult(receipt); aerr != nil {
					return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
				}
				return rpcError(id, -32000, "CN-E003: downstream outcome unknown", receipt.ID)
			}
			_ = settleBudget(false)
			if aerr := w.appendDownstreamResult(receipt, "failed", "downstream_call_failed", false, false); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "downstream call failed", receipt.ID)
		}
		if connToken != "" {
			responseBody = RedactSecrets(responseBody, connToken)
		}
		if berr := settleBudget(true); berr != nil {
			return rpcError(id, -32000, "budget commit failed: "+berr.Error(), receipt.ID)
		}
		if aerr := w.appendDownstreamResult(receipt, "succeeded", "ok", true, false); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		success := map[string]any{
			"jsonrpc": "2.0", "id": id,
			"result": map[string]any{
				"content": []any{map[string]any{"type": "text", "text": responseBody}},
				"_meta":   map[string]any{"receipt_id": receipt.ID},
			},
		}
		if w.shadowActive() {
			return withShadowVerdict(success, verdict, receipt.ID)
		}
		return success
	}
	credential, leaseID, credErr := w.resolveCredential(mapping, action)
	if credErr != nil || credential == "" {
		_ = settleBudget(false)
		downstreamStatus := "missing_credential"
		if w.config.Broker != nil {
			downstreamStatus = "lease_failed"
		}
		if aerr := w.appendDownstreamResult(receipt, "not_executed", downstreamStatus, false, false); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		msg := "downstream credential is not configured"
		if credErr != nil {
			msg = "downstream credential unavailable: " + credErr.Error()
		}
		return rpcError(id, -32000, coarseBlockMessage(msg), receipt.ID)
	}
	if err := consumeApproval(); err != nil {
		_ = settleBudget(false)
		if aerr := w.appendDownstreamResult(receipt, "not_executed", "approval_consume_failed", false, false); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		return rpcError(id, -32000, err.Error(), receipt.ID)
	}
	leaseRefs := []string{}
	if leaseID != "" {
		leaseRefs = append(leaseRefs, "lease_id:"+leaseID)
	}
	responseBody, err := w.callDownstream(ctx, mapping, action, credential)
	usedCredential := credential
	fallbackAttempted := false
	if err != nil {
		var rejected *downstreamRejectedError
		if errors.As(err, &rejected) && mapping.FallbackPolicy == "static_key" {
			staticSecret := ""
			staticEnv := mapping.StaticCredentialEnv
			if w.config.Broker != nil {
				staticSecret, _ = w.config.Broker.StaticSecret(staticEnv)
			} else {
				staticSecret = os.Getenv(staticEnv)
			}
			if staticSecret != "" && staticSecret != credential {
				fallbackAttempted = true // an actual retry is about to happen
				if retryBody, retryErr := w.callDownstream(ctx, mapping, action, staticSecret); retryErr == nil {
					responseBody = retryBody
					usedCredential = staticSecret
					err = nil
					leaseRefs = append(leaseRefs, "fallback:static_key")
				}
			}
		}
	}
	if err != nil {
		if isDownstreamTimeout(err) {
			stopHeartbeat()
			if aerr := w.appendUnknownResult(receipt, leaseRefs...); aerr != nil {
				return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
			}
			return rpcError(id, -32000, "CN-E003: downstream outcome unknown", receipt.ID)
		}
		_ = settleBudget(false)
		if fallbackAttempted {
			leaseRefs = append(leaseRefs, "fallback:static_key_failed")
		}
		if aerr := w.appendDownstreamResult(receipt, "failed", "downstream_call_failed", false, false, leaseRefs...); aerr != nil {
			return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
		}
		return rpcError(id, -32000, "downstream call failed", receipt.ID)
	}
	responseBody = RedactSecrets(responseBody, credential, usedCredential)
	if berr := settleBudget(true); berr != nil {
		return rpcError(id, -32000, "budget commit failed: "+berr.Error(), receipt.ID)
	}
	if aerr := w.appendDownstreamResult(receipt, "succeeded", "ok", true, false, leaseRefs...); aerr != nil {
		return rpcError(id, -32000, "append downstream result failed: "+aerr.Error(), receipt.ID)
	}
	success := map[string]any{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": responseBody}},
			"_meta":   map[string]any{"receipt_id": receipt.ID},
		},
	}
	if w.shadowActive() {
		return withShadowVerdict(success, verdict, receipt.ID)
	}
	return success
}

// gateUnknownEffect is the runtime catch-all of P1-R03 for a tool whose
// effect class is outside the mandate schema's closed set. It is never an
// allow: without unknown_effect_rule the request is denied with a receipt;
// with the rule it is routed to human review (approval required), but the
// rule is not a grant - even an approved request stays denied for execution
// until the effect is classified into a known class (P16) or a newer mandate
// schema grants it. decided=false means the effect is known (or
// unclassified) and the normal decision path continues.
func (w *MCPWrapper) gateUnknownEffect(id any, mapping ToolMapping, action, arguments map[string]any, obligations ...any) (map[string]any, bool) {
	effect := strings.TrimSpace(mapping.Effect)
	if effect == "" || mandateEffects[effect] {
		return nil, false
	}
	reason := fmt.Sprintf("effect class %q is not known to %s", effect, mandateSchemaV1)
	if w.config.UnknownEffectRule == nil {
		return rpcError(id, -32000, coarseBlockMessage(reason),
			w.appendDenialReceipt(mapping.Action, mapping.System, reason, obligations...)), true
	}
	if requestID := stringField(arguments, "approval_request_id"); requestID != "" {
		status := "unknown"
		if w.config.ApprovalWorkflow != nil {
			if request, err := w.config.ApprovalWorkflow.Get(requestID); err == nil {
				status = request.Status
			}
		}
		msg := fmt.Sprintf("blocked: %s; approval request %s is %s and an approval does not grant an unknown effect class", reason, requestID, status)
		response := rpcError(id, -32000, "blocked: approval_required", w.appendDenialReceipt(mapping.Action, mapping.System, msg, obligations...))
		AsMap(AsMap(response["error"])["data"])["approval_request_id"] = requestID
		return response, true
	}
	msg := "approval required: " + reason
	response := rpcError(id, -32000, "blocked: approval_required", w.appendDenialReceipt(mapping.Action, mapping.System, msg, obligations...))
	data := AsMap(AsMap(response["error"])["data"])
	data["obligation"] = "unknown_effect_class"
	if w.config.ApprovalWorkflow != nil {
		ctx := ApprovalContext{MandateHead: w.config.MandateDigest,
			ChainHead: w.config.Chain[len(w.config.Chain)-1].ID, ThresholdHit: "unknown_effect_class"}
		if w.config.UnknownEffectRule != nil {
			ctx.ApproverRole = w.config.UnknownEffectRule.ApproverRole
			ctx.Dual = w.config.UnknownEffectRule.Dual
		}
		request, created, err := w.config.ApprovalWorkflow.RequestFromAction(action,
			w.config.Chain[len(w.config.Chain)-1].ID, "unknown_effect_class", reason, ctx)
		if err == nil {
			data["approval_request_id"] = request.ID
			if created && w.config.ApprovalNotifier != nil {
				_ = w.config.ApprovalNotifier.Notify(request)
			}
		}
	}
	return response, true
}

// withShadowVerdict annotates a successful shadow-mode response with the
// verdict the gate would have returned in enforce mode. The downstream call
// has already happened; the annotation is the audit trail.
func withShadowVerdict(response map[string]any, verdict, receiptID string) map[string]any {
	if result := AsMap(response["result"]); result != nil {
		meta := AsMap(result["_meta"])
		if meta == nil {
			meta = map[string]any{}
			result["_meta"] = meta
		}
		meta["agentid_shadow"] = map[string]any{"verdict": verdict, "receipt_id": receiptID}
	}
	return response
}

func (w *MCPWrapper) tool(name string) (ToolMapping, bool) {
	for _, tool := range w.toolSnapshot() {
		if tool.Name == name {
			return tool, true
		}
	}
	return ToolMapping{}, false
}

func (w *MCPWrapper) actionFrom(mapping ToolMapping, arguments map[string]any) (map[string]any, error) {
	action := map[string]any{
		"action": mapping.Action, "system": mapping.System,
		"resource_type": mapping.ResourceType,
	}
	if mapping.ResourceIDField != "" {
		action["resource_id"] = arguments[mapping.ResourceIDField]
	}
	for _, key := range mapping.AllowedArgs {
		if reservedAuthorityKeys[key] {
			continue
		}
		if value, ok := arguments[key]; ok {
			action[key] = value
		}
	}
	// S2-02: generate action nonce when absent (replay); operator can't override.
	if stringField(action, "nonce") == "" {
		// deterministic per-identical-call so approval retry binds; replay still single-use.
		nonceArgs := map[string]any{}
		for k, v := range arguments {
			if k != "approval_request_id" {
				nonceArgs[k] = v
			}
		}
		action["nonce"] = "nonce_" + DigestSHA256([]byte(mapping.Action + mapping.System + stringField(action, "resource_id") + CanonicalJSONorEmpty(nonceArgs)))[:16]
	}
	// Authority fields are always overwritten from operator configuration.
	action["action"] = mapping.Action
	action["system"] = mapping.System
	action["resource_type"] = mapping.ResourceType
	action["stage"] = mapping.Stage
	if mapping.Effect != "" {
		action["effect"] = mapping.Effect
	}
	if mapping.Provenance != "" {
		action["provenance"] = mapping.Provenance
	}
	if mapping.SensitivityTier != "" {
		action["sensitivity_tier"] = mapping.SensitivityTier
	}
	if mapping.BudgetKey != "" {
		action["budget_key"] = mapping.BudgetKey
	}
	// P10-R03: tool identity digests are pinned in the envelope; an absent
	// schema pins to the empty-schema digest so later schema appearance is
	// drift, not a silent upgrade.
	schemaDigest := ToolSchemaDigest(mapping)
	if schemaDigest == "" {
		schemaDigest = DigestSHA256(nil)
	}
	action["tool_schema_digest"] = schemaDigest
	action["tool_manifest_digest"] = ToolManifestDigest(mapping)
	if len(w.config.Chain) > 0 {
		var leaf Delegation
		if len(w.config.Chain) > 0 {
			leaf = w.config.Chain[len(w.config.Chain)-1]
		}
		if id := stringField(leaf.Actor, "id"); id != "" {
			action["actor"] = id
		}
		if leaf.ID != "" {
			action["delegation_id"] = leaf.ID
		}
	}
	if w.configDigest != "" {
		action["policy_digest"] = w.configDigest
	}
	if mapping.Action == "" || mapping.System == "" {
		return nil, errors.New("tool mapping is missing action or system")
	}
	return action, nil
}

func (w *MCPWrapper) callDownstream(ctx context.Context, mapping ToolMapping,
	action map[string]any, credential string) (string, error) {
	// S2-10: HTTPS required for non-loopback static downstream; loopback dev ok.
	if parsed, err := url.Parse(mapping.DownstreamURL); err == nil {
		if parsed.Scheme != "https" {
			host := parsed.Hostname()
			loopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
			if parsed.Scheme != "http" || !loopback {
				return "", errors.New("downstream URL must use HTTPS (or loopback http)")
			}
		}
	}
	method := mapping.DownstreamMethod
	if method == "" {
		method = http.MethodPost
	}
	envelope, err := BuildEnvelope(action)
	if err != nil {
		return "", err
	}
	payload, err := CanonicalJSON(envelope.ToFlatAction())
	if err != nil {
		return "", err
	}
	request, err := http.NewRequestWithContext(ctx, method, mapping.DownstreamURL,
		bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+credential)
	downstreamStarted := time.Now()
	response, err := w.httpClient.Do(request)
	if w.metrics != nil {
		w.metrics.RecordDownstreamLatency(time.Since(downstreamStarted))
	}
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1<<16))
	if err != nil {
		return "", err
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
			return "", &downstreamRejectedError{StatusCode: response.StatusCode}
		}
		return "", fmt.Errorf("downstream HTTP %d", response.StatusCode)
	}
	return strings.TrimSpace(string(body)), nil
}

// downstreamRejectedError marks a 401/403 downstream rejection of the
// scoped credential (P9-R08 fallback trigger).
type downstreamRejectedError struct{ StatusCode int }

func (e *downstreamRejectedError) Error() string {
	return fmt.Sprintf("downstream HTTP %d", e.StatusCode)
}

// coarseBlockMessage renders an agent-facing denial as code only (P11-R11);
// full reasons stay receipt-side.
// isDownstreamTimeout classifies deadline-exceeded downstream errors as
// unknown-outcome (CN-E003): the effect may have happened.
func isDownstreamTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// claimReplayKey routes a gate replay-key claim through the configured
// ConsumptionStore when set (unified claim authority across entrypoints),
// else the ledger.
func (w *MCPWrapper) claimReplayKey(key string) bool {
	if w.config.Consumption != nil {
		_, ok, err := w.config.Consumption.Reserve(key, 0)
		return err == nil && ok
	}
	return w.ledger.ConsumeApproval(key)
}

// appendUnknownResult records a first-class unknown outcome: no budget
// release (the hold stays for reconciliation), never succeeded.
func (w *MCPWrapper) appendUnknownResult(receipt *Receipt, refs ...string) error {
	allRefs := append([]string{"error_code:CN-E003"}, refs...)
	return w.appendDownstreamResult(receipt, "unknown", "timeout_unknown", true, false, allRefs...)
}

func coarseBlockMessage(reason string) string {
	code := deriveReasonCode(ValidationResult{Outcome: "invalid", Reason: reason})
	return "blocked: " + string(code)
}

func rpcError(id any, code int, message, receiptID string) map[string]any {
	data := map[string]any{}
	if receiptID != "" {
		data["receipt_id"] = receiptID
	}
	return map[string]any{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": message, "data": data},
	}
}

// NewMCPHandler mounts the wrapper as an authenticated JSON-RPC endpoint.
func NewMCPHandler(wrapper *MCPWrapper) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			HealthCheckHandler().ServeHTTP(w, r)
			return
		}
		token := wrapper.currentAuthToken()
		if token == "" {
			http.Error(w, "MCP auth token not configured", http.StatusServiceUnavailable)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")),
			[]byte("Bearer "+token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/status/push" {
			handleStatusPush(w, r, wrapper)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, (1<<20)+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "read error", ""))
			return
		}
		if len(body) > 1<<20 {
			writeJSON(w, http.StatusRequestEntityTooLarge, rpcError(nil, -32000, "request too large", ""))
			return
		}
		value, err := DecodeJSON(body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, rpcError(nil, -32700, "parse error", ""))
			return
		}
		writeJSON(w, http.StatusOK, wrapper.HandleRPC(r.Context(), AsMap(value)))
	})
}

// MockMetaAdsHandler is the local reference downstream tool: it accepts only
// the configured credential and reports an order id.
func MockMetaAdsHandler(credential string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+credential {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"order_id": "mock_order_1", "status": "accepted",
		})
	})
}

// MCPRequestJSON builds a tools/call JSON-RPC request for tests and demos.
func MCPRequestJSON(id int, tool string, arguments map[string]any) []byte {
	data, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": arguments},
	})
	return data
}

// MCPConfigFile is the on-disk configuration. Credentials are referenced by
// environment-variable name only; no secret is ever stored in this file.
// ApprovalEscalationConfig is the file form of one escalation rule.
type ApprovalEscalationConfig struct {
	TTL        string `json:"ttl"`
	DeputyRole string `json:"deputy_role"`
	WebhookEnv string `json:"webhook_env,omitempty"`
}

type MCPConfigFile struct {
	Mode         string        `json:"mode"`
	SessionScope string        `json:"session_scope,omitempty"`
	Tools        []ToolMapping `json:"tools"`
	Delegations  string        `json:"delegations"`
	Profile      string        `json:"profile"`
	RootKey      string        `json:"root_key"`
	SignerKey    string        `json:"signer_key"`
	// KMS custody for the gate signing key (mutually exclusive with
	// signer_key): provider awskms|gcpkms, key id, optional endpoint and
	// (AWS) region. Credentials come from the cloud env vars at load.
	SignerKMSProvider string `json:"signer_kms_provider,omitempty"`
	// External command signer (mutually exclusive with signer_key and the
	// KMS provider): argv plus the public key of the signing key.
	SignerCommand       string   `json:"signer_command,omitempty"`
	SignerCommandArgs   []string `json:"signer_command_args,omitempty"`
	SignerCommandPublic string   `json:"signer_command_public,omitempty"`
	SignerCommandKid    string   `json:"signer_command_kid,omitempty"`
	SignerKMSKeyID      string   `json:"signer_kms_key_id,omitempty"`
	SignerKMSEndpoint   string   `json:"signer_kms_endpoint,omitempty"`
	SignerKMSRegion     string   `json:"signer_kms_region,omitempty"`
	StatusToken         string   `json:"status_token"`
	StatusKeys          string   `json:"status_keys"`
	Approval            string   `json:"approval"`
	Fleet               string   `json:"fleet"`
	// Bundle freshness (P1-R12): compile stamps issued_at; ttl is
	// operator-overridable and defaults to DefaultBundleTTL.
	BundleIssuedAt string `json:"bundle_issued_at,omitempty"`
	BundleTTL      string `json:"bundle_ttl,omitempty"`
	// Mandate floor (P1-R06/R09): the compiled mandate's version and digest,
	// and the pinned floor the gate refuses to go below.
	MandateVersion      int    `json:"mandate_version,omitempty"`
	MandateDigest       string `json:"mandate_digest,omitempty"`
	MandateFloorVersion int    `json:"mandate_floor_version,omitempty"`
	MandateFloorDigest  string `json:"mandate_floor_digest,omitempty"`
	// MandatePrevDigest is the predecessor digest the operator expects this
	// mandate to chain to; the gate compares it with the signed
	// prev_version_hash (P1-R08).
	MandatePrevDigest string `json:"mandate_prev_digest,omitempty"`
	// ProvenanceIndex is the compiled mandate's authority lineage (artifact
	// JSON pointer -> mandate JSON pointer). With a signed bundle the gate
	// requires it and refuses a stale or missing lineage (P1-R09).
	ProvenanceIndex ProvenanceIndex `json:"provenance_index,omitempty"`
	// ApproverRegistrySource optionally names a runtime approver registry
	// document ({id, version, entries}); its canonical SHA-256 must equal the
	// mandate's pinned approver_registry digest (P1-R11).
	ApproverRegistrySource string `json:"approver_registry_source,omitempty"`
	// RequireTrustedApprover enables the P5-R04 trusted-approver checks.
	RequireTrustedApprover bool `json:"require_trusted_approver,omitempty"`
	// TrustedApproverKeys names a JSON map of approver identity -> public PEM.
	TrustedApproverKeys string `json:"trusted_approver_keys,omitempty"`
	// TrustedApproverRoles names a JSON map of approver identity -> role.
	TrustedApproverRoles string `json:"trusted_approver_roles,omitempty"`
	// Bundle is the signed compiled bundle this deployment enforces and
	// BundleTrustedKeys are the PEM public key files whose bundle signatures
	// are trusted (P1-R06). A config without a bundle keeps the
	// pre-signature load path.
	Bundle            string   `json:"bundle,omitempty"`
	BundleTrustedKeys []string `json:"bundle_trusted_keys,omitempty"`
	// MandateIssuedAt is the mandate's own issuance stamp, carried across
	// recompiles of the same mandate digest and kept separate from the
	// bundle freshness window. It is the recertification anchor (P4-R10).
	MandateIssuedAt string `json:"mandate_issued_at,omitempty"`
	// Installable records the draft state of a compiled config: false means
	// the mandate is policy-valid but carries no installable trust, and the
	// gate must refuse it (P1-R01). Absent means installable (legacy configs
	// and compiles without --draft).
	Installable *bool `json:"installable,omitempty"`
	// UnknownEffectRule is the mandate's catch-all for effect classes unknown
	// to the schema: routes them to approval, never a grant (P1-R03).
	UnknownEffectRule *UnknownEffectRule `json:"unknown_effect_rule,omitempty"`
	// StrictUnmapped: force unmapped-tool denial (default deny applies
	// unless allow_unmapped is set).
	StrictUnmapped bool `json:"strict_unmapped,omitempty"`
	// ConfigDigestPin is the P8 effective-config digest pin stamped by compile.
	ConfigDigestPin  string   `json:"config_digest_pin,omitempty"`
	HookBinary       string   `json:"hook_binary,omitempty"`
	AgentUID         *int     `json:"agent_uid,omitempty"`
	KeyPaths         []string `json:"key_paths,omitempty"`
	ShadowExpiresAt  string   `json:"shadow_expires_at,omitempty"`
	ShadowReportPath string   `json:"shadow_report_path,omitempty"`
	// AllowUnmapped: legacy opt-out — unmapped hook tools allow through.
	AllowUnmapped bool `json:"allow_unmapped,omitempty"`
	// Broker installs the lease broker (env-resolved secrets).
	Broker bool `json:"broker,omitempty"`
	// BrokerSecretSource selects the secret provider ladder:
	// "env" (default), "file" (BrokerSecretDir), "command"
	// (BrokerSecretCommand), or "chain" (env + configured extras).
	BrokerSecretSource string `json:"broker_secret_source,omitempty"`
	// Broker exchange (D-17): token_url set enables exchanged lease
	// minting in the gate; client_id + secret_env (env var name for
	// the client secret) are then required.
	BrokerExchangeTokenURL  string `json:"broker_exchange_token_url,omitempty"`
	BrokerExchangeClientID  string `json:"broker_exchange_client_id,omitempty"`
	BrokerExchangeSecretEnv string `json:"broker_exchange_secret_env,omitempty"`
	BrokerExchangeScope     string `json:"broker_exchange_scope,omitempty"`
	BrokerSecretDir         string `json:"broker_secret_dir,omitempty"`
	BrokerSecretCommand     string `json:"broker_secret_command,omitempty"`
	// Vault settings for broker_secret_source=vault (token from
	// the VAULT_TOKEN env var at resolve time, never from this file).
	BrokerSecretVaultAddr   string `json:"broker_secret_vault_addr,omitempty"`
	BrokerSecretVaultPrefix string `json:"broker_secret_vault_prefix,omitempty"`
	BrokerSecretVaultField  string `json:"broker_secret_vault_field,omitempty"`
	// BrokerSecretAWSEndpoint overrides the Secrets Manager endpoint
	// (tests, LocalStack, VPC endpoints); empty = regional default.
	BrokerSecretAWSEndpoint string `json:"broker_secret_aws_endpoint,omitempty"`
	// BrokerSecretGCPEndpoint overrides the Secret Manager API base
	// (tests, private service connect); empty = Google default.
	BrokerSecretGCPEndpoint string `json:"broker_secret_gcp_endpoint,omitempty"`
	// ApprovalDir, when set, installs a durable approval workflow
	// persisted under this directory (requests + used-keys survive restart).
	ApprovalDir string `json:"approval_dir,omitempty"`
	// ApprovalEscalation maps approver role -> aged-pending policy.
	ApprovalEscalation map[string]ApprovalEscalationConfig `json:"approval_escalation,omitempty"`
	// ApprovalStoreDir persists durable approval-consumption markers
	// (ApprovalStoreDir on the ledger; required with fleet production).
	ApprovalStoreDir string `json:"approval_store_dir,omitempty"`
	// TaintStoreDir persists per-principal provenance taint (R2 slice b).
	TaintStoreDir string `json:"taint_store_dir,omitempty"`
	// DataClasses is the compiled mandate's declared classes (R2 slice c).
	DataClasses []string `json:"data_classes,omitempty"`
	// PackDigest stamps the applied pack digest into gate config (R4).
	PackDigest string `json:"pack_digest,omitempty"`
	// ReputationFile/ReputationTrustedKeys (file path to kid->PEM JSON).
	ReputationFile        string `json:"reputation_file,omitempty"`
	ReputationTrustedKeys string `json:"reputation_trusted_keys,omitempty"`
	// EvidenceRetention is the retention horizon the object lock must cover.
	EvidenceRetention string `json:"evidence_retention,omitempty"`
	// SinkMaxBytes bounds the local receipt spool (0 = unbounded).
	SinkMaxBytes int64 `json:"sink_max_bytes,omitempty"`
	// MaxConcurrentCalls bounds in-flight gate calls (0 = default 128).
	MaxConcurrentCalls int `json:"max_concurrent_calls,omitempty"`
	// DownstreamTimeout (Go duration) bounds downstream HTTP calls;
	// expiry recovers as unknown (CN-E003).
	DownstreamTimeout string `json:"downstream_timeout,omitempty"`
	// ApprovalReviewerKey, when set, loads the reviewer signer (PEM
	// private key) used by the approval HTTP review endpoint.
	ApprovalReviewerKey string `json:"approval_reviewer_key,omitempty"`
	// BrokerDir persists broker lease metadata (never secrets) so
	// leases/revocations survive restart (secrets re-resolve lazily).
	BrokerDir string `json:"broker_dir,omitempty"`
	// BudgetStoreDir, when set, installs the durable hierarchical budget
	// store (P2-R05) at this directory. Caps are registered from the chain's
	// P2 `budgets` entries; a spending call reserves on every ancestor key.
	BudgetStoreDir string `json:"budget_store_dir,omitempty"`
	// ApprovalWebhookURL installs a Slack webhook notifier for new
	// approval requests (best-effort; see approval_notify.go).
	ApprovalWebhookURL string `json:"approval_webhook_url,omitempty"`
	// ApprovalSlackSigningSecretEnv names the env var holding the Slack
	// app signing secret for interactive approval callbacks.
	ApprovalSlackSigningSecretEnv string `json:"approval_slack_signing_secret_env,omitempty"`
	// OTelEndpoint receives one OTLP span per gate decision (best-effort).
	OTelEndpoint         string `json:"otel_endpoint,omitempty"`
	ApprovalSlackButtons bool   `json:"approval_slack_buttons,omitempty"`
	// ApprovalHMACSecretEnv names the env var with the shared HMAC
	// secret for ticket/IdP webhook review callbacks.
	ApprovalHMACSecretEnv string `json:"approval_hmac_secret_env,omitempty"`
	// ApprovalAuthTokenEnv names the env var with the approval-endpoint bearer
	// token (separate from the MCP client auth token).
	ApprovalAuthTokenEnv string `json:"approval_auth_token_env,omitempty"`
	// P6 attestation gate configuration.
	TrustDomainAllowlist     []string `json:"trust_domain_allowlist,omitempty"`
	RequireAttestation       bool     `json:"require_attestation,omitempty"`
	MaxAttestationAgeSeconds int      `json:"max_attestation_age_seconds,omitempty"`
	AttestationBindingsFile  string   `json:"attestation_bindings_file,omitempty"`
	AttestorKeysFile         string   `json:"attestor_keys,omitempty"`
	// OIDC operator identity for approval endpoints (all three required
	// together): JWT bearer verified against the pinned issuer, audience,
	// and JWKS file.
	ApprovalOIDCIssuer   string `json:"approval_oidc_issuer,omitempty"`
	ApprovalOIDCAudience string `json:"approval_oidc_audience,omitempty"`
	ApprovalOIDCJWKSFile string `json:"approval_oidc_jwks_file,omitempty"`
	// ApprovalOIDCJWKSURL is the alternative to the file: fetched lazily
	// and refreshed on unknown kid (https required, loopback allowed).
	ApprovalOIDCJWKSURL string `json:"approval_oidc_jwks_url,omitempty"`
	// EvidenceDir, when set, spools every receipt to
	// <dir>/receipts.jsonl before in-memory append (§4.7).
	EvidenceDir string `json:"evidence_dir,omitempty"`
	// EvidenceWebhook POSTs each receipt to this endpoint after spooling.
	EvidenceWebhook string `json:"evidence_webhook,omitempty"`
	// EvidenceObjectURL PUTs each receipt as one object; token resolved
	// from the named env var at load (never stored in this file).
	EvidenceObjectURL      string `json:"evidence_object_url,omitempty"`
	EvidenceObjectTokenEnv string `json:"evidence_object_token_env,omitempty"`
	// EvidenceObjectLockMode/RetainUntil request S3 Object Lock (WORM)
	// retention on object-sink PUTs (mode GOVERNANCE|COMPLIANCE).
	EvidenceObjectLockMode        string `json:"evidence_object_lock_mode,omitempty"`
	EvidenceObjectLockRetainUntil string `json:"evidence_object_lock_retain_until,omitempty"`
	// EvidenceSIEMURL POSTs each receipt as a Splunk HEC event; the token
	// is resolved from EvidenceSIEMTokenEnv at load (never stored here).
	EvidenceSIEMURL      string `json:"evidence_siem_url,omitempty"`
	EvidenceSIEMTokenEnv string `json:"evidence_siem_token_env,omitempty"`
	// PQAsync defers the PQ signature to a durable queue directory
	// (design §4.1/D3); PQQueueDir is required when enabled.
	PQAsync    bool   `json:"pq_async,omitempty"`
	PQQueueDir string `json:"pq_queue_dir,omitempty"`
	// AutoRegisterTools registers the wrapped server's tools/list tools
	// under AutoRegisterSystem (required with it). Explicit mappings win.
	AutoRegisterTools  bool   `json:"auto_register_tools,omitempty"`
	AutoRegisterSystem string `json:"auto_register_system,omitempty"`
	// AutoRegisterTrustAnnotations opts in to annotation-derived stages.
	AutoRegisterTrustAnnotations bool `json:"auto_register_trust_annotations,omitempty"`
	// StatusFile is a status-token file re-read on change at call time.
	StatusFile string `json:"status_file,omitempty"`
	// P4-B lifecycle stores (R06/R07/R10): directories holding the signed
	// kill-switch, break-glass and recertification records; recertify_every
	// and break_glass are stamped by compile from the mandate.
	KillSwitchDir        string          `json:"kill_switch_dir,omitempty"`
	BreakGlassDir        string          `json:"break_glass_dir,omitempty"`
	RecertificationDir   string          `json:"recertification_dir,omitempty"`
	LifecycleTrustedKeys string          `json:"lifecycle_trusted_keys,omitempty"`
	RecertifyEvery       string          `json:"recertify_every,omitempty"`
	BreakGlass           *BreakGlassRule `json:"break_glass,omitempty"`
}

func readOptional(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	return os.ReadFile(path)
}

// LoadMCPWrapper builds a wrapper from a configuration file.

// brokerSecretProvider builds the secret provider for the lease broker
// from file-config source/dir/command settings.
func brokerSecretProvider(source, dir, command, vaultAddr, vaultPrefix, vaultField, awsEndpoint, gcpEndpoint string) (SecretProvider, error) {
	switch source {
	case "", "env":
		return envSecretProvider, nil
	case "file":
		if dir == "" {
			return nil, errors.New("broker_secret_source=file requires broker_secret_dir")
		}
		return FileSecretProvider(dir), nil
	case "vault":
		addr := vaultAddr
		if addr == "" {
			addr = "https://127.0.0.1:8200"
		}
		prefix := vaultPrefix
		if prefix == "" {
			prefix = "secret/agentid"
		}
		return VaultSecretProvider(VaultOptions{Addr: addr, Prefix: prefix, Field: vaultField}), nil
	case "command":
		if command == "" {
			return nil, errors.New("broker_secret_source=command requires broker_secret_command")
		}
		return CommandSecretProvider(command), nil
	case "chain":
		// Order: env → file → command → vault → awssecrets → gcpsecrets.
		// Cloud providers join the chain only when explicitly configured
		// (vault addr / aws endpoint / gcp endpoint non-empty), so chain
		// never surprises with ambient-endpoint resolution attempts.
		providers := []SecretProvider{envSecretProvider}
		if dir != "" {
			providers = append(providers, FileSecretProvider(dir))
		}
		if command != "" {
			providers = append(providers, CommandSecretProvider(command))
		}
		if vaultAddr != "" {
			prefix := vaultPrefix
			if prefix == "" {
				prefix = "secret/agentid"
			}
			providers = append(providers, VaultSecretProvider(VaultOptions{Addr: vaultAddr, Prefix: prefix, Field: vaultField}))
		}
		if awsEndpoint != "" {
			providers = append(providers, AWSSecretsManagerProvider{Endpoint: awsEndpoint}.Provider())
		}
		if gcpEndpoint != "" {
			providers = append(providers, GCPSecretManagerProvider{Endpoint: gcpEndpoint}.Provider())
		}
		if len(providers) == 1 {
			return nil, errors.New("broker_secret_source=chain requires at least one of broker_secret_dir, broker_secret_command, broker_secret_vault_addr, broker_secret_aws_endpoint, broker_secret_gcp_endpoint")
		}
		return ChainSecretProvider(providers...), nil
	case "awssecrets":
		return AWSSecretsManagerProvider{Endpoint: awsEndpoint}.Provider(), nil
	case "gcpsecrets":
		return GCPSecretManagerProvider{Endpoint: gcpEndpoint}.Provider(), nil
	default:
		return nil, errors.New("unknown broker_secret_source: " + source)
	}
}

func LoadMCPWrapper(path string) (*MCPWrapper, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if value, derr := DecodeJSON(data); derr == nil {
		if unknown := unknownConfigKeys(AsMap(value)); len(unknown) > 0 {
			return nil, fmt.Errorf("AC-E001: unknown config key(s) %s (misspelled keys are refused, never silently ignored)", strings.Join(unknown, ", "))
		}
	}
	var file MCPConfigFile
	if err := DecodeJSONInto(data, &file); err != nil {
		return nil, err
	}
	mode := file.Mode
	if mode == "" {
		mode = OperatorModeEnforce
	}
	if mode != OperatorModeEnforce && mode != OperatorModeShadow {
		return nil, errors.New("mode must be enforce or shadow")
	}
	for i, tool := range file.Tools {
		if tool.FallbackPolicy == "static_key" && (tool.StaticCredentialEnv == "" || tool.StaticCredentialEnv == tool.CredentialEnv) {
			return nil, fmt.Errorf("tools[%d] (%s): fallback_policy static_key requires static_credential_env (distinct slot)", i, tool.Name)
		}
		if tool.FallbackPolicy != "" && tool.FallbackPolicy != "deny" && tool.FallbackPolicy != "static_key" {
			return nil, fmt.Errorf("tools[%d] (%s): fallback_policy must be empty, deny, or static_key", i, tool.Name)
		}
		if !StageIsValid(tool.Stage) {
			return nil, fmt.Errorf("tools[%d] (%s): stage must be one of plan, read, write, side_effect", i, tool.Name)
		}
	}
	if file.SessionScope == "" {
		// Fail-closed default: no session leases without a declared scope,
		// unless tools themselves declare session intent (then "session").
		file.SessionScope = "per_call"
		for _, tool := range file.Tools {
			if tool.SessionScoped {
				file.SessionScope = "session"
				break
			}
		}
	}
	switch file.SessionScope {
	case "per_call", "session", "task":
	default:
		return nil, fmt.Errorf("session_scope must be per_call, session, or task, got %q", file.SessionScope)
	}
	if file.SessionScope == "per_call" {
		for _, tool := range file.Tools {
			if tool.SessionScoped {
				return nil, fmt.Errorf("tools[%s] is session_scoped but session_scope is per_call", tool.Name)
			}
		}
	}
	if file.BreakGlass != nil && strings.TrimSpace(file.BreakGlass.Role) == "" {
		return nil, errors.New("break_glass.role is required when break_glass is configured")
	}
	if file.Installable != nil && !*file.Installable {
		return nil, errors.New("mcp config is a draft that is not installable (installable: false): add trust and compile without --draft")
	}
	approvalEscalation := map[string]ApprovalEscalationRule{}
	approvalEscalationWebhookEnv := map[string]string{}
	for role, rule := range file.ApprovalEscalation {
		ttl, err := time.ParseDuration(rule.TTL)
		if err != nil || ttl <= 0 {
			return nil, fmt.Errorf("approval_escalation[%q]: ttl must be a positive duration", role)
		}
		if rule.DeputyRole == "" {
			return nil, fmt.Errorf("approval_escalation[%q]: deputy_role is required", role)
		}
		approvalEscalation[role] = ApprovalEscalationRule{TTL: ttl, DeputyRole: rule.DeputyRole}
		if rule.WebhookEnv != "" {
			approvalEscalationWebhookEnv[role] = rule.WebhookEnv
		}
	}
	var reputationTrustedKeys map[string]string
	if file.ReputationTrustedKeys != "" {
		keys, err := loadStringMapFile(file.ReputationTrustedKeys)
		if err != nil {
			return nil, fmt.Errorf("reputation trusted keys: %w", err)
		}
		reputationTrustedKeys = keys
	}
	if file.PQAsync && file.PQQueueDir == "" {
		return nil, errors.New("pq_async requires pq_queue_dir")
	}
	if file.AutoRegisterTools && file.AutoRegisterSystem == "" {
		return nil, errors.New("auto_register_tools requires auto_register_system")
	}
	if file.AutoRegisterTools && !validDiscoveryName(file.AutoRegisterSystem) {
		return nil, fmt.Errorf("auto_register_system %q is not a valid system name", file.AutoRegisterSystem)
	}
	issuedAt, bundleTTL, err := parseBundleWindow(file.BundleIssuedAt, file.BundleTTL)
	if err != nil {
		return nil, err
	}
	if !mandateAtOrAboveFloor(file.MandateVersion, file.MandateDigest, file.MandateFloorVersion, file.MandateFloorDigest) {
		return nil, fmt.Errorf("mandate version %d digest %q is below the configured floor %d/%q",
			file.MandateVersion, file.MandateDigest, file.MandateFloorVersion, file.MandateFloorDigest)
	}
	mandateIssuedAt := issuedAt
	if file.MandateIssuedAt != "" {
		parsed, perr := time.Parse(time.RFC3339, file.MandateIssuedAt)
		if perr != nil {
			return nil, fmt.Errorf("mandate_issued_at: %w", perr)
		}
		mandateIssuedAt = parsed
	}
	config := MCPWrapperConfig{Mode: mode, SessionScope: file.SessionScope, ConfigPath: path, ConfigDigestPin: file.ConfigDigestPin, HookBinary: file.HookBinary, ShadowExpiresAt: file.ShadowExpiresAt, ShadowReportPath: file.ShadowReportPath, Tools: file.Tools, ApproverRegistrySource: file.ApproverRegistrySource, LifecycleDirs: []string{file.KillSwitchDir, file.BreakGlassDir, file.RecertificationDir}, Fleet: file.Fleet, StrictUnmapped: file.StrictUnmapped, AllowUnmapped: file.AllowUnmapped, OTelEndpoint: file.OTelEndpoint, PQAsync: file.PQAsync, PQQueueDir: file.PQQueueDir, AutoRegisterTools: file.AutoRegisterTools, AutoRegisterSystem: file.AutoRegisterSystem, AutoRegisterTrustAnnotations: file.AutoRegisterTrustAnnotations, BundleIssuedAt: issuedAt, BundleTTL: bundleTTL, UnknownEffectRule: file.UnknownEffectRule, MandateDigest: file.MandateDigest, MandateVersion: file.MandateVersion, MandateIssuedAt: mandateIssuedAt, BreakGlassRule: file.BreakGlass, RequireTrustedApprover: file.RequireTrustedApprover, TrustDomainAllowlist: file.TrustDomainAllowlist, RequireAttestation: file.RequireAttestation, MaxAttestationAgeSeconds: file.MaxAttestationAgeSeconds, AttestationBindingsFile: file.AttestationBindingsFile, ApprovalStoreDir: file.ApprovalStoreDir, TaintStoreDir: file.TaintStoreDir, DataClasses: file.DataClasses, PackDigest: file.PackDigest, ReputationFile: file.ReputationFile, ReputationTrustedKeys: reputationTrustedKeys, ApprovalEscalation: approvalEscalation, ApprovalEscalationWebhookEnv: approvalEscalationWebhookEnv, SinkMaxBytes: file.SinkMaxBytes, MaxConcurrentCalls: file.MaxConcurrentCalls}
	if file.DownstreamTimeout != "" {
		parsed, perr := time.ParseDuration(file.DownstreamTimeout)
		if perr != nil {
			return nil, fmt.Errorf("downstream_timeout must be a Go duration: %w", perr)
		}
		config.DownstreamTimeout = parsed
	}
	var lifecycleTrustedKeys map[string]string
	if file.LifecycleTrustedKeys != "" {
		lifecycleTrustedKeys, err = LoadLifecycleTrustedKeys(file.LifecycleTrustedKeys)
		if err != nil {
			return nil, err
		}
	}
	if (file.KillSwitchDir != "" || file.BreakGlassDir != "" || file.RecertificationDir != "") && len(lifecycleTrustedKeys) == 0 {
		return nil, errors.New("lifecycle_trusted_keys is required when lifecycle stores are configured (fail closed)")
	}
	if file.KillSwitchDir != "" {
		config.KillSwitches = NewKillSwitchStore(file.KillSwitchDir, lifecycleTrustedKeys)
	}
	if file.BreakGlassDir != "" {
		config.BreakGlass = NewBreakGlassStore(file.BreakGlassDir, lifecycleTrustedKeys)
	}
	if file.RecertificationDir != "" {
		config.Recerts = NewRecertStore(file.RecertificationDir, lifecycleTrustedKeys)
	}
	if file.RecertifyEvery != "" {
		recertEvery, err := time.ParseDuration(file.RecertifyEvery)
		if err != nil || recertEvery <= 0 {
			return nil, fmt.Errorf("recertify_every %q must be a positive duration", file.RecertifyEvery)
		}
		config.RecertifyEvery = recertEvery
	}
	if file.Broker {
		provider, err := brokerSecretProvider(file.BrokerSecretSource, file.BrokerSecretDir, file.BrokerSecretCommand, file.BrokerSecretVaultAddr, file.BrokerSecretVaultPrefix, file.BrokerSecretVaultField, file.BrokerSecretAWSEndpoint, file.BrokerSecretGCPEndpoint)
		if err != nil {
			return nil, err
		}
		if file.BrokerDir != "" {
			config.Broker = NewLeaseBrokerWithDir(file.BrokerDir, provider)
		} else {
			config.Broker = NewLeaseBroker(provider)
		}
		if file.BrokerExchangeTokenURL != "" {
			if file.BrokerExchangeClientID == "" || file.BrokerExchangeSecretEnv == "" {
				return nil, fmt.Errorf("broker_exchange_token_url requires broker_exchange_client_id and broker_exchange_secret_env")
			}
			exchangeProvider, err := NewTokenExchangeProvider(
				file.BrokerExchangeTokenURL, file.BrokerExchangeClientID,
				file.BrokerExchangeSecretEnv, file.BrokerExchangeScope)
			if err != nil {
				return nil, err
			}
			config.Broker.Exchange = exchangeProvider
		}
	}
	if file.ApprovalDir != "" {
		config.ApprovalWorkflow = NewDurableApprovalWorkflow(file.ApprovalDir)
	}
	if file.ApprovalWebhookURL != "" {
		config.ApprovalNotifier = &SlackWebhookNotifier{URL: file.ApprovalWebhookURL, Buttons: file.ApprovalSlackButtons}
	}
	if file.ApprovalSlackSigningSecretEnv != "" {
		config.ApprovalSlackSecret = os.Getenv(file.ApprovalSlackSigningSecretEnv)
	}
	if file.ApprovalHMACSecretEnv != "" {
		config.ApprovalHMACSecret = os.Getenv(file.ApprovalHMACSecretEnv)
	}
	if file.ApprovalAuthTokenEnv != "" {
		config.ApprovalAuthToken = os.Getenv(file.ApprovalAuthTokenEnv)
		if config.ApprovalAuthToken == "" {
			return nil, errors.New("approval_auth_token_env names an unset or empty variable (approvals fail closed)")
		}
	}
	if file.ApprovalOIDCIssuer != "" || file.ApprovalOIDCAudience != "" || file.ApprovalOIDCJWKSFile != "" || file.ApprovalOIDCJWKSURL != "" {
		if file.ApprovalOIDCIssuer == "" || file.ApprovalOIDCAudience == "" {
			return nil, errors.New("approval_oidc_issuer and approval_oidc_audience are required with a JWKS source")
		}
		if (file.ApprovalOIDCJWKSFile == "") == (file.ApprovalOIDCJWKSURL == "") {
			return nil, errors.New("exactly one of approval_oidc_jwks_file or approval_oidc_jwks_url is required")
		}
		if file.ApprovalOIDCJWKSURL != "" {
			config.ApprovalOIDC, err = NewOIDCVerifierWithJWKSURL(file.ApprovalOIDCIssuer, file.ApprovalOIDCAudience, file.ApprovalOIDCJWKSURL)
		} else {
			jwks, err := LoadOIDCJWKSFile(file.ApprovalOIDCJWKSFile)
			if err != nil {
				return nil, err
			}
			config.ApprovalOIDC, err = NewOIDCVerifier(file.ApprovalOIDCIssuer, file.ApprovalOIDCAudience, jwks)
		}
		if err != nil {
			return nil, err
		}
	}
	if file.ApprovalReviewerKey != "" && (file.SignerKMSProvider != "" || file.SignerCommand != "") {
		return nil, fmt.Errorf("BR-E002: approval_reviewer_key (private PEM loaded into the broker process) conflicts with KMS/command signer custody: no private key material may enter the process under KMS/HSM custody (P19-R02)")
	}
	if file.ApprovalReviewerKey != "" {
		keyData, err := os.ReadFile(file.ApprovalReviewerKey)
		if err != nil {
			return nil, err
		}
		priv, err := ParsePrivatePEM(keyData)
		if err != nil {
			return nil, err
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			return nil, err
		}
		reviewer, err := NewDevSigner(keyData, pubPEM, "approver")
		if err != nil {
			return nil, err
		}
		config.ApprovalReviewer = reviewer
	}
	if err := requireSecureSinkURL(file.EvidenceSIEMURL, "evidence_siem_url"); err != nil {
		return nil, err
	}
	if file.EvidenceObjectTokenEnv != "" && !strings.HasPrefix(file.EvidenceObjectURL, "s3://") {
		if err := requireSecureSinkURL(file.EvidenceObjectURL, "evidence_object_url"); err != nil {
			return nil, err
		}
	}
	if file.EvidenceObjectLockMode != "" || file.EvidenceObjectLockRetainUntil != "" {
		if err := validateObjectLock(file.EvidenceObjectLockMode, file.EvidenceObjectLockRetainUntil); err != nil {
			return nil, err
		}
	}
	if file.EvidenceRetention != "" {
		retention, rerr := time.ParseDuration(file.EvidenceRetention)
		if rerr != nil {
			return nil, fmt.Errorf("evidence_retention must be a Go duration: %w", rerr)
		}
		if file.EvidenceObjectLockMode == "" {
			return nil, fmt.Errorf("evidence_retention set but no object lock configured: retention is unenforceable without WORM storage (P15-R01)")
		}
		retainUntil, perr := time.Parse(timeLayout, file.EvidenceObjectLockRetainUntil)
		if perr != nil || retainUntil.Before(time.Now().Add(retention)) {
			return nil, fmt.Errorf("object lock retain_until %s is shorter than evidence_retention %s: refusing shorter-than-policy retention (P15-R01)", file.EvidenceObjectLockRetainUntil, file.EvidenceRetention)
		}
	}
	if file.EvidenceDir != "" || file.EvidenceWebhook != "" || file.EvidenceObjectURL != "" || file.EvidenceSIEMURL != "" {
		if err := validateObjectLock(file.EvidenceObjectLockMode, file.EvidenceObjectLockRetainUntil); err != nil {
			return nil, err
		}
		ledger := &Ledger{SinkDir: file.EvidenceDir, WebhookURL: file.EvidenceWebhook, ObjectSinkURL: file.EvidenceObjectURL, ObjectLockMode: file.EvidenceObjectLockMode, ObjectLockRetainUntil: file.EvidenceObjectLockRetainUntil, SIEMURL: file.EvidenceSIEMURL}
		if file.EvidenceSIEMTokenEnv != "" {
			ledger.SIEMToken = os.Getenv(file.EvidenceSIEMTokenEnv)
			if ledger.SIEMToken == "" {
				return nil, errors.New("evidence_siem_token_env names an unset or empty variable (refusing unauthenticated HEC posts)")
			}
		}
		if file.EvidenceObjectTokenEnv != "" {
			ledger.ObjectSinkToken = os.Getenv(file.EvidenceObjectTokenEnv)
			if ledger.ObjectSinkToken == "" {
				return nil, errors.New("evidence_object_token_env names an unset or empty variable (refusing unauthenticated object sink PUTs)")
			}
		}
		config.Ledger = ledger
	}
	if file.StatusFile != "" {
		config.StatusFile = file.StatusFile
	}
	if file.AgentUID != nil {
		config.AgentUID = *file.AgentUID
		config.AgentUIDSet = true
	}
	for _, xp := range []string{file.HookBinary, file.SignerCommand, file.BrokerSecretCommand} {
		if xp != "" {
			config.ExecutablePaths = append(config.ExecutablePaths, xp)
		}
	}
	keyPathCandidates := []string{file.SignerKey, file.RootKey,
		file.TrustedApproverKeys, file.TrustedApproverRoles, file.ApprovalReviewerKey,
		file.AttestorKeysFile, file.LifecycleTrustedKeys, file.StatusKeys,
		file.SignerCommandPublic, file.ApproverRegistrySource, file.AttestationBindingsFile,
		file.ApprovalOIDCJWKSFile, file.BrokerSecretDir, file.Bundle, file.StatusFile, file.ShadowReportPath,
		file.KillSwitchDir, file.BreakGlassDir, file.RecertificationDir,
		file.Delegations, file.Profile, file.ApprovalDir, file.BrokerDir,
		file.BudgetStoreDir, file.EvidenceDir, file.PQQueueDir}

	keyPathCandidates = append(keyPathCandidates, file.BundleTrustedKeys...)
	keyPathCandidates = append(keyPathCandidates, file.KeyPaths...)
	for _, kp := range keyPathCandidates {
		if kp != "" {
			config.IntegrityKeyPaths = append(config.IntegrityKeyPaths, kp)
		}
	}
	config.KeyPaths = append(config.KeyPaths, file.KeyPaths...)
	config.BrokerSecretDir = file.BrokerSecretDir
	config.BundlePath = file.Bundle

	delegationData, err := os.ReadFile(file.Delegations)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(delegationData), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		value, err := DecodeJSON([]byte(line))
		if err != nil {
			return nil, err
		}
		delegation, err := DelegationFromMap(AsMap(value))
		if err != nil {
			return nil, err
		}
		config.Chain = append(config.Chain, delegation)
	}
	config.RootKeyPEM, err = os.ReadFile(file.RootKey)
	if err != nil {
		return nil, err
	}
	profileData, err := os.ReadFile(file.Profile)
	if err != nil {
		return nil, err
	}
	profileValue, err := DecodeJSON(profileData)
	if err != nil {
		return nil, err
	}
	config.Profile, err = ProfileFromMap(AsMap(profileValue))
	if err != nil {
		return nil, err
	}
	// P1-R06: a configured signed bundle is verified against the artifacts
	// this gate will enforce, before any of them is served.
	if file.Bundle == "" && len(file.BundleTrustedKeys) > 0 {
		return nil, errors.New("bundle_trusted_keys requires bundle")
	}
	if file.Bundle == "" && (file.MandatePrevDigest != "" || file.ApproverRegistrySource != "" || len(file.ProvenanceIndex) > 0) {
		// A chain pin, registry source or lineage with no signed bundle to
		// check it against would be silently ignored; refuse instead.
		return nil, errors.New("mandate_prev_digest, approver_registry_source and provenance_index require bundle")
	}
	if file.Bundle != "" {
		// P1-R09: a deployment naming a signed bundle must record the
		// projection lineage it was compiled from. Checked before the bundle
		// digest so a missing field is named as a lineage gap, not a digest
		// mismatch.
		if err := checkLineagePresent(file.MandateVersion, file.MandateDigest, file.ProvenanceIndex); err != nil {
			return nil, err
		}
	}
	var bundlePolicy BundlePolicy
	if file.Bundle != "" {
		bundlePolicy, err = verifyBundleSignature(file.Bundle, file.BundleTrustedKeys,
			file.MandateDigest, config.Chain, AsMap(profileValue), file.Tools)
		if err != nil {
			return nil, err
		}
		// P1-R08: the signed version and prev_version_hash must form a chain
		// with the predecessor the operator configures.
		if err := checkMandateVersionChain(bundlePolicy.MandateVersion, bundlePolicy.MandatePrevDigest, file.MandatePrevDigest); err != nil {
			return nil, err
		}
		// P1-R11: when a runtime registry is configured, it must be the one
		// the mandate pinned by digest. The same verified bytes supply the
		// P5-R04 approver roles and optional public keys (single read, no
		// check-then-reload window).
		registryRoles, registryKeys, err := loadVerifiedApproverRegistry(
			bundlePolicy.ApproverRegistry, file.ApproverRegistrySource)
		if err != nil {
			return nil, err
		}
		config.ApproverRoles = registryRoles
		config.TrustedApproverKeys = registryKeys
		// P1-R09: the deployed lineage must be the signed one, and the
		// signed mandate - not the unsigned copy - must satisfy the floor.
		if err := checkLineageAgainstBundle(file.MandateVersion, file.MandateDigest, file.ProvenanceIndex,
			file.MandateFloorVersion, file.MandateFloorDigest, bundlePolicy); err != nil {
			return nil, err
		}
	}
	// P5-R04: explicit approver key/role files win over registry-derived values.
	if file.TrustedApproverKeys != "" {
		keys, kerr := loadStringMapFile(file.TrustedApproverKeys)
		if kerr != nil {
			return nil, kerr
		}
		config.TrustedApproverKeys = keys
	}
	if file.TrustedApproverRoles != "" {
		roles, rerr := loadStringMapFile(file.TrustedApproverRoles)
		if rerr != nil {
			return nil, rerr
		}
		config.ApproverRoles = roles
	}
	if len(config.TrustedApproverKeys) > 0 {
		config.RequireTrustedApprover = true
	}
	if file.AttestorKeysFile != "" {
		keys, kerr := loadStringMapFile(file.AttestorKeysFile)
		if kerr != nil {
			return nil, kerr
		}
		config.AttestorKeys = keys
	}

	if file.SignerKMSProvider != "" || file.SignerCommand != "" {
		// Custody backends: the private key never enters this process.
		if file.SignerKey != "" {
			return nil, errors.New("signer_key and a custody backend (KMS/command) are mutually exclusive")
		}
		if file.SignerKMSProvider != "" && file.SignerCommand != "" {
			return nil, errors.New("signer_kms_provider and signer_command are mutually exclusive")
		}
		if file.SignerCommand != "" {
			if file.SignerCommandPublic == "" {
				return nil, errors.New("signer_command requires signer_command_public")
			}
			publicPEM, err := os.ReadFile(file.SignerCommandPublic)
			if err != nil {
				return nil, err
			}
			argv := append([]string{file.SignerCommand}, file.SignerCommandArgs...)
			config.Signer, err = NewCommandSigner(argv, string(publicPEM), file.SignerCommandKid)
		} else {
			switch file.SignerKMSProvider {
			case "awskms":
				config.Signer, err = NewAWSKMSSigner(file.SignerKMSKeyID, file.SignerKMSEndpoint, file.SignerKMSRegion)
			case "gcpkms":
				config.Signer, err = NewGCPKMSSigner(file.SignerKMSKeyID, file.SignerKMSEndpoint)
			default:
				return nil, errors.New("unknown signer_kms_provider: " + file.SignerKMSProvider)
			}
		}
		if err != nil {
			return nil, err
		}
	} else {
		signerData, err := os.ReadFile(file.SignerKey)
		if err != nil {
			return nil, err
		}
		privateKey, err := ParsePrivatePEM(signerData)
		if err != nil {
			return nil, err
		}
		publicPEM, err := PublicPEMFromPrivate(privateKey)
		if err != nil {
			return nil, err
		}
		config.Signer, err = NewDevSigner(signerData, publicPEM, "mcp_signer")
		if err != nil {
			return nil, err
		}
	}
	if tokenData, err := readOptional(file.StatusToken); err != nil {
		return nil, err
	} else if tokenData != nil {
		config.StatusToken = strings.TrimSpace(string(tokenData))
	}
	if keysData, err := readOptional(file.StatusKeys); err != nil {
		return nil, err
	} else if keysData != nil {
		value, err := DecodeJSON(keysData)
		if err != nil {
			return nil, err
		}
		config.StatusKeys = map[string]string{}
		for kid, material := range AsMap(value) {
			config.StatusKeys[kid] = stringValue(material)
		}
	}
	if approvalData, err := readOptional(file.Approval); err != nil {
		return nil, err
	} else if approvalData != nil {
		value, err := DecodeJSON(approvalData)
		if err != nil {
			return nil, err
		}
		config.Approval = AsMap(value)
	}
	var budgetStore *BudgetStore
	if file.BudgetStoreDir != "" {
		budgetStore, err = OpenBudgetStore(file.BudgetStoreDir)
		if err != nil {
			return nil, err
		}
		// Before the gate serves, an abandoned hold is decided from the
		// durable receipt ledger when it is readable; anything unresolved
		// stays charged and is exposed by the metric.
		if _, err := reconcileBudgetFromSink(budgetStore, file.EvidenceDir); err != nil {
			_ = budgetStore.Close()
			return nil, err
		}
		config.BudgetStore = budgetStore
	}
	wrapper, err := NewMCPWrapper(config)
	if err != nil {
		if budgetStore != nil {
			_ = budgetStore.Close()
		}
		return nil, err
	}
	wrapper.configPath = path
	if file.Bundle != "" {
		wrapper.bundlePolicy = bundlePolicy.Body()
	}
	return wrapper, nil
}

func (w *MCPWrapper) currentStatusLookup() func(string, int) (int, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.statusLookup
}

// checkChainStatus applies the uniform live-status contract to every hop of
// the current chain. It is the backstop for authority paths that run outside
// Act (the broker's lease issue/resolve).
func (w *MCPWrapper) checkChainStatus() error {
	w.mu.RLock()
	chain := append([]Delegation(nil), w.config.Chain...)
	lookup := w.statusLookup
	w.mu.RUnlock()
	for i, hop := range chain {
		if hop.StatusList == nil {
			continue
		}
		uri, idx, err := statusRefFromDelegation(hop)
		if err != nil {
			return fmt.Errorf("%s: chain hop %d status reference invalid: %v", ChainErrStatusUnavailable, i+1, err)
		}
		if lookup == nil {
			return fmt.Errorf("%s: no status lookup configured for chain hop %d (fail closed)", ChainErrStatusUnavailable, i+1)
		}
		status, err := lookup(uri, idx)
		if err != nil {
			return fmt.Errorf("%s: status unavailable for chain hop %d: %v", ChainErrStatusUnavailable, i+1, err)
		}
		if status != StatusValid {
			return fmt.Errorf("%s: delegation revoked at chain hop %d (status 0x%02x)", ChainErrRevoked, i+1, status)
		}
	}
	return nil
}

// refreshStatusFileIfChanged re-reads the configured status file when
// its mtime/size changed and swaps the lookup via RefreshStatus (which
// rejects malformed/stale tokens without disturbing the running lookup).
func (w *MCPWrapper) refreshStatusFileIfChanged() {
	path := w.config.StatusFile
	if path == "" {
		return
	}
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	w.mu.Lock()
	changed := !info.ModTime().Equal(w.statusMod) || info.Size() != w.statusSize
	w.mu.Unlock()
	if !changed {
		return
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	// Called from handleRPC while reloadMu.RLock is held.
	if _, _, err := w.refreshStatusLocked(strings.TrimSpace(string(data)), w.config.StatusKeys, w.config.Profile.MaxStatusAge); err != nil {
		return
	}
	w.mu.Lock()
	w.statusMod = info.ModTime()
	w.statusSize = info.Size()
	w.mu.Unlock()
}

// emitDecisionSpan exports one OTLP span for a completed HandleRPC
// decision (best-effort; exporter errors are deliberately dropped —
// telemetry must never affect gate behavior, §4.12).
func (w *MCPWrapper) emitDecisionSpan(exporter *OTLPExporter, request, response map[string]any, outcome string, leaf Delegation) {
	name := stringField(AsMap(request["params"]), "name")
	if name == "" {
		name = stringField(request, "method")
	}
	receiptID := ""
	if meta := AsMap(AsMap(response["result"])["_meta"]); meta != nil {
		receiptID = stringField(meta, "receipt_id")
	}
	if receiptID == "" {
		receiptID = stringField(AsMap(AsMap(response["error"])["data"]), "receipt_id")
	}
	attrs := AgentSpanAttributes{Operation: name, Decision: outcome}
	if stringField(leaf.Actor, "id") != "" {
		attrs.AgentID = stringField(leaf.Actor, "id")
		attrs.AgentName = attrs.AgentID
		attrs.DelegationID = leaf.ID
	}
	if receiptID != "" {
		attrs.Constraints = map[string]any{"receipt_id": receiptID}
	}
	trace, err := NewTraceContext()
	if err != nil {
		return
	}
	trace.AuthorityHash = AuthorityHash(name, attrs.DelegationID, receiptID)
	_ = exporter.ExportSpan(attrs, trace, receiptID)
}

// statusAcceptance extracts the monotonic identity (version, content digest)
// a live consumer must pin before accepting a status list (P4-R04).
func statusAcceptance(payload map[string]any) (uint64, string, error) {
	version, ok := statusVersionOf(payload)
	if !ok {
		return 0, "", errors.New("LC-E003: status list missing monotonic version")
	}
	digest, err := statusContentDigest(payload)
	if err != nil {
		return 0, "", err
	}
	return version, digest, nil
}

// RevocationBound is this gate's declared revocation bound (P4-R03) from its
// loaded bundle TTL and profile max-age/skew. Zero means unbounded: no
// bundle TTL is declared, so no finite total bound is claimed.
func (w *MCPWrapper) RevocationBound() time.Duration {
	w.mu.RLock()
	bundleTTL, profile := w.config.BundleTTL, w.config.Profile
	w.mu.RUnlock()
	return revocationBound(bundleTTL, profile)
}

// RefreshStatus atomically swaps the PEP's status token. A stale or malformed
// token is rejected without disturbing the running lookup, and so is a
// rolled-back list: a version older than the last accepted one, or the same
// version with different content, is LC-E003 and the last-good list (and its
// revocations) keep serving. An equal-version refresh with identical content
// is accepted.
func (w *MCPWrapper) RefreshStatus(token string, keys map[string]string, maxAge int) error {
	// Hold the reload read lock so a reload cannot swap the config/pin while
	// this refresh verifies and publishes its lookup (same lock domain as
	// HandleRPC). HandleRPC's internal refresh path uses refreshStatusLocked
	// directly to avoid a recursive RLock.
	w.reloadMu.RLock()
	defer w.reloadMu.RUnlock()
	_, _, err := w.refreshStatusLocked(token, keys, maxAge)
	return err
}

func (w *MCPWrapper) refreshStatusLocked(token string, keys map[string]string, maxAge int) (uint64, string, error) {
	w.mu.RLock()
	skew := w.config.Profile.MaxClockSkew
	w.mu.RUnlock()
	version, digest, lookup, err := statusLookupFromTokenAt(token, keys, maxAge, skew, w.now)
	if err != nil {
		return 0, "", err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.statusVersionSet {
		if version < w.statusVersion {
			return 0, "", fmt.Errorf("LC-E003: status version rollback: version %d older than last accepted %d",
				version, w.statusVersion)
		}
		if version == w.statusVersion && digest != w.statusDigest {
			return 0, "", fmt.Errorf("LC-E003: status version %d with different content than the accepted list",
				version)
		}
	}
	w.statusVersion, w.statusVersionSet, w.statusDigest = version, true, digest
	w.statusLookup = lookup
	return version, digest, nil
}

// IngestStatusPush is the deployment-provided push seam for status updates
// (P4-R11): a control plane, webhook receiver or file watcher in the
// deployment calls it with the pushed signed token. It is deliberately the
// same contract as pull — RefreshStatus (signed, monotonic version, bounded
// age) — so a pushed revocation shortens the bound and a later older pull
// cannot resurrect it. Core provides no network push listener or transport;
// deployments that add one must feed this seam and no other path.
func (w *MCPWrapper) IngestStatusPush(token string) error {
	_, _, err := w.ingestStatusPush(token)
	return err
}

func (w *MCPWrapper) ingestStatusPush(token string) (uint64, string, error) {
	w.reloadMu.RLock()
	defer w.reloadMu.RUnlock()
	w.mu.RLock()
	keys := w.config.StatusKeys
	maxAge := w.config.Profile.MaxStatusAge
	w.mu.RUnlock()
	return w.refreshStatusLocked(token, keys, maxAge)
}

// chainAgentIDs lists every hop's actor id: a kill switch on a parent agent
// denies descendants because their chain contains the parent (P4-R07).
func (w *MCPWrapper) chainAgentIDs() []string {
	ids := make([]string, 0, len(w.config.Chain))
	for _, hop := range w.config.Chain {
		if id := stringField(hop.Actor, "id"); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// recertificationDue reports the P4-R10 due state from the issuance anchor
// and the latest verified recertification record. A store error (corrupt
// records for this mandate) is due: freshness cannot be proven.
func (w *MCPWrapper) recertificationDue() bool {
	if w.config.RecertifyEvery <= 0 {
		return false
	}
	var last time.Time
	if w.config.Recerts != nil {
		latest, found, err := w.config.Recerts.LatestDecision(w.config.MandateDigest, w.config.MandateVersion)
		if err != nil {
			return true
		}
		if found {
			if latest.Decision != "recertified" {
				return true
			}
			last = latest.DecidedAt
		}
	}
	return RecertDue(w.config.MandateIssuedAt, last, w.config.RecertifyEvery, w.now().UTC())
}

// recertificationSatisfied reports an approved workflow re-approval bound to
// this envelope (the durable-record path is recertificationDue()==false).
func (w *MCPWrapper) recertificationSatisfied(action map[string]any, approvalRequestID string) bool {
	if approvalRequestID == "" || w.config.ApprovalWorkflow == nil {
		return false
	}
	req, err := w.config.ApprovalWorkflow.Get(approvalRequestID)
	if err != nil || req.Status != "approved" || req.Obligation != "recertification" {
		return false
	}
	digest, err := EnvelopeDigest(action)
	return err == nil && req.EnvelopeDigest == digest
}

// breakGlassAllowance is the narrow P4-R06 gate consumption: only under a
// mandate break-glass rule declaring dual control and required review, and
// only an active scoped grant. Without the rule a grant is inert here.
func (w *MCPWrapper) breakGlassAllowance(action map[string]any) (*BreakGlassGrant, error) {
	rule := w.config.BreakGlassRule
	if rule == nil || !rule.Dual || !rule.ReviewRequired || w.config.BreakGlass == nil {
		return nil, nil
	}
	if strings.TrimSpace(rule.Role) == "" {
		return nil, errors.New("LC-E005: mandate break_glass rule has no role (fail closed)")
	}
	grant, err := w.config.BreakGlass.ActiveForRole(stringField(action, "action"), stringField(action, "system"),
		rule.Role, w.chainAgentIDs(), w.config.MandateDigest)
	if err != nil || grant == nil {
		return grant, err
	}
	return grant, nil
}

// isConsequentialMutationStage reports whether an action mutates state
// (write or side_effect). Recertification and break-glass gate every such
// stage, not only side_effect. An unknown/missing stage is consequential
// (fail closed): a mapping cannot dodge the gate by omitting the stage.
func isConsequentialMutationStage(action map[string]any) bool {
	stage := stringField(action, "stage")
	if !StageIsValid(stage) {
		return true
	}
	return stageRank[stage] >= stageRank[StageWrite]
}

// Ledger returns the wrapper's receipt ledger for evidence export and anchoring.
func (w *MCPWrapper) Ledger() *Ledger { return w.ledger }

// SetPolicyProvider attaches a control-plane-backed policy source to the PEP.
func (w *MCPWrapper) SetPolicyProvider(provider func() (Profile, error)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.config.PolicyProvider = provider
}

func (w *MCPWrapper) policyProvider() func() (Profile, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.config.PolicyProvider
}

// SetAuthToken configures the bearer token required by the HTTP surface.
func (w *MCPWrapper) SetAuthToken(token string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.authToken = token
}

type attestationBinding struct {
	delegationID string
	expiresAt    time.Time
}

// attBindingKey is the registry key for one attestation issuance.
func attBindingKey(digest, nonce string) string { return digest + "\x00" + nonce }

func (w *MCPWrapper) evictExpiredAttestationsLocked() {
	for k, binding := range w.attested {
		if !binding.expiresAt.IsZero() && !binding.expiresAt.After(w.now()) {
			delete(w.attested, k)
		}
	}
	for k, binding := range w.attPending {
		if !binding.expiresAt.IsZero() && !binding.expiresAt.After(w.now()) {
			delete(w.attPending, k)
		}
	}
}

// replayAttestation is the read-only replay check used by validation
// (commit=false). The commit=true form is retained for direct callers/tests
// and records immediately; the gate path uses reserve/commit/release.
func (w *MCPWrapper) replayAttestation(digest, nonce, delegationID string, expiresAt time.Time, commit bool) error {
	key := attBindingKey(digest, nonce)
	w.attMu.Lock()
	defer w.attMu.Unlock()
	if w.attested == nil {
		w.attested = map[string]attestationBinding{}
	}
	if w.attPending == nil {
		w.attPending = map[string]attestationBinding{}
	}
	w.evictExpiredAttestationsLocked()
	if prior, ok := w.attested[key]; ok && prior.delegationID != delegationID {
		return errAttestationReplay
	}
	if prior, ok := w.attPending[key]; ok && prior.delegationID != delegationID {
		return errAttestationReplay
	}
	if commit {
		w.attested[key] = attestationBinding{delegationID: delegationID, expiresAt: expiresAt}
	}
	return nil
}

func (w *MCPWrapper) bindAttestation(digest, nonce, delegationID string, expiresAt time.Time) error {
	bindings := []AttestationBinding{{Digest: digest, Nonce: nonce, DelegationID: delegationID, ExpiresAt: expiresAt}}
	if err := w.bindAttestations(bindings); err != nil {
		return err
	}
	return w.commitAttestations(bindings)
}

// bindAttestations reserves a whole binding set atomically: every entry is
// checked against committed and pending bindings plus intra-batch duplicates
// (with expired entries evicted) before any entry is reserved.
func (w *MCPWrapper) bindAttestations(bindings []AttestationBinding) error {
	w.attMu.Lock()
	defer w.attMu.Unlock()
	if w.attested == nil {
		w.attested = map[string]attestationBinding{}
	}
	if w.attPending == nil {
		w.attPending = map[string]attestationBinding{}
	}
	w.evictExpiredAttestationsLocked()
	seenInBatch := map[string]string{}
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		if prior, dup := seenInBatch[key]; dup && prior != b.DelegationID {
			return errAttestationReplay
		}
		seenInBatch[key] = b.DelegationID
		if prior, ok := w.attested[key]; ok && prior.delegationID != b.DelegationID {
			return errAttestationReplay
		}
		if prior, ok := w.attPending[key]; ok && prior.delegationID != b.DelegationID {
			return errAttestationReplay
		}
	}
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		w.attPending[key] = attestationBinding{delegationID: b.DelegationID, expiresAt: b.ExpiresAt}
	}
	return nil
}

// commitAttestations moves reserved bindings to the committed registry and
// appends them to the bindings file (fsynced) when one is configured.
func (w *MCPWrapper) commitAttestations(bindings []AttestationBinding) error {
	w.attMu.Lock()
	defer w.attMu.Unlock()
	if w.attested == nil {
		w.attested = map[string]attestationBinding{}
	}
	if w.attPending == nil {
		w.attPending = map[string]attestationBinding{}
	}
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		pending, ok := w.attPending[key]
		if !ok || pending.delegationID != b.DelegationID {
			return errAttestationReplay
		}
	}
	// Skip entries already committed identically (same-delegation retries):
	// they are neither re-appended nor re-recorded.
	fresh := []AttestationBinding{}
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		if prior, ok := w.attested[key]; ok && prior.delegationID == b.DelegationID {
			continue
		}
		fresh = append(fresh, b)
	}
	if w.attFile != "" && len(fresh) > 0 {
		// D-04 containment: hold the cross-process file lock across
		// re-read/merge/append so two replicas sharing one bindings
		// file serialise and never double-commit one nonce.
		unlock, err := w.lockAttestationBindingsFile()
		if err != nil {
			return err
		}
		err = func() error {
			if err := w.mergeAttestationBindingsFromFileLocked(); err != nil {
				return err
			}
			// Recompute freshness against the merged view: entries a
			// peer already committed identically are skipped; a peer's
			// conflicting entry for the same key is a replay.
			stillFresh := fresh[:0]
			for _, b := range fresh {
				key := attBindingKey(b.Digest, b.Nonce)
				if prior, ok := w.attested[key]; ok {
					if prior.delegationID != b.DelegationID {
						return errAttestationReplay
					}
					continue
				}
				stillFresh = append(stillFresh, b)
			}
			if len(stillFresh) == 0 {
				return nil
			}
			return w.appendAttestationBindingsLocked(stillFresh)
		}()
		unlock()
		if err != nil {
			return err
		}
	}
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		w.attested[key] = attestationBinding{delegationID: b.DelegationID, expiresAt: b.ExpiresAt}
		delete(w.attPending, key)
	}
	return nil
}

// releaseAttestations drops reservations without recording them.
func (w *MCPWrapper) releaseAttestations(bindings []AttestationBinding) error {
	w.attMu.Lock()
	defer w.attMu.Unlock()
	for _, b := range bindings {
		key := attBindingKey(b.Digest, b.Nonce)
		if pending, ok := w.attPending[key]; ok && pending.delegationID == b.DelegationID {
			delete(w.attPending, key)
		}
	}
	return nil
}

type persistedAttestationBinding struct {
	Digest       string `json:"digest"`
	Nonce        string `json:"nonce,omitempty"`
	DelegationID string `json:"delegation_id"`
	ExpiresAt    string `json:"expires_at"`
}

// attestationBatchWriter is the write/sync/truncate/close surface the
// bindings append uses, so failure injection can pin atomicity in tests.
type attestationBatchWriter interface {
	Write([]byte) (int, error)
	Sync() error
	Truncate(int64) error
	Close() error
}

// writeAttestationBatch writes one whole batch, then syncs. On any
// write/sync failure it best-effort truncates back to the pre-append size
// (and syncs the truncation) before reporting the error; if truncation
// itself fails the file may retain a torn line, which fails startup closed
// (see loadAttestationBindings) until an operator repairs it. A Close error
// after a successful Sync is ignored: the batch is durable.
func writeAttestationBatch(f attestationBatchWriter, buf []byte, origSize int64) error {
	if _, err := f.Write(buf); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Truncate(origSize)
		_ = f.Sync()
		_ = f.Close()
		return err
	}
	_ = f.Close()
	return nil
}

// lockAttestationBindingsFile takes the exclusive cross-process lock
// for the bindings file (D-04), mirroring the ledger sink lock.
func (w *MCPWrapper) lockAttestationBindingsFile() (func(), error) {
	if dir := filepath.Dir(w.attFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(w.attFile+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFileExclusive(f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() {
		_ = unlockFile(f)
		_ = f.Close()
	}, nil
}

// mergeAttestationBindingsFromFileLocked re-reads the shared bindings
// file and folds peer commits into w.attested. Caller holds both
// attMu (via commitAttestations) and the file lock. A conflicting
// entry for an already-known key is a replay; malformed lines fail
// closed. Expired entries are skipped (startup compaction owns
// rewriting; inline compaction is D-05).
func (w *MCPWrapper) mergeAttestationBindingsFromFileLocked() error {
	data, err := os.ReadFile(w.attFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry persistedAttestationBinding
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return fmt.Errorf("attestation bindings file %s: %w", w.attFile, err)
		}
		if entry.Digest == "" || entry.DelegationID == "" {
			return fmt.Errorf("attestation bindings file %s: entry missing digest or delegation_id", w.attFile)
		}
		expiresAt, perr := time.Parse(time.RFC3339, entry.ExpiresAt)
		if perr != nil {
			return fmt.Errorf("attestation bindings file %s: expires_at: %w", w.attFile, perr)
		}
		if !expiresAt.After(time.Now()) {
			continue
		}
		key := attBindingKey(entry.Digest, entry.Nonce)
		if prior, ok := w.attested[key]; ok && prior.delegationID != entry.DelegationID {
			return errAttestationReplay
		}
		w.attested[key] = attestationBinding{delegationID: entry.DelegationID, expiresAt: expiresAt}
	}
	return nil
}

func (w *MCPWrapper) appendAttestationBindingsLocked(bindings []AttestationBinding) error {
	if dir := filepath.Dir(w.attFile); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	info, statErr := os.Stat(w.attFile)
	var origSize int64
	if statErr == nil {
		origSize = info.Size()
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	var buf bytes.Buffer
	for _, b := range bindings {
		line, merr := json.Marshal(persistedAttestationBinding{
			Digest: b.Digest, Nonce: b.Nonce, DelegationID: b.DelegationID,
			ExpiresAt: b.ExpiresAt.UTC().Format(time.RFC3339),
		})
		if merr != nil {
			return merr
		}
		buf.Write(append(line, '\n'))
	}
	f, err := os.OpenFile(w.attFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := writeAttestationBatch(f, buf.Bytes(), origSize); err != nil {
		return err
	}
	// D-05 inline compaction: past the size threshold, run the startup
	// rewrite-only-live compaction now instead of waiting for restart.
	if info, err := os.Stat(w.attFile); err == nil && info.Size() > attestationCompactionThreshold {
		return w.loadAttestationBindingsLocked()
	}
	return nil
}

// attestationCompactionThreshold bounds bindings-file growth between
// restarts (R6/D-05): appends past it trigger inline compaction.
const attestationCompactionThreshold = 256 << 10

// loadAttestationBindings loads under the cross-process file lock
// (P2-3): startup compaction rewrites by rename, which must not race
// a peer replica appending under the same lock (D-04). The locked
// internal form serves the append-path compaction, where the caller
// already holds the lock (flock is not re-entrant across file
// descriptions in one process and would deadlock).
func (w *MCPWrapper) loadAttestationBindings() error {
	if w.attFile == "" {
		return nil
	}
	unlock, err := w.lockAttestationBindingsFile()
	if err != nil {
		return err
	}
	defer unlock()
	return w.loadAttestationBindingsLocked()
}

func (w *MCPWrapper) loadAttestationBindingsLocked() error {
	if w.attFile == "" {
		return nil
	}
	data, err := os.ReadFile(w.attFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	w.attested = map[string]attestationBinding{}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	stale := false
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var entry persistedAttestationBinding
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return fmt.Errorf("attestation bindings file %s: %w", w.attFile, err)
		}
		if entry.Digest == "" || entry.DelegationID == "" {
			return fmt.Errorf("attestation bindings file %s: entry missing digest or delegation_id", w.attFile)
		}
		expiresAt, perr := time.Parse(time.RFC3339, entry.ExpiresAt)
		if perr != nil {
			return fmt.Errorf("attestation bindings file %s: expires_at: %w", w.attFile, perr)
		}
		if !expiresAt.After(time.Now()) {
			stale = true
			continue
		}
		key := attBindingKey(entry.Digest, entry.Nonce)
		if prior, dup := w.attested[key]; dup {
			if prior.delegationID != entry.DelegationID {
				return fmt.Errorf("attestation bindings file %s: conflicting bindings for one attestation", w.attFile)
			}
			stale = true
			continue
		}
		w.attested[key] = attestationBinding{
			delegationID: entry.DelegationID, expiresAt: expiresAt,
		}
	}
	if stale {
		// Compact: rewrite only live bindings so repeated same-delegation
		// commits and expired entries do not grow the file without bound.
		live := make([]AttestationBinding, 0, len(w.attested))
		for key, binding := range w.attested {
			parts := strings.SplitN(key, "\x00", 2)
			nonce := ""
			if len(parts) == 2 {
				nonce = parts[1]
			}
			live = append(live, AttestationBinding{Digest: parts[0], Nonce: nonce, DelegationID: binding.delegationID, ExpiresAt: binding.expiresAt})
		}
		tmp := w.attFile + ".tmp"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		for _, b := range live {
			line, merr := json.Marshal(persistedAttestationBinding{
				Digest: b.Digest, Nonce: b.Nonce, DelegationID: b.DelegationID,
				ExpiresAt: b.ExpiresAt.UTC().Format(time.RFC3339),
			})
			if merr != nil {
				_ = f.Close()
				return merr
			}
			if _, err := f.Write(append(line, '\n')); err != nil {
				_ = f.Close()
				return err
			}
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		if err := os.Rename(tmp, w.attFile); err != nil {
			return err
		}
	}
	return nil
}

// SetApprovalAuthToken configures the approval-endpoint bearer credential.
// It is distinct from the MCP client token and is preserved across reloads.
func (w *MCPWrapper) SetApprovalAuthToken(token string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.approvalAuthTokenOverride = token
	w.config.ApprovalAuthToken = token
}

func (w *MCPWrapper) currentAuthToken() string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.authToken
}

func firstApproval(candidates ...map[string]any) map[string]any {
	for _, candidate := range candidates {
		if candidate != nil {
			return candidate
		}
	}
	return nil
}

func firstObligationType(obligations []any) string {
	for _, raw := range obligations {
		if kind := stringField(AsMap(raw), "type"); kind != "" {
			return kind
		}
	}
	return ""
}

// HasTool reports whether a tool is covered by the wrapper's operator config.
func (w *MCPWrapper) HasTool(name string) bool {
	for _, tool := range w.toolSnapshot() {
		if tool.Name == name {
			return true
		}
	}
	return false
}

// appendDownstreamResult (S2-03 second slice): append a signed result receipt
// after downstream; authorization (allowed_pending) != execution; no exactly-once.
const sessionLeaseTTL = 5 * time.Minute

// connectorResolvable reports whether the mapping's connector can resolve
// its credential ahead of consumption (enables deferred consumption).
func (w *MCPWrapper) connectorResolvable(mapping ToolMapping) bool {
	return mapping.Connector != nil
}

// resolveCredential returns the downstream credential for a call: via a
// per-call broker lease bound to the envelope digest, a reused session
// lease bound to the wrapper session id (session-scoped tools), or the
// legacy env lookup when no broker is configured. A non-nil error or an
// empty string means resolution failed (caller fails closed, P9-R02/Q-E001).
func (w *MCPWrapper) resolveCredential(mapping ToolMapping, action map[string]any) (string, string, error) {
	if w.config.Broker == nil {
		return os.Getenv(mapping.CredentialEnv), "", nil
	}
	ttl := time.Minute
	if mapping.SessionScoped {
		ttl = sessionLeaseTTL
	}
	if mapping.DownstreamMaxTTLSeconds > 0 {
		if capTTL := time.Duration(mapping.DownstreamMaxTTLSeconds) * time.Second; ttl > capTTL {
			ttl = capTTL
		}
	}
	if mapping.SessionScoped {
		sessionID, serr := w.sessionIDFor(mapping.System)
		if serr != nil {
			return "", "", serr
		}
		binding := LeaseBinding{Kind: "session", Value: sessionID}
		w.sessionsMu.Lock()
		leaseID := w.sessions[mapping.System]
		w.sessionsMu.Unlock()
		if leaseID != "" {
			if secret, err := w.config.Broker.SecretForBinding(leaseID, mapping.Action, binding); err == nil {
				return secret, leaseID, nil
			}
		}
		actions := []string{}
		seen := map[string]bool{}
		for _, tool := range w.toolSnapshot() {
			if tool.System == mapping.System && !seen[tool.Action] {
				seen[tool.Action] = true
				actions = append(actions, tool.Action)
			}
		}
		var lease Lease
		var err error
		if w.config.Broker.Exchange != nil {
			lease, err = w.config.Broker.IssueSessionWithBindingExchanged(context.Background(), mapping.System, actions, mapping.CredentialEnv, ttl, binding)
		} else {
			lease, err = w.config.Broker.IssueSessionWithBinding(mapping.System, actions, mapping.CredentialEnv, ttl, binding)
		}
		if err != nil {
			return "", "", err
		}
		w.sessionsMu.Lock()
		if w.sessions == nil {
			w.sessions = map[string]string{}
		}
		w.sessions[mapping.System] = lease.ID
		w.sessionsMu.Unlock()
		secret, err := w.config.Broker.SecretForBinding(lease.ID, mapping.Action, binding)
		if err != nil {
			return "", lease.ID, err
		}
		return secret, lease.ID, nil
	}
	digest, err := EnvelopeDigest(action)
	if err != nil {
		return "", "", err
	}
	binding := LeaseBinding{Kind: "envelope", Value: digest}
	var lease Lease
	if w.config.Broker.Exchange != nil {
		lease, err = w.config.Broker.IssueWithBindingExchanged(context.Background(), mapping.System, mapping.Action, mapping.CredentialEnv, ttl, binding)
	} else {
		lease, err = w.config.Broker.IssueWithBinding(mapping.System, mapping.Action, mapping.CredentialEnv, ttl, binding)
	}
	if err != nil {
		return "", "", err
	}
	secret, err := w.config.Broker.SecretForBinding(lease.ID, mapping.Action, binding)
	if err != nil {
		return "", lease.ID, err
	}
	return secret, lease.ID, nil
}

// sessionIDFor returns the stable wrapper session id for a system,
// generating it on first use (session-lease binding anchor, P9-R02).
func (w *MCPWrapper) sessionIDFor(system string) (string, error) {
	w.sessionsMu.Lock()
	defer w.sessionsMu.Unlock()
	if w.sessionIDs == nil {
		w.sessionIDs = map[string]string{}
	}
	if id, ok := w.sessionIDs[system]; ok {
		return id, nil
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := "session-" + hex.EncodeToString(raw)
	w.sessionIDs[system] = id
	return id, nil
}

func (w *MCPWrapper) appendDownstreamResult(prev *Receipt, status string, downstreamStatus string, executed bool, mismatch bool, downstreamRefs ...string) error {
	if prev == nil {
		return fmt.Errorf("no prior receipt")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	expected := stringsRepeatedZero
	if len(w.ledger.Receipts) > 0 {
		h, err := w.ledger.Receipts[len(w.ledger.Receipts)-1].Hash()
		if err != nil {
			return err
		}
		expected = h
	}
	r := *prev
	r.ID = ""
	r.PrevHash = expected
	out := map[string]any{}
	for k, v := range prev.Outcome {
		out[k] = v
	}
	out["status"] = status
	out["downstream_status"] = downstreamStatus
	out["executed"] = executed
	// Intent identity for recovery linkage (P12-R04): positional PrevHash
	// alone misattributes results under concurrent intents.
	out["intent_receipt_id"] = prev.ID
	// Record the downstream HTTP method as observed evidence for
	// behavior-derived classification (design §4.6). Only an unambiguous
	// method across tools sharing the action is recorded.
	method, ambiguous := "", false
	for _, tool := range w.toolSnapshot() {
		if tool.Action != prev.Action || tool.DownstreamMethod == "" {
			continue
		}
		if method != "" && tool.DownstreamMethod != method {
			ambiguous = true
		}
		method = tool.DownstreamMethod
	}
	if method != "" && !ambiguous {
		out["downstream_method"] = method
	}
	out["completed_at"] = w.now().UTC().Format(timeLayout)
	if len(downstreamRefs) > 0 {
		out["downstream_ref"] = downstreamRefs[0]
	} else {
		out["downstream_ref"] = nil
	}
	for _, ref := range downstreamRefs {
		if strings.HasPrefix(ref, "lease_id:") {
			out["lease_id"] = strings.TrimPrefix(ref, "lease_id:")
		}
		if strings.HasPrefix(ref, "fallback:") {
			out["fallback"] = strings.TrimPrefix(ref, "fallback:")
		}
		if strings.HasPrefix(ref, "error_code:") {
			out["error_code"] = strings.TrimPrefix(ref, "error_code:")
		}
	}
	if mismatch {
		out["agentid_mismatch"] = true
	} else {
		out["agentid_mismatch"] = false
	}
	r.Outcome = out
	dec := map[string]any{}
	for k, v := range prev.Decision {
		dec[k] = v
	}
	delete(dec, "trace_id") // result receipt: no separate OTel span binding; not reconciled as mismatch
	if !w.shadowActive() {
		dec["mode"] = "enforce"
	}
	if w.shadowActive() {
		// P11-R10: shadow receipts record the advisory verdict and the
		// trial authority that permitted the forward, inside the signed
		// receipt (not only the RPC annotation).
		verdict := "deny"
		if stringField(prev.Decision, "outcome") == "valid" {
			verdict = "allow"
		}
		dec["mode"] = "shadow"
		dec["shadow_verdict"] = verdict
		digest := w.configDigest
		if digest == "" {
			digest = EffectiveConfigDigest(w.config)
		}
		dec["trial_authority"] = "operator_shadow_config expires=" + w.config.ShadowExpiresAt + " config_digest=" + digest
	}
	r.Decision = dec
	sign := func() error {
		if w.config.Signer == nil {
			return nil
		}
		sig, err := w.config.Signer.Sign(r.Body())
		if err != nil {
			return err
		}
		r.Signature = &sig
		r.Signatures = nil
		return nil
	}
	if err := sign(); err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		err := w.ledger.Append(&r)
		if err == nil {
			return nil
		}
		if !strings.Contains(err.Error(), "CN-E006") || attempt >= 8 {
			return err
		}
		// Concurrent writer advanced the head: retry the append only
		// (never the effect) against the fresh head, re-signed.
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
		head := stringsRepeatedZero
		if n := len(w.ledger.Receipts); n > 0 {
			h, herr := w.ledger.Receipts[n-1].Hash()
			if herr != nil {
				return herr
			}
			head = h
		}
		r.PrevHash = head
		r.ID = ""
		if err := sign(); err != nil {
			return err
		}
	}
}

// appendDenialReceipt mints a signed denial receipt for failures that
// never reach Act (unknown tool, invalid arguments, policy unavailable).
// Returns the receipt id, or "" when minting itself fails (chain remains
// untouched in that case). Nil-receipt Act outcomes are re-receipted
// through this path by the gate guard.
func (w *MCPWrapper) appendDenialReceipt(actionName, system, reason string, obligations ...any) string {
	if w.ledger == nil {
		return ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	previous := stringsRepeatedZero
	if len(w.ledger.Receipts) > 0 {
		h, err := w.ledger.Receipts[len(w.ledger.Receipts)-1].Hash()
		if err != nil {
			return ""
		}
		previous = h
	}
	var leaf Delegation
	if len(w.config.Chain) > 0 {
		leaf = w.config.Chain[len(w.config.Chain)-1]
	}
	fleet := w.config.Fleet
	if fleet == "" {
		fleet = "marketing"
	}
	denialResult := ValidationResult{Outcome: "invalid", Reason: reason, ConstraintsEvaluated: []any{}}
	denialResult.ReasonCode = deriveReasonCode(denialResult)
	denialResult.Explanation = explainDecision(denialResult, denialResult.ReasonCode)
	decision := map[string]any{"result": "denied", "outcome": "invalid", "reason": reason, "reason_code": string(denialResult.ReasonCode), "explanation": denialResult.Explanation, "constraints_evaluated": []any{}}
	if w.shadowActive() {
		decision["mode"] = "shadow"
	} else {
		decision["mode"] = "enforce"
	}
	denialPolicyDigest := w.configDigest
	if digest, derr := w.config.Profile.Digest(); derr == nil && digest != "" {
		decision["profile_digest"] = digest
		if denialPolicyDigest == "" {
			denialPolicyDigest = digest
		}
	}
	decision["verdict"] = verdictFromResult(denialResult, denialPolicyDigest, chainHeadDigest(w.config.Chain)).ToMap()
	if digest, derr := w.config.Profile.Digest(); derr == nil && digest != "" {
		decision["profile_digest"] = digest
	}
	if w.configDigest != "" {
		decision["policy_digest"] = w.configDigest
	}
	if w.config.MandateDigest != "" {
		decision["mandate_digest"] = w.config.MandateDigest
	}
	if w.config.PackDigest != "" {
		decision["pack_digest"] = w.config.PackDigest
	}
	if len(obligations) > 0 {
		decision["obligations"] = obligations
	}
	receipt := &Receipt{
		SchemaVersion: 1,
		IssuedAt:      w.now().UTC().Format(timeLayout),
		Fleet:         fleet,
		Actor:         map[string]any{"spiffe_id": stringField(leaf.Actor, "spiffe_id"), "agent_id": stringField(leaf.Actor, "id"), "credential_kid": leaf.Signature.Kid},
		DelegationID:  leaf.ID,
		Action:        actionName,
		Resource: map[string]any{
			"system": system,
			"principal_ref": map[string]any{
				"type":   stringField(leaf.Subject, "type"),
				"digest": PseudonymousID(stringField(leaf.Subject, "id")),
			},
		},
		Decision:     decision,
		Outcome:      map[string]any{"status": "blocked", "blocked": true},
		ActionType:   "observed",
		PrevHash:     previous,
		SignatureAlg: "ES256",
	}
	// R09: a signer outage must not silence the denial — mint the receipt
	// unsigned and surface signer_unavailable in the decision.
	unsigned := w.config.Signer == nil
	signDenial := func() {
		if w.config.Signer == nil {
			unsigned = true
			return
		}
		sig, err := w.config.Signer.Sign(receipt.Body())
		if err != nil {
			unsigned = true
			return
		}
		receipt.Signature = &sig
		w.ledger.RegisterKeys(w.config.Signer.PublicKeys())
		if w.config.PQSigner != nil {
			if sigs, derr := DualSign(receipt.Body(), []Signer{w.config.PQSigner}); derr == nil {
				receipt.Signatures = sigs
				w.ledger.RegisterKeys(w.config.PQSigner.PublicKeys())
			}
		}
	}
	signDenial()
	if unsigned {
		decision["signer_unavailable"] = true
		receipt.SignatureAlg = ""
	}
	for attempt := 0; ; attempt++ {
		err := w.ledger.Append(receipt)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "CN-E006") || attempt >= 8 {
			return ""
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
		// Cross-process append conflict: retry append only against the
		// fresh (just-synced) head, re-signed.
		head := stringsRepeatedZero
		if n := len(w.ledger.Receipts); n > 0 {
			h, herr := w.ledger.Receipts[n-1].Hash()
			if herr != nil {
				return ""
			}
			head = h
		}
		receipt.PrevHash = head
		receipt.ID = ""
		receipt.Signature = nil
		receipt.Signatures = nil
		delete(decision, "signer_unavailable")
		receipt.SignatureAlg = "ES256"
		unsigned = w.config.Signer == nil
		signDenial()
		if unsigned {
			decision["signer_unavailable"] = true
			receipt.SignatureAlg = ""
		}
	}
	return receipt.ID
}

func randomToken16() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return DigestSHA256([]byte(time.Now().UTC().String()))[:16]
	}
	return fmt.Sprintf("%x", b)[:16]
}

// drainAsyncPQ attaches queued PQ legs when a PQ signer is available,
// appending attestation records to <pq_queue_dir>/attached.jsonl. It is
// best-effort: entries stay queued on any failure.
func (w *MCPWrapper) drainAsyncPQ() {
	if w.config.PQSigner == nil {
		return
	}
	w.pqMu.Lock()
	defer w.pqMu.Unlock()
	attestPath := filepath.Join(w.config.PQQueueDir, "attached.jsonl")
	_, _, _, _ = DrainPQQueue(w.config.PQQueueDir, w.config.PQSigner, func(r Receipt, publicKey string) error {
		return AppendPQAttestation(attestPath, r, publicKey)
	})
}

// requireSecureSinkURL refuses plaintext http for non-loopback sink URLs
// that carry a bearer credential (SIEM HEC token); loopback stays allowed
// for local collectors and tests, mirroring the S2-10 downstream rule.
func requireSecureSinkURL(raw, name string) error {
	if raw == "" {
		return nil
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("%s: invalid URL %q", name, raw)
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" {
		switch parsed.Hostname() {
		case "127.0.0.1", "localhost", "::1":
			return nil
		}
	}
	return fmt.Errorf("%s must use https for non-loopback hosts (credential in transit): %q", name, raw)
}

// verifyExecutingEnvelope recomputes the envelope digest at execution time
// and compares it with the decided digest recorded in the receipt (P10-R06).
func verifyExecutingEnvelope(action map[string]any, receipt *Receipt) error {
	if receipt == nil {
		return errors.New("EN-E004: missing decision receipt")
	}
	current, err := EnvelopeDigest(action)
	if err != nil {
		return err
	}
	if current != stringField(receipt.Decision, "envelope_digest") {
		return errors.New("EN-E004: envelope digest mismatch at execution")
	}
	return nil
}

// RecoverOrphanedIntents appends result receipts for allowed_pending
// intents that never got one (crash between consume/execute/append).
// Budget evidence decides: in_flight/committed/unresolved holds recover
// as unknown (CN-E005); anything else proves execution never started and
// recovers as not_executed (CN-E004). Idempotent: recovered intents have
// result receipts and are skipped on later runs.
func (w *MCPWrapper) RecoverOrphanedIntents() (int, error) {
	w.mu.Lock()
	snapshot := append([]*Receipt{}, w.ledger.Receipts...)
	w.mu.Unlock()
	resulted := map[string]bool{}
	for i := range snapshot {
		if id := stringField(snapshot[i].Outcome, "intent_receipt_id"); id != "" {
			resulted[id] = true
		}
	}
	// Legacy unstamped results do not suppress recovery (no positional or
	// FIFO matching: same-digest unstamped pairs can mis-pair). Their
	// intents recover by budget evidence like any other orphan.
	recovered := 0
	for i := range snapshot {
		intent := snapshot[i]
		if stringField(intent.Outcome, "status") != "allowed_pending" {
			continue
		}
		if resulted[intent.ID] {
			continue
		}
		status, downstreamStatus, code := "not_executed", "recovered_not_executed", "error_code:CN-E004"
		if w.config.BudgetStore != nil {
			if state, found := w.config.BudgetStore.ReservationByEnvelope(stringField(intent.Decision, "envelope_digest")); found {
				switch state {
				case "in_flight", "committed", "unresolved":
					status, downstreamStatus, code = "unknown", "recovered_unknown", "error_code:CN-E005"
				}
			}
		}
		if err := w.appendDownstreamResult(intent, status, downstreamStatus, status == "unknown", false, code); err != nil {
			return recovered, err
		}
		recovered++
	}
	return recovered, nil
}
