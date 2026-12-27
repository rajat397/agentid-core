package agentid

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

// Mandate is the intent document compiled by `agentid compile` (JSON —
// a subset of YAML; see design §4.13). One signed intent file compiles to
// delegation + profile + wrapper config; the tools list is the registry
// input (ToolMappings as they appear in mcp.json).
type Mandate struct {
	AgentID         string            `json:"agent_id"`
	Principal       PrincipalRef      `json:"principal"`
	Environment     string            `json:"environment,omitempty"`
	Allow           MandateAllow      `json:"allow"`
	RequireApproval []MandateApproval `json:"require_approval"`
	Deny            DenyList          `json:"deny"`
	ExpiresAt       string            `json:"expires_at"`
	SessionScope    string            `json:"session_scope,omitempty"`
	Version         int               `json:"version,omitempty"`
	Promoted        *PromotionRecord  `json:"promoted,omitempty"`
	RetentionYears  int               `json:"retention_years,omitempty"`

	// v1 mandate fields (docs/ideal-state/specs/P01). Empty on legacy mandates;
	// SchemaVersion selects the v1 validation path.
	SchemaVersion     string             `json:"schema_version,omitempty"`
	ID                string             `json:"id,omitempty"`
	Purpose           string             `json:"purpose,omitempty"`
	PrevVersionHash   string             `json:"prev_version_hash,omitempty"`
	StageCeiling      string             `json:"stage_ceiling,omitempty"`
	DataClasses       []string           `json:"data_classes"`
	ApproverRegistry  *RegistryRef       `json:"approver_registry,omitempty"`
	RecertifyEvery    string             `json:"recertify_every,omitempty"`
	EvidenceRetention string             `json:"evidence_retention,omitempty"`
	Provenance        string             `json:"provenance,omitempty"`
	TrustSource       string             `json:"trust_source,omitempty"`
	UnknownEffectRule *UnknownEffectRule `json:"unknown_effect_rule,omitempty"`
	BreakGlass        *BreakGlassRule    `json:"break_glass,omitempty"`
}

// PromotionRecord is the sign-off evidence stamped onto a promoted
// mandate version (design §4.11): who approved, to which stage, on the
// basis of how many chain-verified receipts, and the shadow report the
// promotion references (P1-R13: report digest + receipt count over the
// shadow window).
type PromotionRecord struct {
	Stage            string `json:"stage"`
	Approver         string `json:"approver"`
	CoApprover       string `json:"co_approver,omitempty"`
	PromotedAt       string `json:"promoted_at"`
	CanaryUntil      string `json:"canary_until,omitempty"`
	Receipts         int    `json:"receipts"`
	SinkHead         string `json:"sink_head"`
	ShadowReportSHA  string `json:"shadow_report_sha256,omitempty"`
	ShadowReceipts   int    `json:"shadow_receipts,omitempty"`
	ShadowWindowFrom string `json:"shadow_window_from,omitempty"`
	ShadowWindowTo   string `json:"shadow_window_to,omitempty"`
}

type MandateAllow struct {
	Systems []string `json:"systems,omitempty"`
	Effects []string `json:"effects,omitempty"`
	// Permissions, when set, is the sole source of authority: exact
	// (effect, action, system) triples matched as one tuple (P1-R03).
	Permissions []Grant     `json:"permissions,omitempty"`
	Windows     []Window    `json:"windows,omitempty"`
	Caps        MandateCaps `json:"caps,omitempty"`
}

// Grant is one exact authority triple. Never combine its fields with those of
// another grant: that Cartesian product is the widening bug P1-R03 forbids.
type Grant struct {
	Effect string `json:"effect"`
	Action string `json:"action"`
	System string `json:"system"`
}

// Clause is one deny rule: at least one selector, every present selector must
// match, deny-overrides. A bare string in a legacy mandate is an action-only
// clause.
type Clause struct {
	Effect    string         `json:"effect,omitempty"`
	Action    string         `json:"action,omitempty"`
	System    string         `json:"system,omitempty"`
	Predicate map[string]any `json:"predicate,omitempty"`
}

// DenyList keeps legacy string entries and v1 clause objects in one field.
type DenyList []Clause

func (c *Clause) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var action string
		if err := json.Unmarshal(data, &action); err != nil {
			return err
		}
		*c = Clause{Action: action}
		return nil
	}
	type alias Clause
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	*c = Clause(a)
	return nil
}

// MarshalJSON emits an action-only clause as a bare string so legacy mandate
// digests and already-signed mandates do not change.
func (c Clause) MarshalJSON() ([]byte, error) {
	if c.Effect == "" && c.System == "" && c.Predicate == nil {
		return json.Marshal(c.Action)
	}
	type alias Clause
	return json.Marshal(alias(c))
}

type MandateCaps struct {
	MaxAmount       *MandateAmount `json:"max_amount,omitempty"`
	MonthlySpendUSD string         `json:"monthly_spend_usd,omitempty"`
	// List is the v1 caps form: one entry per budget key. Mutually exclusive
	// with the legacy object fields above (P1 §3).
	List []Cap `json:"-"`
}

// Cap is one v1 budget bound: amount in integer minor units of unit.
type Cap struct {
	Key    string `json:"key"`
	Amount int64  `json:"amount"`
	Unit   string `json:"unit"`
}

func (c *MandateCaps) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '[' {
		return json.Unmarshal(data, &c.List)
	}
	var raw struct {
		MaxAmount       *MandateAmount `json:"max_amount"`
		MonthlySpendUSD string         `json:"monthly_spend_usd"`
		Budgets         []Cap          `json:"budgets"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	c.MaxAmount = raw.MaxAmount
	c.MonthlySpendUSD = raw.MonthlySpendUSD
	c.List = raw.Budgets
	return nil
}

// MarshalJSON keeps the legacy object form byte-identical, emits the bare list
// when only the list is used, and carries both in one object (`budgets` is the
// list) when a per-call max and a sum cap coexist, so neither is lost.
func (c MandateCaps) MarshalJSON() ([]byte, error) {
	if len(c.List) == 0 {
		type alias MandateCaps
		return json.Marshal(alias(c))
	}
	if c.MaxAmount == nil && c.MonthlySpendUSD == "" {
		return json.Marshal(c.List)
	}
	doc := map[string]any{"budgets": c.List}
	if c.MaxAmount != nil {
		doc["max_amount"] = c.MaxAmount
	}
	if c.MonthlySpendUSD != "" {
		doc["monthly_spend_usd"] = c.MonthlySpendUSD
	}
	return json.Marshal(doc)
}

// listPointer is the JSON pointer of the i-th list cap in the canonical mandate
// spelling: the bare list when it is alone, `budgets` inside the object when a
// legacy max/monthly field is carried beside it.
func (c MandateCaps) listPointer(i int) string {
	if c.MaxAmount != nil || c.MonthlySpendUSD != "" {
		return fmt.Sprintf("/allow/caps/budgets/%d", i)
	}
	return fmt.Sprintf("/allow/caps/%d", i)
}

type MandateAmount struct {
	Value    string `json:"value"`
	Currency string `json:"currency,omitempty"`
}

type MandateApproval struct {
	Action       string         `json:"action,omitempty"`
	Effect       string         `json:"effect,omitempty"`
	System       string         `json:"system,omitempty"`
	AboveUSD     string         `json:"above_usd,omitempty"`
	Approver     string         `json:"approver,omitempty"`
	ApproverRole string         `json:"approver_role,omitempty"`
	AmountAbove  *MandateAmount `json:"amount_above,omitempty"`
	Dual         bool           `json:"dual,omitempty"`
}

// RegistryRef pins an approver registry by digest (P1-R11).
type RegistryRef struct {
	ID      string `json:"id"`
	Version uint   `json:"version"`
	Digest  string `json:"digest"`
}

// Window bounds when a mandate's authority applies; UTC only (P1 §3).
type Window struct {
	From  string `json:"from"`
	Until string `json:"until"`
	TZ    string `json:"tz"`
}

// UnknownEffectRule routes effect classes unknown to the schema to review; it
// is never a grant (P1-R03).
type UnknownEffectRule struct {
	ApproverRole string `json:"approver_role"`
	Dual         bool   `json:"dual"`
}

// BreakGlassRule names the emergency path and forces its review (P1 §3).
type BreakGlassRule struct {
	Role           string `json:"role"`
	Dual           bool   `json:"dual"`
	ReviewRequired bool   `json:"review_required"`
}

var mandateEffects = map[string]bool{
	"read": true, "write": true, "spend": true, "deploy": true,
	"delete": true, "export": true, "privilege": true,
}

// CompileMandate compiles mandate JSON + tools JSON into outDir:
// signer.pem/root.pem (reused when present), delegations.jsonl,
// profile.json, mcp.json, bundle.json. Returns the bundle digest and
// non-fatal warnings. The digest covers the canonical unsigned compile
// inputs (mandate hash, constraints, profile, tools, expiry) — never
// signatures, delegation ids, or timestamps (design D6).
func CompileMandate(mandatePath, toolsPath, outDir string) (string, []string, error) {
	return CompileMandateWithOptions(mandatePath, toolsPath, outDir, CompileOptions{})
}

func CompileMandateWithOptions(mandatePath, toolsPath, outDir string, opts CompileOptions) (string, []string, error) {
	if opts.PackDigest != "" && !validEvidenceDigest(opts.PackDigest) {
		return "", nil, fmt.Errorf("compile: pack_digest %q is not a sha256 evidence digest", opts.PackDigest)
	}
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		return "", nil, err
	}
	mandate, envelope, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		return "", nil, err
	}
	// Policy validity and installability are separate states (P1-R01): the
	// default path requires an installable mandate, --draft accepts a
	// policy-valid preview and records whether it happens to be installable.
	installable := true
	if opts.Draft {
		installable, err = validateMandateDraft(&mandate, opts.TrustBaseline)
		if err != nil {
			return "", nil, err
		}
	} else if err := validateMandateTrust(&mandate, opts.TrustBaseline); err != nil {
		return "", nil, err
	}
	signedVerified := false
	var signWarnings []string
	var delta MandateDelta
	hasPredecessor := opts.PredecessorPath != ""
	if hasPredecessor {
		prevData, err := os.ReadFile(opts.PredecessorPath)
		if err != nil {
			return "", nil, err
		}
		// The predecessor is parsed but not re-validated: it may already be
		// past expiry while this version renews it. The chain check ties it
		// to this version by id, version and digest (P1-R08).
		prev, _, err := readMandateFile(opts.PredecessorPath, prevData)
		if err != nil {
			return "", nil, fmt.Errorf("predecessor: %w", err)
		}
		if err := VerifyMandateChain(&prev, &mandate); err != nil {
			return "", nil, err
		}
		delta = ClassifyMandateWidening(&prev, &mandate)
	}
	needsVerification := opts.RequireSigned || len(opts.TrustedSignerPubs) > 0 || (hasPredecessor && delta.Widens)
	var matchedTrusted []int
	if envelope != nil {
		if needsVerification {
			if len(opts.TrustedSignerPubs) == 0 {
				return "", nil, errors.New("mandate signing: signature verification needs --trusted-signer <pub.pem>")
			}
			matchedTrusted, err = verifyMandateEnvelope(envelope, opts.TrustedSignerPubs)
			if err != nil {
				return "", nil, err
			}
			signedVerified = true
		} else {
			signWarnings = append(signWarnings, "signed mandate present but no --trusted-signer; signature NOT verified")
		}
	} else if opts.RequireSigned {
		return "", nil, errors.New("unsigned mandate rejected (--require-signed)")
	}
	// A widening change never installs on fewer than two distinct signers
	// (P1-R07), even when --require-signed was not passed.
	if hasPredecessor && delta.Widens {
		if envelope == nil {
			return "", nil, fmt.Errorf("mandate widening requires two distinct signatures (mandate owner + security approver) (MD-E006): %s", strings.Join(delta.Reasons, "; "))
		}
		if err := checkWideningSignatures(envelope, matchedTrusted); err != nil {
			return "", nil, err
		}
	}
	var tools []ToolMapping
	if toolsPath != "" {
		toolData, err := os.ReadFile(toolsPath)
		if err != nil {
			return "", nil, err
		}
		if err := DecodeJSONInto(toolData, &tools); err != nil {
			return "", nil, fmt.Errorf("tools: %w", err)
		}
		tools, err = canonicalTools(tools)
		if err != nil {
			return "", nil, err
		}
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return "", nil, err
	}
	signer, err := devSignerForDir(absOut)
	if err != nil {
		return "", nil, err
	}
	// The bundle policy is what the gate enforces; a widening verdict inside
	// it is only honoured with two distinct bundle signatures (P1-R07), so
	// the signer set is decided here, before any artifact is written.
	bundleSigners := opts.BundleSigners
	if len(bundleSigners) == 0 {
		bundleSigners = []Signer{signer}
	}
	if hasPredecessor && delta.Widens {
		if err := checkDistinctBundleSigners(bundleSigners); err != nil {
			return "", nil, err
		}
	}
	bundleTrustedKeys := []string{filepath.Join(absOut, "root.pem")}
	if len(opts.BundleSigners) > 0 {
		// Operator-supplied bundle signers: their public keys are the trust
		// anchors the gate verifies the bundle against.
		bundleTrustedKeys = nil
		for _, bundleSigner := range bundleSigners {
			pub, err := bundleSigner.PublicKey(bundleSigner.Kid())
			if err != nil {
				return "", nil, err
			}
			pubPath := filepath.Join(absOut, "bundle_signer_"+bundleSigner.Kid()+".pem")
			if err := os.WriteFile(pubPath, []byte(pub), 0o644); err != nil {
				return "", nil, err
			}
			bundleTrustedKeys = append(bundleTrustedKeys, pubPath)
		}
	}
	warnings, constraints, predicateSources, budgetSources, err := mandateConstraints(&mandate, tools)
	if err != nil {
		return "", nil, err
	}
	delegationStatusIdx := 0
	attestor := attest.Attestor(attest.DevAttestor{
		SPIFFEID:  "spiffe://example.trust/agent/" + mandate.AgentID,
		PublicKey: signerPublicPEM(signer),
	})
	if opts.AttestationPath != "" {
		attData, err := os.ReadFile(opts.AttestationPath)
		if err != nil {
			return "", nil, err
		}
		var issued attest.Attestation
		if err := DecodeJSONInto(attData, &issued); err != nil {
			return "", nil, fmt.Errorf("attestation file: %w", err)
		}
		attestor = attest.StaticAttestor{Attestation: issued}
	}
	delegation, err := CreateDelegation(nil, mandate.Principal.ToMap(), mandate.AgentID, constraints,
		mandate.ExpiresAt, DelegationOptions{
			Signer:   signer,
			Attestor: attestor,
			// P4-R02: every compiled hop references a status list so the live
			// status contract is never silently skipped. The compile writes a
			// fresh valid status token the deployment refreshes via pull/push.
			StatusIdx: &delegationStatusIdx,
			StatusURI: DefaultStatusListURI,
			// P5-R04: pin the agent (receipt signer) public key on the actor so
			// an approval signed with the agent's own key is rejected.
			ActorPublicPEM: signerPublicPEM(signer),
		})
	if err != nil {
		return "", nil, err
	}
	delegationLine, err := CanonicalJSON(delegation.ToMap())
	if err != nil {
		return "", nil, err
	}
	profileDoc := ExampleProfile().document()
	profileDoc["uri"] = ExampleProfile().URI // P8-B: URI-bound profile digest (goldens regenerated)
	profileData, err := CanonicalJSON(profileDoc)
	if err != nil {
		return "", nil, err
	}
	mandateCanonical, mandateHash, err := canonicalMandateDigest(&mandate)
	if err != nil {
		return "", nil, err
	}
	// P4-C (F5): the bundle freshness window and the mandate's recertification
	// anchor are separate. Recompiling the same mandate (same digest) keeps
	// its original mandate_issued_at even though the bundle gets a fresh
	// issued_at, so a routine refresh cannot silently reset recert_due.
	bundleIssuedAt := time.Now().UTC()
	mandateIssuedAt := bundleIssuedAt
	if existingData, rerr := os.ReadFile(filepath.Join(absOut, "mcp.json")); rerr == nil {
		var existing MCPConfigFile
		if json.Unmarshal(existingData, &existing) == nil && existing.MandateDigest == mandateHash {
			for _, raw := range []string{existing.MandateIssuedAt, existing.BundleIssuedAt} {
				if raw == "" {
					continue
				}
				if parsed, perr := time.Parse(time.RFC3339, raw); perr == nil {
					mandateIssuedAt = parsed
					break
				}
			}
		}
	}
	statusNow := int(time.Now().Unix())
	statusToken, err := BuildStatusToken(DefaultStatusListURI,
		[]int{StatusValid, StatusValid}, signer, statusNow, statusNow+600, 300, 1)
	if err != nil {
		return "", nil, err
	}
	statusKeysData, err := json.Marshal(signer.PublicKeys())
	if err != nil {
		return "", nil, err
	}
	config := MCPConfigFile{
		Mode:        OperatorModeEnforce,
		Tools:       tools,
		Delegations: filepath.Join(absOut, "delegations.jsonl"),
		Profile:     filepath.Join(absOut, "profile.json"),
		RootKey:     filepath.Join(absOut, "root.pem"),
		SignerKey:   filepath.Join(absOut, "signer.pem"),
		Bundle:      filepath.Join(absOut, "bundle.json"),
		StatusToken: filepath.Join(absOut, "status.token"),
		StatusKeys:  filepath.Join(absOut, "status-keys.json"),
		// The dev flow trusts the dev signer's public key; a production
		// deployment points this at the key it actually trusts. A widening
		// compile trusts every distinct bundle signer instead.
		BundleTrustedKeys: bundleTrustedKeys,
		BundleIssuedAt:    bundleIssuedAt.Format(time.RFC3339),
		MandateIssuedAt:   mandateIssuedAt.Format(time.RFC3339),
		BundleTTL:         DefaultBundleTTL.String(),
	}
	// P1-R04: every enforced element carries a pointer into a mandate clause,
	// and an orphan fails compilation (MD-E008).
	provIndex, err := buildProvenance(&mandate, constraints, predicateSources, budgetSources)
	if err != nil {
		return "", nil, err
	}
	provDocs := normalizeProvenanceArtifacts(compiledProvenanceDocs(delegation.ToMap(), profileDoc, mandate.RequireApproval, mandate.ApproverRegistry, config))
	// Elements that are enforced but not mandate-derived are exempted
	// explicitly (with a reason), never mapped to a clause that did not
	// produce them; anything neither indexed nor exempted fails compile.
	provExemptions := provenanceExemptions(provDocs)
	if err := checkProvenance(provIndex, provExemptions, provDocs, mandateCanonical); err != nil {
		return "", nil, err
	}
	config.DataClasses = mandate.DataClasses
	config.MandateVersion = mandate.Version
	config.SessionScope = mandate.SessionScope
	config.MandateDigest = mandateHash
	config.PackDigest = opts.PackDigest
	// The projection lineage travels to the gate: the deployed digest and
	// provenance index must equal the signed bundle's and satisfy the floor
	// before the gate serves (P1-R09).
	config.ProvenanceIndex = provIndex
	// The chain position travels to the gate: the expected predecessor is
	// compared against the signed prev_version_hash (P1-R08).
	config.MandatePrevDigest = mandate.PrevVersionHash
	if opts.Draft {
		// The draft state is explicit in the emitted config; the gate refuses
		// installable=false. A draft whose trust is complete is installable.
		config.Installable = &installable
	}
	// The catch-all travels to the runtime gate: absent means an unknown
	// effect class is denied there (P1-R03).
	config.UnknownEffectRule = mandate.UnknownEffectRule
	// P4-B: the mandate's recertification window and break-glass rule travel
	// to the gate (the lifecycle store directories are deployment config).
	config.RecertifyEvery = mandate.RecertifyEvery
	config.BreakGlass = mandate.BreakGlass
	// P4-C (F11): lifecycle store deployment paths and pinned keys are stamped
	// when supplied; any lifecycle dir without pinned keys is refused here the
	// same way the loader refuses it (fail closed).
	if opts.KillSwitchDir != "" || opts.BreakGlassDir != "" || opts.RecertificationDir != "" {
		if opts.LifecycleTrustedKeys == "" {
			return "", nil, errors.New("lifecycle store directories require lifecycle_trusted_keys (fail closed)")
		}
	}
	if opts.KillSwitchDir != "" {
		if abs, err := filepath.Abs(opts.KillSwitchDir); err == nil {
			config.KillSwitchDir = abs
		}
	}
	if opts.BreakGlassDir != "" {
		if abs, err := filepath.Abs(opts.BreakGlassDir); err == nil {
			config.BreakGlassDir = abs
		}
	}
	if opts.RecertificationDir != "" {
		if abs, err := filepath.Abs(opts.RecertificationDir); err == nil {
			config.RecertificationDir = abs
		}
	}
	if opts.LifecycleTrustedKeys != "" {
		if abs, err := filepath.Abs(opts.LifecycleTrustedKeys); err == nil {
			config.LifecycleTrustedKeys = abs
		}
	}
	// P8-R07: stamp the effective-config digest pin (NB-E004). The loader
	// recomputes it from the loaded wrapper config and refuses a mismatch.
	if opts.TrustedApproverKeysPath != "" {
		if abs, err := filepath.Abs(opts.TrustedApproverKeysPath); err == nil {
			config.TrustedApproverKeys = abs
		}
	}
	if opts.TrustedApproverRolesPath != "" {
		if abs, err := filepath.Abs(opts.TrustedApproverRolesPath); err == nil {
			config.TrustedApproverRoles = abs
		}
	}
	if opts.ApproverRegistrySource != "" {
		if abs, err := filepath.Abs(opts.ApproverRegistrySource); err == nil {
			config.ApproverRegistrySource = abs
		}
	}
	if opts.BrokerSecretDir != "" {
		if abs, err := filepath.Abs(opts.BrokerSecretDir); err == nil {
			config.BrokerSecretDir = abs
		}
	}
	if opts.ShadowReportPath != "" {
		if abs, err := filepath.Abs(opts.ShadowReportPath); err == nil {
			config.ShadowReportPath = abs
		}
	}
	if opts.StatusFilePath != "" {
		if abs, err := filepath.Abs(opts.StatusFilePath); err == nil {
			config.StatusFile = abs
		}
	}
	for _, kp := range opts.KeyPaths {
		if abs, err := filepath.Abs(kp); err == nil {
			config.KeyPaths = append(config.KeyPaths, abs)
		}
	}
	stampProfile, _ := ProfileFromMap(profileDoc)
	stampTrustedKeys := map[string]string{}
	stampApproverRoles := map[string]string{}
	// Mirror loader precedence exactly: registry first, then the explicit
	// keys file overrides keys-only, the roles file overrides roles-only.
	// Load errors fail compilation (never stamp a wrong prediction).
	if config.ApproverRegistrySource != "" {
		registryRoles, registryKeys, rerr := loadVerifiedApproverRegistry(mandate.ApproverRegistry, config.ApproverRegistrySource)
		if rerr != nil {
			return "", nil, fmt.Errorf("approver registry for digest stamp: %w", rerr)
		}
		stampTrustedKeys = registryKeys
		stampApproverRoles = registryRoles
	}
	if config.TrustedApproverKeys != "" {
		keys, kerr := loadStringMapFile(config.TrustedApproverKeys)
		if kerr != nil {
			return "", nil, fmt.Errorf("trusted approver keys for digest stamp: %w", kerr)
		}
		stampTrustedKeys = keys
	}
	if config.TrustedApproverRoles != "" {
		roles, rerr := loadStringMapFile(config.TrustedApproverRoles)
		if rerr != nil {
			return "", nil, fmt.Errorf("trusted approver roles for digest stamp: %w", rerr)
		}
		stampApproverRoles = roles
	}
	stampRequireTrusted := config.RequireTrustedApprover || len(stampTrustedKeys) > 0
	stampRecertify, _ := time.ParseDuration(config.RecertifyEvery)
	stampTTL, _ := time.ParseDuration(config.BundleTTL)
	config.ConfigDigestPin = EffectiveConfigDigest(MCPWrapperConfig{Profile: stampProfile,
		Mode: config.Mode, Tools: config.Tools, AllowUnmapped: config.AllowUnmapped,
		StrictUnmapped: config.StrictUnmapped, Chain: []Delegation{delegation},
		RequireTrustedApprover: stampRequireTrusted, TrustedApproverKeys: stampTrustedKeys, ApproverRoles: stampApproverRoles,
		Fleet: config.Fleet, ApproverRegistrySource: config.ApproverRegistrySource,
		LifecycleDirs:   []string{config.KillSwitchDir, config.BreakGlassDir, config.RecertificationDir},
		ShadowExpiresAt: config.ShadowExpiresAt, ShadowReportPath: config.ShadowReportPath, HookBinary: config.HookBinary,
		AutoRegisterTools: config.AutoRegisterTools, AutoRegisterSystem: config.AutoRegisterSystem,
		UnknownEffectRule:            config.UnknownEffectRule,
		AutoRegisterTrustAnnotations: config.AutoRegisterTrustAnnotations,
		RequireAttestation:           config.RequireAttestation, TrustDomainAllowlist: config.TrustDomainAllowlist,
		AttestationBindingsFile:  config.AttestationBindingsFile,
		MaxAttestationAgeSeconds: config.MaxAttestationAgeSeconds,
		RecertifyEvery:           stampRecertify, BreakGlassRule: config.BreakGlass,
		BundleTTL: stampTTL, KeyPaths: config.KeyPaths,
		BrokerSecretDir: config.BrokerSecretDir, StatusFile: config.StatusFile, BundlePath: config.Bundle,
		SessionScope: config.SessionScope,
	})
	configData, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", nil, err
	}
	provAny := make(map[string]any, len(provIndex))
	for pointer, mandatePointer := range provIndex {
		provAny[pointer] = mandatePointer
	}
	exemptAny := make(map[string]any, len(provExemptions))
	for pointer, reason := range provExemptions {
		exemptAny[pointer] = reason
	}
	// P1-R06: the signed body is exactly the policy the gate will enforce,
	// built from the artifacts just written (the leaf delegation, the profile,
	// the narrowed tools, the provenance index) and the mandate identity. It
	// never contains signatures or issued_at.
	policy := BundlePolicy{
		MandateDigest:        mandateHash,
		MandateVersion:       mandate.Version,
		MandatePrevDigest:    mandate.PrevVersionHash,
		ApproverRegistry:     mandate.ApproverRegistry,
		Subject:              delegation.Subject,
		ActorID:              stringField(delegation.Actor, "id"),
		ExpiresAt:            delegation.ExpiresAt,
		Constraints:          delegation.Constraints,
		Profile:              profileDoc,
		Tools:                tools,
		ProvenanceIndex:      provAny,
		ProvenanceExemptions: exemptAny,
		Installable:          installable,
		// The verdict is signed with the policy so the gate can re-check the
		// signature rule without the predecessor mandate (P1-R07).
		Widening: hasPredecessor && delta.Widens,
	}
	bundleDigest, err := policy.Digest()
	if err != nil {
		return "", nil, err
	}
	bundleSignatures, err := DualSign(policy.Body(), bundleSigners)
	if err != nil {
		return "", nil, err
	}
	warnings = append(signWarnings, warnings...)
	bundle := map[string]any{
		"compiler":         "v1",
		"bundle_digest":    bundleDigest,
		"mandate_sha256":   mandateHash,
		"mandate_version":  mandate.Version,
		"agent_id":         mandate.AgentID,
		"tools":            len(tools),
		"approvals":        mandate.RequireApproval,
		"retention_years":  mandate.RetentionYears,
		"warnings":         warnings,
		"mandate_signed":   signedVerified,
		"generated_by":     "agentid compile",
		"issued_at":        time.Now().UTC().Format(time.RFC3339),
		"signatures":       bundleSignatures,
		"provenance_index": provIndex,
		// The other half of the P1-R04 ledger: enforced elements that are not
		// mandate-derived, each with its documented reason. Signed with the
		// index, so an exemption cannot be added or removed after signing.
		"provenance_exemptions": provExemptions,
	}
	if mandate.PrevVersionHash != "" {
		bundle["mandate_prev_digest"] = mandate.PrevVersionHash
	}
	if mandate.ApproverRegistry != nil {
		// Pinned by digest inside the signed mandate and signed again in the
		// bundle policy, so a registry change without a mandate change changes
		// the mandate hash and the bundle digest (P1-R11).
		bundle["approver_registry"] = mandate.ApproverRegistry
	}
	if !installable {
		// A draft marker inside the signed bundle policy: the gate refuses it,
		// and removing or flipping it breaks the digest (P1-R01).
		bundle["installable"] = false
	}
	if hasPredecessor {
		if delta.Widens {
			// The outer copy is what the gate rebuilds the signed body from
			// (the body itself is never stored), exactly like installable:
			// absent means not widening, and the signed body commits the
			// true value, so removing or flipping it breaks the digest.
			bundle["widening"] = true
		}
		bundle["widening_reasons"] = append([]string{}, delta.Reasons...)
	}
	bundleData, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return "", nil, err
	}
	writes := []struct {
		name string
		data []byte
	}{
		{"delegations.jsonl", append(delegationLine, '\n')},
		{"profile.json", append(profileData, '\n')},
		{"mcp.json", append(configData, '\n')},
		{"bundle.json", append(bundleData, '\n')},
		{"status.token", append([]byte(statusToken), '\n')},
		{"status-keys.json", append(statusKeysData, '\n')},
	}
	for _, w := range writes {
		if err := os.WriteFile(filepath.Join(absOut, w.name), w.data, 0o644); err != nil {
			return "", nil, err
		}
	}
	if installable {
		if _, err := LoadMCPWrapper(filepath.Join(absOut, "mcp.json")); err != nil {
			return "", nil, fmt.Errorf("compiled bundle does not load: %w", err)
		}
	}
	return bundleDigest, warnings, nil
}

// canonicalTools puts a tools registry in its canonical order (by name), sorts
// each mapping's allowed_args, and rejects duplicate names or argument names.
// A registry is a set of tool mappings and allowed_args is a set of argument
// names: array order is not authority, so it must not reach the bundle digest,
// the runtime first-match lookup, the downstream selection or the provenance
// index. Duplicates are rejected rather than resolved by position - two
// mappings for one tool name is ambiguous authority, and a repeated argument
// name is at best a typo - not an ordered preference.
func canonicalTools(tools []ToolMapping) ([]ToolMapping, error) {
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	for i := 1; i < len(tools); i++ {
		if tools[i].Name == tools[i-1].Name {
			return nil, fmt.Errorf("tools: duplicate tool name %q", tools[i].Name)
		}
	}
	for i := range tools {
		if !StageIsValid(tools[i].Stage) {
			return nil, fmt.Errorf("tools: tool %q stage must be one of plan, read, write, side_effect", tools[i].Name)
		}
		if tools[i].Effect == "" {
			if tools[i].Stage == StageRead {
				tools[i].Effect = "read" // operator-declared read stage (P16 §P16.3)
			} else {
				tools[i].Effect = "write" // fail-closed default (P16 §P16.3)
			}
		}
		if tools[i].Effect != "" && !validEffectClass(tools[i].Effect) {
			return nil, fmt.Errorf("tools: tool %q effect class %q not in closed set (read|write|spend|deploy|delete|export|privilege)", tools[i].Name, tools[i].Effect)
		}
		args := tools[i].AllowedArgs
		sort.Strings(args)
		for j := 1; j < len(args); j++ {
			if args[j] == args[j-1] {
				return nil, fmt.Errorf("tools: tool %q has duplicate allowed_args entry %q", tools[i].Name, args[j])
			}
		}
	}
	return tools, nil
}

// mandateConstraints derives delegation constraints from the mandate and
// stamps budget keys onto tools when a legacy money cap applies. Denied
// actions lose their permission (calls still deny with receipts);
// tools outside allow.systems get no permission either. predicateSources
// carries one mandate JSON pointer per emitted predicate, and budgetSources
// one per emitted P2 BudgetRef (both in emission order), so the provenance
// index can attribute every enforced element (P1-R04).
//
// Caps compile twice on purpose (the predicates stay): the `max`/`sum_max`
// predicates are the only cap enforcement when no budget store is configured,
// and `max` is the only per-call bound. The P2 `budgets` entries feed the
// durable hierarchical reservation store, which is the authoritative
// pre-execution bound for hierarchical spend once it is configured: it is
// atomic across processes, while the predicate reads the receipt ledger.
func mandateConstraints(mandate *Mandate, tools []ToolMapping) ([]string, map[string]any, []string, []string, error) {
	allowedSystems := map[string]bool{}
	for _, s := range mandate.Allow.Systems {
		allowedSystems[s] = true
	}
	grants := mandate.Allow.Permissions
	granted := func(action, system string) bool {
		for _, g := range grants {
			if g.Action == action && g.System == system {
				return true
			}
		}
		return false
	}
	allowed := func(tool *ToolMapping) bool {
		if len(grants) > 0 {
			return granted(tool.Action, tool.System)
		}
		return allowedSystems[tool.System]
	}
	denied := func(tool *ToolMapping) bool {
		for _, c := range mandate.Deny {
			if c.Action != "" && c.Action != tool.Action {
				continue
			}
			if c.System != "" && c.System != tool.System {
				continue
			}
			return true
		}
		return false
	}
	// actionsFor lists the amount-bearing actions a rule may bind to,
	// narrowed to one system when the rule names one.
	actionsFor := func(system string) []any {
		seen := map[string]bool{}
		var out []any
		for i := range tools {
			tool := &tools[i]
			if !allowed(tool) || denied(tool) {
				continue
			}
			if system != "" && tool.System != system {
				continue
			}
			hasAmount := false
			for _, a := range tool.AllowedArgs {
				if a == "amount" {
					hasAmount = true
				}
			}
			if hasAmount && !seen[tool.Action] {
				seen[tool.Action] = true
				out = append(out, tool.Action)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].(string) < out[j].(string) })
		return out
	}
	actionsForCap := func(key string) []any {
		seen := map[string]bool{}
		var out []any
		for i := range tools {
			tool := &tools[i]
			if !allowed(tool) || denied(tool) || tool.BudgetKey != key {
				continue
			}
			hasAmount := false
			for _, a := range tool.AllowedArgs {
				if a == "amount" {
					hasAmount = true
				}
			}
			if hasAmount && !seen[tool.Action] {
				seen[tool.Action] = true
				out = append(out, tool.Action)
			}
		}
		sort.Slice(out, func(i, j int) bool { return out[i].(string) < out[j].(string) })
		return out
	}
	seenPerm := map[string]bool{}
	permissions := []any{}
	var warnings []string
	for i := range tools {
		tool := &tools[i]
		if denied(tool) {
			warnings = append(warnings, fmt.Sprintf("deny overrides tool %q permission (%s)", tool.Name, tool.Action))
			continue
		}
		if !allowed(tool) {
			if len(grants) > 0 {
				warnings = append(warnings, fmt.Sprintf("tool %q (%s/%s) matches no mandate grant - no permission granted", tool.Name, tool.Action, tool.System))
			} else {
				warnings = append(warnings, fmt.Sprintf("tool %q system %q not in mandate allow.systems - no permission granted", tool.Name, tool.System))
			}
			continue
		}
		key := tool.Action + "|" + tool.System
		if !seenPerm[key] {
			seenPerm[key] = true
			permissions = append(permissions, map[string]any{"action": tool.Action, "system": tool.System})
		}
		if tool.BudgetKey == "" && toolHasAmountArg(tool) &&
			(mandate.Allow.Caps.MaxAmount != nil || mandate.Allow.Caps.MonthlySpendUSD != "") {
			// The legacy money caps compile into the agent spend root; the
			// tool reserves through its leaf so every synthesized cap is an
			// ancestor of the reservation path.
			tool.BudgetKey = legacyBudgetLeaf(mandate.AgentID)
		}
		// The agent spend root must be an ancestor of every budget key the
		// agent can use (P2-R05): a key outside <agent_id>/ would escape the
		// agent-level cap, so it is refused at compile, never silently kept.
		if tool.BudgetKey != "" && !strings.HasPrefix(tool.BudgetKey, mandate.AgentID+"/") {
			return nil, nil, nil, nil, fmt.Errorf(
				"tools: tool %q budget_key %q is outside the agent namespace %q: the agent spend root must be an ancestor of every budget key",
				tool.Name, tool.BudgetKey, mandate.AgentID+"/")
		}
	}
	sort.Slice(permissions, func(i, j int) bool {
		a := permissions[i].(map[string]any)
		b := permissions[j].(map[string]any)
		if a["action"] != b["action"] {
			return a["action"].(string) < b["action"].(string)
		}
		return a["system"].(string) < b["system"].(string)
	})
	constraints := map[string]any{"permissions": permissions}
	// P11-R05: mandate stage ceiling projects into delegation constraints
	// so the validator enforces it at decision time (not compile-only).
	if mandate.StageCeiling != "" {
		constraints["stage"] = mandate.StageCeiling
	}
	// Caps are emitted as typed predicates scoped to amount-bearing
	// (spend) actions only — legacy global sugar would fail-closed every
	// amount-less read. Scoping rule: tools whose allowed_args carry
	// "amount" and which received a permission.
	spendActions := []string{}
	seenSpend := map[string]bool{}
	for _, tool := range tools {
		if !allowed(&tool) || denied(&tool) {
			continue
		}
		hasAmount := false
		for _, a := range tool.AllowedArgs {
			if a == "amount" {
				hasAmount = true
			}
		}
		if hasAmount && !seenSpend[tool.Action] {
			seenSpend[tool.Action] = true
			spendActions = append(spendActions, tool.Action)
		}
	}
	sort.Strings(spendActions)
	// P5-R04: an approval rule that this compiler cannot project is refused,
	// never silently dropped. This check runs whether or not any allowed tool
	// accepts `amount`.
	// R3 slice c / D-06: non-amount rules with an effect and/or action
	// selector are projected to require_approval predicates (emission
	// below); rules with no selector, or matching no tool, still refuse
	// loudly here instead of being silently dropped.
	nonAmountActions := map[int][]string{}
	for i, entry := range mandate.RequireApproval {
		value := entry.AboveUSD
		if entry.AmountAbove != nil && entry.AmountAbove.Value != "" {
			value = entry.AmountAbove.Value
		}
		if value != "" {
			if len(actionsFor(entry.System)) == 0 {
				return nil, nil, nil, nil, fmt.Errorf("mandate: require_approval[%d] matches no amount-bearing allowed tool; refusing to drop it", i)
			}
			continue
		}
		if entry.Action == "" && entry.Effect == "" {
			return nil, nil, nil, nil, fmt.Errorf("mandate: require_approval[%d] has no amount_above and no effect/action selector; refusing to drop it", i)
		}
		seenAction := map[string]bool{}
		var matched []string
		for _, tool := range tools {
			if entry.System != "" && tool.System != entry.System {
				continue
			}
			if entry.Action != "" && tool.Action != entry.Action {
				continue
			}
			if entry.Effect != "" && tool.Effect != entry.Effect {
				continue
			}
			if !seenAction[tool.Action] {
				seenAction[tool.Action] = true
				matched = append(matched, tool.Action)
			}
		}
		if len(matched) == 0 {
			return nil, nil, nil, nil, fmt.Errorf("mandate: require_approval[%d] matches no allowed tool; refusing to drop it", i)
		}
		sort.Strings(matched)
		nonAmountActions[i] = matched
	}
	if len(spendActions) > 0 {
		var predicates []any
		var predicateSources []string
		actionList := func() []any {
			out := make([]any, len(spendActions))
			for i, a := range spendActions {
				out[i] = a
			}
			return out
		}
		if cap := mandate.Allow.Caps.MaxAmount; cap != nil {
			predicates = append(predicates, map[string]any{
				"type": "max", "path": "/attributes/amount",
				"value": cap.Value, "actions": actionList(),
			})
			predicateSources = append(predicateSources, "/allow/caps/max_amount")
		}
		if mandate.Allow.Caps.MonthlySpendUSD != "" {
			predicates = append(predicates, map[string]any{
				"type": "sum_max", "path": "/attributes/amount",
				"max": mandate.Allow.Caps.MonthlySpendUSD, "key": legacyBudgetLeaf(mandate.AgentID),
				"period_seconds": 2592000, "actions": actionList(),
			})
			predicateSources = append(predicateSources, "/allow/caps/monthly_spend_usd")
		}
		for i, c := range mandate.Allow.Caps.List {
			value, err := capMajorUnits(c)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			actions := actionsForCap(c.Key)
			if len(actions) == 0 {
				warnings = append(warnings, fmt.Sprintf("cap %q matches no amount-bearing allowed tool", c.Key))
				continue
			}
			predicates = append(predicates, map[string]any{
				"type": "sum_max", "path": "/attributes/amount",
				"max": value, "key": c.Key, "actions": actions,
			})
			predicateSources = append(predicateSources, mandate.Allow.Caps.listPointer(i))
		}
		for i, entry := range mandate.RequireApproval {
			if _, projected := nonAmountActions[i]; projected {
				continue // emitted as require_approval below, never as empty cosign_above
			}
			value := entry.AboveUSD
			if entry.AmountAbove != nil && entry.AmountAbove.Value != "" {
				value = entry.AmountAbove.Value
			}
			actions := actionsFor(entry.System)
			predicate := map[string]any{
				"type": "cosign_above", "path": "/attributes/amount",
				"value": value, "actions": actions,
			}
			if entry.ApproverRole != "" {
				predicate["approver_role"] = entry.ApproverRole
			}
			if entry.Dual {
				predicate["dual"] = true
			}
			predicates = append(predicates, predicate)
			predicateSources = append(predicateSources, fmt.Sprintf("/require_approval/%d", i))
		}
		for i, entry := range mandate.RequireApproval {
			matched, ok := nonAmountActions[i]
			if !ok {
				continue
			}
			actions := make([]any, len(matched))
			for j, a := range matched {
				actions[j] = a
			}
			predicate := map[string]any{
				"type":    "require_approval",
				"actions": actions,
			}
			if entry.Effect != "" {
				predicate["effect"] = entry.Effect
			}
			if entry.ApproverRole != "" {
				predicate["approver_role"] = entry.ApproverRole
			}
			if entry.Dual {
				predicate["dual"] = true
			}
			predicates = append(predicates, predicate)
			predicateSources = append(predicateSources, fmt.Sprintf("/require_approval/%d", i))
		}
		if len(predicates) > 0 {
			constraints["predicates"] = predicates
		}
		budgetRefs, budgetSources, err := mergedMandateBudgets(mandate)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if len(budgetRefs) > 0 {
			list := make([]any, len(budgetRefs))
			for i, ref := range budgetRefs {
				list[i] = map[string]any{
					"key": ref.Key,
					"cap": map[string]any{"amount": ref.Cap.Amount, "unit": ref.Cap.Unit},
				}
			}
			constraints["budgets"] = list
		}
		return warnings, constraints, predicateSources, budgetSources, nil
	} else if mandate.Allow.Caps.MaxAmount != nil || mandate.Allow.Caps.MonthlySpendUSD != "" {
		warnings = append(warnings, "mandate caps ignored: no amount-bearing tools in allow.systems")
	}
	var predicateSources []string
	if len(nonAmountActions) > 0 {
		var predicates []any
		for i, entry := range mandate.RequireApproval {
			matched, ok := nonAmountActions[i]
			if !ok {
				continue
			}
			actions := make([]any, len(matched))
			for j, a := range matched {
				actions[j] = a
			}
			predicate := map[string]any{
				"type":    "require_approval",
				"actions": actions,
			}
			if entry.Effect != "" {
				predicate["effect"] = entry.Effect
			}
			if entry.ApproverRole != "" {
				predicate["approver_role"] = entry.ApproverRole
			}
			if entry.Dual {
				predicate["dual"] = true
			}
			predicates = append(predicates, predicate)
			predicateSources = append(predicateSources, fmt.Sprintf("/require_approval/%d", i))
		}
		if len(predicates) > 0 {
			constraints["predicates"] = predicates
		}
	}
	if len(constraints) == 1 && len(permissions) == 0 {
		warnings = append(warnings, "mandate compiles to zero permissions — every call will deny")
	}
	return warnings, constraints, predicateSources, nil, nil
}

func validateMandate(m *Mandate) error {
	// P1-R10 (MD-E011) runs before the schema gate: a non-authored draft is
	// refused for trust-bearing content whatever its schema completeness.
	if err := validateDraftProvenance(m); err != nil {
		return err
	}
	if m.SchemaVersion == "" {
		return errors.New("mandate: schema_version is required (agentid-mandate/v1); legacy mandates are import-only (P1-R14)")
	}
	if strings.TrimSpace(m.AgentID) == "" {
		return errors.New("mandate: agent_id is required")
	}
	for i, c := range m.Deny {
		if c.Effect != "" && !validEffectClass(c.Effect) {
			return fmt.Errorf("mandate: deny[%d] effect %q is not in the closed effect set (read|write|spend|deploy|delete|export|privilege)", i, c.Effect)
		}
		if c.Action == "" && c.System == "" {
			return fmt.Errorf("mandate: deny[%d] needs an action or system selector", i)
		}
		if c.Predicate != nil {
			return fmt.Errorf("mandate: deny[%d] predicate is not enforced by this compiler", i)
		}
	}
	for i, rule := range m.RequireApproval {
		if rule.Effect != "" && !validEffectClass(rule.Effect) {
			return fmt.Errorf("mandate: require_approval[%d] effect %q is not in the closed effect set (read|write|spend|deploy|delete|export|privilege)", i, rule.Effect)
		}
		if rule.Action == "" && rule.Effect == "" && rule.System == "" && rule.AboveUSD == "" && rule.AmountAbove == nil {
			return fmt.Errorf("mandate: require_approval[%d] needs at least one selector", i)
		}
		if rule.Approver == "" && rule.ApproverRole == "" {
			return fmt.Errorf("mandate: require_approval[%d] needs an approver or approver_role", i)
		}
		if rule.AmountAbove != nil && rule.AmountAbove.Value == "" {
			return fmt.Errorf("mandate: require_approval[%d] amount_above.value is required", i)
		}
	}
	if len(m.Allow.Permissions) > 0 {
		if len(m.Allow.Systems) > 0 || len(m.Allow.Effects) > 0 {
			return errors.New("mandate: allow.systems/allow.effects and allow.permissions are mutually exclusive")
		}
		seen := map[Grant]bool{}
		for _, g := range m.Allow.Permissions {
			if !mandateEffects[g.Effect] {
				return fmt.Errorf("mandate: grant effect %q is not a known effect", g.Effect)
			}
			if g.Action == "" || g.System == "" {
				return errors.New("mandate: each grant needs a non-empty action and system")
			}
			if seen[g] {
				return fmt.Errorf("mandate: duplicate grant (%s, %s, %s)", g.Effect, g.Action, g.System)
			}
			seen[g] = true
		}
	} else {
		if len(m.Allow.Systems) == 0 {
			return errors.New("mandate: allow.systems must be non-empty")
		}
		for _, e := range m.Allow.Effects {
			if !mandateEffects[e] {
				return fmt.Errorf("mandate: unknown effect %q (allowed: read, write, spend, deploy, delete, export, privilege)", e)
			}
		}
	}
	if len(m.Allow.Caps.List) > 0 {
		// max_amount is a per-call `max` predicate and the list holds
		// `sum_max` predicates: different constraints that compile side by
		// side. monthly_spend_usd is also a sum_max, so it stays exclusive
		// with the list (two sources for one budget shape would be
		// ambiguous).
		if m.Allow.Caps.MonthlySpendUSD != "" {
			return errors.New("mandate: caps monthly_spend_usd and caps list are mutually exclusive")
		}
		seen := map[string]bool{}
		for _, c := range m.Allow.Caps.List {
			if c.Key == "" || c.Unit == "" || c.Amount < 0 {
				return errors.New("mandate: each cap needs a key, a non-negative amount and a unit")
			}
			if seen[c.Key] {
				return fmt.Errorf("mandate: duplicate cap key %q", c.Key)
			}
			seen[c.Key] = true
		}
	}
	if m.ExpiresAt == "" {
		return errors.New("mandate: expires_at is required")
	}
	exp, err := time.Parse(time.RFC3339, m.ExpiresAt)
	if err != nil {
		return fmt.Errorf("mandate: expires_at must be RFC3339: %w", err)
	}
	if !exp.After(dateTimeNow()) {
		return errors.New("mandate: expires_at is in the past")
	}
	if m.SchemaVersion != "" {
		return validateMandateV1(m)
	}
	return nil
}

// validateMandateTrust is validateMandate plus the installability policy: a
// mandate that will be enforced must carry trust, and inherited trust must
// match the operator baseline exactly (MD-E011). The baseline is operator
// configuration, so only callers that hold it pass one; validateMandate alone
// checks the provenance-independent shape.
func validateMandateTrust(m *Mandate, baseline *TrustBaseline) error {
	if err := validateMandate(m); err != nil {
		return err
	}
	return checkInstallableTrust(m, baseline)
}

// validateMandateDraft is the --draft path: policy validity only, plus the
// trust checks when the mandate claims trust (an inherited claim must still
// match the baseline - draft mode never weakens it). It reports whether the
// result is installable: trust complete and, for inherited trust, matching.
func validateMandateDraft(m *Mandate, baseline *TrustBaseline) (bool, error) {
	if err := validateMandate(m); err != nil {
		return false, err
	}
	if m.TrustSource == MandateTrustInherited {
		if err := checkTrustBaseline(m, baseline); err != nil {
			return false, err
		}
	}
	installable := m.TrustSource != "" && m.ApproverRegistry != nil && m.Principal.Issuer != ""
	return installable, nil
}

const mandateSchemaV1 = "agentid-mandate/v1"

// capMajorUnits converts a v1 cap (integer minor units) to the decimal string
// budget predicates compare against. Unknown units are refused, not guessed.
func capMajorUnits(c Cap) (string, error) {
	decimals, err := unitDecimals(c.Unit)
	if err != nil {
		return "", fmt.Errorf("mandate: cap unit %q has no known minor-unit scale", c.Unit)
	}
	scale := int64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	return fmt.Sprintf("%d.%0*d", c.Amount/scale, decimals, c.Amount%scale), nil
}

func toolHasAmountArg(tool *ToolMapping) bool {
	for _, arg := range tool.AllowedArgs {
		if arg == "amount" {
			return true
		}
	}
	return false
}

// The legacy money caps compile into the agent spend root (P2 §3
// path-structured keys):
//
//	<agent_id>          the agent spend root: one merged cap (strictest wins)
//	<agent_id>/session  the reservation leaf of an unkeyed spending tool
//
// Earlier slices rooted the caps at <agent_id>/max_amount/monthly_spend_usd,
// which left a tool with an explicit BudgetKey outside the agent-level cap.
// The root is now <agent_id> itself, and mandateConstraints refuses any
// explicit tool key that is not under <agent_id>/, so the agent cap is an
// ancestor of every budget key the agent can use. The keys are opaque: the
// agent id is the only identity in them and no personal data is added
// (P2 §7).
func legacyBudgetKey(agentID string, segments ...string) string {
	return strings.Join(append([]string{agentID}, segments...), "/")
}

// legacySpendRoot is where the legacy money caps register: the agent id
// itself, never a leaf under it.
func legacySpendRoot(agentID string) string { return agentID }

func legacyBudgetLeaf(agentID string) string {
	return legacyBudgetKey(agentID, "session")
}

// mandateBudget pairs an emitted BudgetRef with the mandate clause that set it.
type mandateBudget struct {
	ref    BudgetRef
	source string
}

// mergedMandateBudgets compiles the mandate's caps into P2 BudgetRefs: the v1
// list one-to-one (key as authored, amount already in minor units) and the
// legacy max_amount/monthly_spend_usd into the fixed namespace above. The
// per-call max compiles to a cumulative reservation, which is at least as
// strict as the per-call bound (never wider); the `max` predicate stays the
// per-call authority.
//
// One key keeps the strictest amount. A key declared with two units, or two
// caps on one path with different units, is refused: a reservation could
// never compare them (P2-R10). The result is sorted by key.
func mergedMandateBudgets(mandate *Mandate) ([]BudgetRef, []string, error) {
	var entries []mandateBudget
	if cap := mandate.Allow.Caps.MaxAmount; cap != nil {
		if cap.Currency == "" {
			return nil, nil, errors.New("mandate: caps.max_amount needs a currency to compile into a budget (the unit is never guessed)")
		}
		amount, err := minorUnitsOf(cap.Value, cap.Currency)
		if err != nil {
			return nil, nil, fmt.Errorf("mandate: caps.max_amount: %w", err)
		}
		entries = append(entries, mandateBudget{
			ref:    BudgetRef{Key: legacySpendRoot(mandate.AgentID), Cap: BudgetCap{Amount: amount, Unit: cap.Currency}},
			source: "/allow/caps/max_amount",
		})
	}
	if mandate.Allow.Caps.MonthlySpendUSD != "" {
		amount, err := minorUnitsOf(mandate.Allow.Caps.MonthlySpendUSD, "USD")
		if err != nil {
			return nil, nil, fmt.Errorf("mandate: caps.monthly_spend_usd: %w", err)
		}
		entries = append(entries, mandateBudget{
			ref:    BudgetRef{Key: legacySpendRoot(mandate.AgentID), Cap: BudgetCap{Amount: amount, Unit: "USD"}},
			source: "/allow/caps/monthly_spend_usd",
		})
	}
	for i, c := range mandate.Allow.Caps.List {
		entries = append(entries, mandateBudget{
			ref:    BudgetRef{Key: c.Key, Cap: BudgetCap{Amount: c.Amount, Unit: c.Unit}},
			source: mandate.Allow.Caps.listPointer(i),
		})
	}
	byKey := map[string]mandateBudget{}
	for _, entry := range entries {
		if _, err := budgetAncestorKeys(entry.ref.Key); err != nil {
			return nil, nil, fmt.Errorf("mandate: budget key: %w", err)
		}
		if entry.ref.Cap.Amount < 0 || strings.TrimSpace(entry.ref.Cap.Unit) == "" {
			return nil, nil, fmt.Errorf("mandate: budget %q needs a non-negative amount and a unit", entry.ref.Key)
		}
		previous, ok := byKey[entry.ref.Key]
		if ok {
			if previous.ref.Cap.Unit != entry.ref.Cap.Unit {
				return nil, nil, fmt.Errorf("mandate: budget key %q is declared with units %q and %q",
					entry.ref.Key, previous.ref.Cap.Unit, entry.ref.Cap.Unit)
			}
			if entry.ref.Cap.Amount >= previous.ref.Cap.Amount {
				continue
			}
		}
		byKey[entry.ref.Key] = entry
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	refs := make([]BudgetRef, len(keys))
	sources := make([]string, len(keys))
	for i, key := range keys {
		entry := byKey[key]
		ancestors, err := budgetAncestorKeys(key)
		if err != nil {
			return nil, nil, err
		}
		for _, ancestor := range ancestors[:len(ancestors)-1] {
			other, ok := byKey[ancestor]
			if !ok {
				continue
			}
			if other.ref.Cap.Unit != entry.ref.Cap.Unit {
				return nil, nil, fmt.Errorf("mandate: budget path %q mixes units %q and %q",
					key, entry.ref.Cap.Unit, other.ref.Cap.Unit)
			}
		}
		refs[i] = entry.ref
		sources[i] = entry.source
	}
	return refs, sources, nil
}

// mandateV1Fields is the closed top-level field set of agentid-mandate/v1.
var mandateV1Fields = map[string]bool{
	"schema_version": true, "id": true, "version": true, "prev_version_hash": true,
	"principal": true, "agent_id": true, "environment": true, "purpose": true,
	"allow": true, "deny": true, "require_approval": true, "unknown_effect_rule": true,
	"data_classes": true, "session_scope": true, "stage_ceiling": true,
	"break_glass": true, "approver_registry": true, "expires_at": true,
	"recertify_every": true, "evidence_retention": true, "provenance": true,
	"trust_source": true,
	// promoted is operator metadata stamped by `receipts promote`, not
	// mandate authority; accepting it keeps a promoted mandate readable by
	// `receipts monitor` and by the next promotion's canary check.
	"promoted": true,
}

// rejectUnknownV1MandateKeys applies strict decoding to v1 mandates: unknown
// fields are rejected, never ignored (P1-R01). Legacy mandates are untouched.
func rejectUnknownV1MandateKeys(raw map[string]any) error {
	if _, isV1 := raw["schema_version"]; !isV1 {
		return nil
	}
	for k := range raw {
		if !mandateV1Fields[k] {
			return fmt.Errorf("mandate: unknown field %q in v1 mandate", k)
		}
	}
	checkKeys := func(where string, value any, allowed map[string]bool) error {
		m, ok := value.(map[string]any)
		if !ok {
			return nil
		}
		for k := range m {
			if !allowed[k] {
				return fmt.Errorf("mandate: unknown field %q in v1 %s", k, where)
			}
		}
		return nil
	}
	checkList := func(where string, value any, allowed map[string]bool) error {
		list, ok := value.([]any)
		if !ok {
			return nil
		}
		for _, item := range list {
			if err := checkKeys(where, item, allowed); err != nil {
				return err
			}
		}
		return nil
	}
	if err := checkKeys("allow", raw["allow"], map[string]bool{"permissions": true, "caps": true, "windows": true}); err != nil {
		return err
	}
	if err := checkKeys("principal", raw["principal"], map[string]bool{"kind": true, "issuer": true, "subject": true, "claims_digest": true}); err != nil {
		return err
	}
	allow, _ := raw["allow"].(map[string]any)
	if err := checkKeys("allow.caps", allow["caps"], map[string]bool{"max_amount": true, "monthly_spend_usd": true, "budgets": true}); err != nil {
		return err
	}
	if capsObject, ok := allow["caps"].(map[string]any); ok {
		if err := checkList("allow.caps.budgets", capsObject["budgets"], map[string]bool{"key": true, "amount": true, "unit": true}); err != nil {
			return err
		}
	}
	if caps, ok := allow["caps"].([]any); ok {
		for _, c := range caps {
			if err := checkKeys("allow.caps", c, map[string]bool{"key": true, "amount": true, "unit": true}); err != nil {
				return err
			}
		}
	}
	if err := checkList("allow.windows", allow["windows"], map[string]bool{"from": true, "until": true, "tz": true}); err != nil {
		return err
	}
	if err := checkList("require_approval", raw["require_approval"], map[string]bool{"effect": true, "action": true, "amount_above": true, "system": true, "approver_role": true, "dual": true}); err != nil {
		return err
	}
	if err := checkKeys("approver_registry", raw["approver_registry"], map[string]bool{"id": true, "version": true, "digest": true}); err != nil {
		return err
	}
	if err := checkKeys("unknown_effect_rule", raw["unknown_effect_rule"], map[string]bool{"approver_role": true, "dual": true}); err != nil {
		return err
	}
	return checkKeys("break_glass", raw["break_glass"], map[string]bool{"role": true, "dual": true, "review_required": true})
}

// validateMandateV1 enforces the required-field set, enums and version chain
// of agentid-mandate/v1 (P1-R01, R08).
func validateMandateV1(m *Mandate) error {
	if m.SchemaVersion != mandateSchemaV1 {
		return fmt.Errorf("mandate: unknown schema_version %q (want %q)", m.SchemaVersion, mandateSchemaV1)
	}
	// Shape validation is provenance-independent: every v1 mandate names a
	// principal identity. The trust anchors are only required of an
	// installable mandate (checkInstallableTrust), so a draft preview is
	// policy-valid without them (P1-R01).
	if err := m.Principal.validate(); err != nil {
		return err
	}
	required := []struct {
		name string
		ok   bool
	}{
		{"id", m.ID != ""},
		{"version", m.Version >= 1},
		{"environment", m.Environment != ""},
		{"purpose", m.Purpose != ""},
		{"allow.permissions", len(m.Allow.Permissions) > 0},
		{"deny", m.Deny != nil},
		{"require_approval", m.RequireApproval != nil},
		{"stage_ceiling", m.StageCeiling != ""},
		{"data_classes", m.DataClasses != nil},
		{"session_scope", m.SessionScope != ""},
		{"recertify_every", m.RecertifyEvery != ""},
		{"evidence_retention", m.EvidenceRetention != ""},
		{"provenance", m.Provenance != ""},
	}
	for _, f := range required {
		if !f.ok {
			return fmt.Errorf("mandate: v1 requires %s", f.name)
		}
	}
	if m.Version == 1 && m.PrevVersionHash != "" {
		return errors.New("mandate: v1 version 1 must not carry prev_version_hash")
	}
	if m.Version > 1 && m.PrevVersionHash == "" {
		return fmt.Errorf("mandate: v1 version %d requires prev_version_hash", m.Version)
	}
	switch m.StageCeiling {
	case "read", "plan", "side_effect":
	default:
		return fmt.Errorf("mandate: unknown stage_ceiling %q", m.StageCeiling)
	}
	switch m.Provenance {
	case MandateProvenanceAuthored, MandateProvenanceGenerated, MandateProvenanceImported, MandateProvenanceIncidentDerived:
	default:
		return fmt.Errorf("mandate: unknown provenance %q", m.Provenance)
	}
	if m.TrustSource != "" {
		switch m.TrustSource {
		case MandateTrustAuthored, MandateTrustInherited:
		default:
			return fmt.Errorf("mandate: unknown trust_source %q", m.TrustSource)
		}
	}
	switch m.SessionScope {
	case "per_call", "session", "task":
	default:
		return fmt.Errorf("mandate: unknown session_scope %q", m.SessionScope)
	}
	// Durations are typed values, not free strings: a recertification period
	// must be positive and an evidence retention period non-negative (P1 §3).
	recertify, err := time.ParseDuration(m.RecertifyEvery)
	if err != nil {
		return fmt.Errorf("mandate: recertify_every must be a Go duration: %w", err)
	}
	if recertify <= 0 {
		return fmt.Errorf("mandate: recertify_every must be positive, got %q", m.RecertifyEvery)
	}
	retention, err := time.ParseDuration(m.EvidenceRetention)
	if err != nil {
		return fmt.Errorf("mandate: evidence_retention must be a Go duration: %w", err)
	}
	if retention < 0 {
		return fmt.Errorf("mandate: evidence_retention must be non-negative, got %q", m.EvidenceRetention)
	}
	// The deployment data-class registry does not exist yet, so membership
	// cannot be checked; each entry must still be a non-empty, unique name.
	seenClass := map[string]bool{}
	for i, class := range m.DataClasses {
		if strings.TrimSpace(class) == "" {
			return fmt.Errorf("mandate: data_classes[%d] is empty", i)
		}
		if seenClass[class] {
			return fmt.Errorf("mandate: duplicate data class %q", class)
		}
		seenClass[class] = true
	}
	// An approver registry, when present, must be complete whichever
	// provenance/trust combination it came through; its presence is an
	// installability requirement, not a policy one.
	if m.ApproverRegistry != nil && (m.ApproverRegistry.ID == "" || m.ApproverRegistry.Version == 0 || m.ApproverRegistry.Digest == "") {
		return errors.New("mandate: approver_registry requires id, version and digest")
	}
	if m.UnknownEffectRule != nil && m.UnknownEffectRule.ApproverRole == "" {
		return errors.New("mandate: unknown_effect_rule requires approver_role")
	}
	if m.BreakGlass != nil && (m.BreakGlass.Role == "" || !m.BreakGlass.ReviewRequired) {
		return errors.New("mandate: break_glass requires role and review_required")
	}
	for _, w := range m.Allow.Windows {
		if w.TZ != "UTC" {
			return fmt.Errorf("mandate: window tz must be UTC, got %q", w.TZ)
		}
		from, err := time.Parse(time.RFC3339, w.From)
		if err != nil {
			return fmt.Errorf("mandate: window from: %w", err)
		}
		until, err := time.Parse(time.RFC3339, w.Until)
		if err != nil {
			return fmt.Errorf("mandate: window until: %w", err)
		}
		if !from.Before(until) {
			return errors.New("mandate: window from must be before until")
		}
	}
	return nil
}

// devSignerForDir loads signer.pem/root.pem from dir when present
// (deterministic recompile), otherwise generates and writes them.
func devSignerForDir(dir string) (Signer, error) {
	privPath := filepath.Join(dir, "signer.pem")
	pubPath := filepath.Join(dir, "root.pem")
	priv, privErr := os.ReadFile(privPath)
	pub, pubErr := os.ReadFile(pubPath)
	if privErr == nil && pubErr == nil {
		return NewDevSigner(priv, pub, "dev_signer")
	}
	priv, pub, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		return nil, err
	}
	if err := os.Chmod(privPath, 0o600); err != nil {
		return nil, err
	}
	return NewDevSigner(priv, pub, "dev_signer")
}

func signerPublicPEM(s Signer) []byte {
	pem, err := s.PublicKey(s.Kid())
	if err != nil {
		return nil
	}
	return []byte(pem)
}

// isYAMLMandate selects the YAML subset parser by extension, falling
// back to content sniffing (JSON objects start with '{').
func isYAMLMandate(path string, data []byte) bool {
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		return true
	}
	if strings.HasSuffix(lower, ".json") {
		return false
	}
	trimmed := strings.TrimSpace(string(data))
	return !strings.HasPrefix(trimmed, "{")
}

// canonicalMandateMap renders the parsed mandate as a canonical map for
// digesting — format-independent (YAML and JSON spellings of the same
// mandate digest identically).
func canonicalMandateMap(m *Mandate) (map[string]any, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		return nil, err
	}
	return AsMap(value), nil
}

// canonicalMandateDigest returns the canonical mandate map and its SHA-256
// hex digest: the identity used by the bundle digest and the version chain
// (P1-R08 prev_version_hash).
func canonicalMandateDigest(m *Mandate) (map[string]any, string, error) {
	canonical, err := canonicalMandateMap(m)
	if err != nil {
		return nil, "", err
	}
	data, err := CanonicalJSON(canonical)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return canonical, hex.EncodeToString(sum[:]), nil
}
