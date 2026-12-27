package agentid

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// P8: coverage predicate and grades. Grades are generated, never inferred:
// code alone can prove at most G2; G3/G4 require deployment evidence digests.

type PathCoverage struct {
	Harness      string `json:"harness"`
	Tool         string `json:"tool"`
	System       string `json:"system"`
	Custody      bool   `json:"custody"`
	NoAlternate  bool   `json:"no_alternate_credential"`
	GateOnPath   bool   `json:"gate_on_path"`
	ConfigPinned bool   `json:"config_pinned"`
	Grade        string `json:"grade"`
	Shape        string `json:"shape"`
	Deviation    string `json:"deviation,omitempty"`
}

type UncoveredPath struct {
	Harness   string   `json:"harness"`
	Tool      string   `json:"tool"`
	System    string   `json:"system"`
	Owner     string   `json:"owner"`
	Reason    string   `json:"reason"`
	Missing   []string `json:"missing"`
	Shape     string   `json:"shape,omitempty"`
	Deviation string   `json:"deviation,omitempty"`
}

type ExcludedPath struct {
	Harness string `json:"harness"`
	Tool    string `json:"tool"`
	System  string `json:"system"`
	Reason  string `json:"reason"`
}

// CoverageScopeStatement is the mechanical scope line stamped on every
// coverage report (R5 slice a): gated paths are MCP-wrapped calls only;
// unwrapped paths are out of scope by design.
const CoverageScopeStatement = "gated paths: MCP-wrapped calls only; unwrapped paths are out of scope by design"

type CoverageReport struct {
	Grade                string          `json:"grade"`
	Scope                string          `json:"scope,omitempty"`
	EgressEvidenceDigest string          `json:"egress_evidence_digest,omitempty"`
	OSConfEvidenceDigest string          `json:"os_conf_evidence_digest,omitempty"`
	AlternateFindings    []string        `json:"alternate_findings,omitempty"`
	GradeBasis           string          `json:"grade_basis,omitempty"`
	Paths                []PathCoverage  `json:"paths"`
	Uncovered            []UncoveredPath `json:"uncovered"`
	Excluded             []ExcludedPath  `json:"excluded"`
	GeneratedAt          string          `json:"generated_at"`
	EvidenceDigest       string          `json:"evidence_digest"`
}

type CoverageEvidence struct {
	Owner                    string
	ResolvedCredentialNames  []string
	AlternateCredentialNames []string
	AlternateFindings        []string
	EgressDigest             string
	OSConfDigest             string
	GeneratedAt              string
}

type configDigestTool struct {
	Name             string   `json:"name"`
	Action           string   `json:"action"`
	System           string   `json:"system"`
	Stage            string   `json:"stage"`
	Effect           string   `json:"effect,omitempty"`
	Provenance       string   `json:"provenance,omitempty"`
	SensitivityTier  string   `json:"sensitivity_tier,omitempty"`
	BudgetKey        string   `json:"budget_key,omitempty"`
	ResourceType     string   `json:"resource_type,omitempty"`
	ResourceIDField  string   `json:"resource_id_field,omitempty"`
	DownstreamURL    string   `json:"downstream_url,omitempty"`
	DownstreamMeth   string   `json:"downstream_method,omitempty"`
	CredentialEnv    string   `json:"credential_env,omitempty"`
	SessionScoped    bool     `json:"session_scoped,omitempty"`
	FallbackPolicy   string   `json:"fallback_policy,omitempty"`
	StaticCredEnv    string   `json:"static_credential_env,omitempty"`
	DownstreamMaxTTL int      `json:"downstream_max_ttl_seconds,omitempty"`
	AllowedArgs      []string `json:"allowed_args,omitempty"`
}

type configDigestInput struct {
	Tools                []configDigestTool `json:"tools"`
	Mode                 string             `json:"mode,omitempty"`
	Fleet                string             `json:"fleet,omitempty"`
	AllowUnmapped        bool               `json:"allow_unmapped,omitempty"`
	StrictUnmapped       bool               `json:"strict_unmapped,omitempty"`
	ChainIDs             []string           `json:"chain_ids,omitempty"`
	ShadowExpiresAt      string             `json:"shadow_expires_at,omitempty"`
	ShadowReportPath     string             `json:"shadow_report_path,omitempty"`
	SessionScope         string             `json:"session_scope,omitempty"`
	HookBinary           string             `json:"hook_binary,omitempty"`
	AutoRegisterTools    bool               `json:"auto_register_tools,omitempty"`
	AutoRegisterSystem   string             `json:"auto_register_system,omitempty"`
	AttestationBindings  string             `json:"attestation_bindings_file,omitempty"`
	LifecycleDirs        []string           `json:"lifecycle_dirs,omitempty"`
	ProfileDigest        string             `json:"profile_digest,omitempty"`
	UnknownEffectRule    bool               `json:"unknown_effect_rule,omitempty"`
	AllowLegacyAmount    bool               `json:"allow_legacy_amount_approval,omitempty"`
	AutoRegisterTrustAnn bool               `json:"auto_register_trust_annotations,omitempty"`
	RequireAttestation   bool               `json:"require_attestation,omitempty"`
	TrustDomainAllowlist []string           `json:"trust_domain_allowlist,omitempty"`
	MaxAttestationAge    int                `json:"max_attestation_age_seconds,omitempty"`
	UnknownEffectRole    string             `json:"unknown_effect_role,omitempty"`
	UnknownEffectDual    bool               `json:"unknown_effect_dual,omitempty"`
	RecertifyEvery       string             `json:"recertify_every,omitempty"`
	BreakGlassRole       string             `json:"break_glass_role,omitempty"`
	BundleTTL            string             `json:"bundle_ttl,omitempty"`
	ProfileURI           string             `json:"profile_uri,omitempty"`
	KeyPaths             []string           `json:"key_paths,omitempty"`
	BrokerSecretDir      string             `json:"broker_secret_dir,omitempty"`
	StatusFile           string             `json:"status_file,omitempty"`
	BundlePath           string             `json:"bundle_path,omitempty"`
	RequireTrusted       bool               `json:"require_trusted_approver,omitempty"`
	TrustedKeysDigest    string             `json:"trusted_keys_digest,omitempty"`
	ApproverRolesDigest  string             `json:"approver_roles_digest,omitempty"`
}

// EffectiveConfigDigest is the gate's effective config digest (P8-R07): a
// canonical digest over the security-relevant gate configuration.
func EffectiveConfigDigest(cfg MCPWrapperConfig) string {
	return effectiveConfigDigestInput(configDigestInputForConfig(cfg))
}

func effectiveConfigDigestInput(input configDigestInput) string {
	data, err := CanonicalJSON(input)
	if err != nil {
		// Fail visible: an undigestible config must not digest as empty.
		return "sha256:config-undigestible"
	}
	return DigestSHA256(data)
}

func configDigestInputForConfig(cfg MCPWrapperConfig) configDigestInput {
	tools := make([]configDigestTool, 0, len(cfg.Tools))
	for _, tool := range cfg.Tools {
		args := append([]string{}, tool.AllowedArgs...)
		sort.Strings(args)
		tools = append(tools, configDigestTool{
			Name: tool.Name, Action: tool.Action, System: tool.System, Stage: tool.Stage,
			Effect: tool.Effect, Provenance: tool.Provenance, SensitivityTier: tool.SensitivityTier,
			BudgetKey: tool.BudgetKey, ResourceType: tool.ResourceType, ResourceIDField: tool.ResourceIDField,
			DownstreamURL: tool.DownstreamURL, DownstreamMeth: tool.DownstreamMethod,
			CredentialEnv: tool.CredentialEnv, SessionScoped: tool.SessionScoped, AllowedArgs: args,
			FallbackPolicy: tool.FallbackPolicy, StaticCredEnv: tool.StaticCredentialEnv, DownstreamMaxTTL: tool.DownstreamMaxTTLSeconds,
		})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	var chainIDs []string
	for _, delegation := range cfg.Chain {
		chainIDs = append(chainIDs, delegation.ID)
	}
	profileDigest := ""
	if digest, err := cfg.Profile.Digest(); err == nil {
		profileDigest = digest
	} else {
		// Fail visible: an undigestible profile must not digest as empty.
		profileDigest = "sha256:profile-undigestible"
	}
	recertify := ""
	if cfg.RecertifyEvery != 0 {
		recertify = cfg.RecertifyEvery.String()
	}
	breakGlassRole := ""
	if cfg.BreakGlassRule != nil {
		breakGlassRole = cfg.BreakGlassRule.Role
	}
	unknownRole, unknownDual := "", false
	if cfg.UnknownEffectRule != nil {
		unknownRole, unknownDual = cfg.UnknownEffectRule.ApproverRole, cfg.UnknownEffectRule.Dual
	}
	bundleTTL := ""
	if cfg.BundleTTL != 0 {
		bundleTTL = cfg.BundleTTL.String()
	}
	rolesDigest := ""
	if len(cfg.ApproverRoles) > 0 {
		if data, err := CanonicalJSON(cfg.ApproverRoles); err == nil {
			rolesDigest = DigestSHA256(data)
		} else {
			rolesDigest = "sha256:approver-roles-undigestible"
		}
	}
	trustedKeysDigest := ""
	if len(cfg.TrustedApproverKeys) > 0 {
		if data, err := CanonicalJSON(cfg.TrustedApproverKeys); err == nil {
			trustedKeysDigest = DigestSHA256(data)
		} else {
			trustedKeysDigest = "sha256:trusted-keys-undigestible"
		}
	}
	return configDigestInput{
		RequireTrusted: cfg.RequireTrustedApprover, TrustedKeysDigest: trustedKeysDigest, ApproverRolesDigest: rolesDigest,
		MaxAttestationAge: cfg.MaxAttestationAgeSeconds,
		UnknownEffectRole: unknownRole, UnknownEffectDual: unknownDual,
		RecertifyEvery: recertify, BreakGlassRole: breakGlassRole,
		BundleTTL: bundleTTL, ProfileURI: cfg.Profile.URI, KeyPaths: sortedUniqueStrings(cfg.KeyPaths),
		BrokerSecretDir: cfg.BrokerSecretDir, StatusFile: cfg.StatusFile, BundlePath: cfg.BundlePath,
		ProfileDigest: profileDigest, UnknownEffectRule: cfg.UnknownEffectRule != nil,
		AllowLegacyAmount:    cfg.AllowLegacyAmountApproval,
		AutoRegisterTrustAnn: cfg.AutoRegisterTrustAnnotations,
		RequireAttestation:   cfg.RequireAttestation,
		TrustDomainAllowlist: cfg.TrustDomainAllowlist,
		Tools:                tools, Mode: cfg.Mode, Fleet: cfg.Fleet, AllowUnmapped: cfg.AllowUnmapped,
		StrictUnmapped: cfg.StrictUnmapped, ChainIDs: chainIDs,
		ShadowExpiresAt: cfg.ShadowExpiresAt, ShadowReportPath: cfg.ShadowReportPath, SessionScope: cfg.SessionScope,
		HookBinary:        cfg.HookBinary,
		AutoRegisterTools: cfg.AutoRegisterTools, AutoRegisterSystem: cfg.AutoRegisterSystem,
		AttestationBindings: cfg.AttestationBindingsFile, LifecycleDirs: cfg.LifecycleDirs,
	}
}

// checkConfigIntegrity reports whether the gate config is pinned and not
// group/world-writable (NB-E003/NB-E004 predicate for coverage).
func checkConfigIntegrity(cfg MCPWrapperConfig) (bool, string) {
	return checkConfigIntegrityMode(cfg, true)
}

// checkConfigIntegrityStartup is checkConfigIntegrity without the
// must-have-pin clause: startup refuses writable/unreadable/key/agent and
// pin-mismatch, while an absent pin on hand-written configs only fails the
// coverage predicate.
func checkConfigIntegrityStartup(cfg MCPWrapperConfig) (bool, string) {
	return checkConfigIntegrityMode(cfg, false)
}

func checkConfigIntegrityMode(cfg MCPWrapperConfig, requirePin bool) (bool, string) {
	if cfg.ConfigPath != "" {
		writable, err := fileGroupOrWorldWritable(cfg.ConfigPath)
		if err != nil {
			return false, "gate config is unreadable (NB-E003): " + err.Error()
		}
		if writable {
			return false, "config file is group/world-writable (NB-E003)"
		}
		if requirePin && cfg.ConfigDigestPin == "" {
			return false, "file-deployed gate config has no digest pin (NB-E004)"
		}
	}
	if cfg.ConfigDigestPin != "" && cfg.ConfigDigestPin != EffectiveConfigDigest(cfg) {
		return false, "config digest pin mismatch (NB-E004)"
	}
	if cfg.HookBinary != "" {
		if err := checkHookBinaryPresent(cfg.HookBinary); err != nil {
			return false, err.Error()
		}
	}
	if cfg.AgentUIDSet && cfg.ConfigPath != "" {
		if ownerWritableBy(cfg.ConfigPath, cfg.AgentUID) {
			return false, "gate config is writable by the agent OS user (NB-E003)"
		}

	}
	if exe, err := os.Executable(); err == nil && gateBinaryWritable(exe, cfg.AgentUIDSet, cfg.AgentUID) {
		return false, "gate binary is world/agent-writable (NB-E003): " + exe
	}
	for _, keyPath := range cfg.ExecutablePaths {
		// Executables: world-writable, agent-group-writable, or
		// agent-owner-writable is refused (group membership resolved when
		// agent_uid is configured).
		info, err := os.Stat(keyPath)
		if err != nil {
			return false, "gate executable is unreadable (NB-E003): " + err.Error()
		}
		if info.Mode().Perm()&0o002 != 0 || (cfg.AgentUIDSet && groupWritableByAgent(keyPath, cfg.AgentUID)) {
			return false, "gate executable is world/agent-group-writable (NB-E003): " + keyPath
		}
		if cfg.AgentUIDSet && ownerWritableBy(keyPath, cfg.AgentUID) {
			return false, "gate executable is writable by the agent OS user (NB-E003): " + keyPath
		}
	}
	for _, keyPath := range append(append([]string{}, cfg.IntegrityKeyPaths...), cfg.KeyPaths...) {
		writable, err := fileGroupOrWorldWritable(keyPath)
		if err != nil {
			if !os.IsNotExist(err) {
				return false, "gate key file is unreadable (NB-E003): " + err.Error()
			}
			// Not-yet-created paths (e.g. lifecycle dirs the gate creates):
			// the writability of the nearest existing ancestor governs.
			ancestor := existingAncestor(keyPath)
			if ancestor == "" {
				return false, "gate key file is unreadable (NB-E003): " + err.Error()
			}
			// Ancestor rule: world-writability, agent-owner writability, or
			// agent-group writability proves the agent can create/replace
			// there.
			if ainfo, aerr := os.Stat(ancestor); aerr != nil || ainfo.Mode().Perm()&0o002 != 0 ||
				(cfg.AgentUIDSet && (ownerWritableBy(ancestor, cfg.AgentUID) || groupWritableByAgent(ancestor, cfg.AgentUID))) {
				return false, "gate key path ancestor is agent-writable (NB-E003): " + ancestor
			}
			continue
		}
		if writable {
			// Directories (state stores): refuse on world writability or
			// agent-group/agent-owner writability; group writability alone
			// (shared deploy groups, agent not a member) is tolerated.
			if info, serr := os.Stat(keyPath); serr == nil && info.IsDir() {
				ownerW := cfg.AgentUIDSet && ownerWritableBy(keyPath, cfg.AgentUID)
				groupW := cfg.AgentUIDSet && groupWritableByAgent(keyPath, cfg.AgentUID)
				if dirWritabilityRefused(info.Mode().Perm(), ownerW, groupW) {
					return false, "gate state directory is agent-writable (NB-E003): " + keyPath
				}
			} else {
				return false, "gate key file is group/world-writable (NB-E003): " + keyPath
			}
		}
		if cfg.AgentUIDSet && ownerWritableBy(keyPath, cfg.AgentUID) {
			return false, "gate key file is writable by the agent OS user (NB-E003): " + keyPath
		}
	}
	return true, ""
}

// ownerWritableBy reports whether path is owned by uid and owner-writable.
func ownerWritableBy(path string, uid int) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	statUID, _, ok := statUIDGID(info)
	if !ok {
		return false
	}
	if statUID == uid && info.Mode().Perm()&0o200 != 0 {
		return true
	}
	// A writable parent directory lets the owner replace the file outright.
	parent := path
	for {
		next := filepath.Dir(parent)
		if next == parent {
			break
		}
		parent = next
		pinfo, err := os.Stat(parent)
		if err != nil {
			continue
		}
		if puid, _, ok := statUIDGID(pinfo); ok && puid == uid && pinfo.Mode().Perm()&0o300 == 0o300 {
			return true
		}
		break
	}
	return false
}

// GenerateCoverageReport classifies every configured tool path. Grades are
// never inferred upward: G3/G4 require deployment evidence digests.
func GenerateCoverageReport(cfg MCPWrapperConfig, evidence CoverageEvidence) CoverageReport {
	owner := evidence.Owner
	if owner == "" {
		owner = "operator"
	}
	generatedAt := evidence.GeneratedAt
	if generatedAt == "" {
		generatedAt = time.Now().UTC().Format(timeLayout)
	}
	configOK, configReason := checkConfigIntegrity(cfg)
	alternate := map[string]bool{}
	for _, name := range evidence.AlternateCredentialNames {
		alternate[name] = true
	}
	report := CoverageReport{
		Grade: "G0", Scope: CoverageScopeStatement, GeneratedAt: generatedAt,
		EgressEvidenceDigest: evidence.EgressDigest, OSConfEvidenceDigest: evidence.OSConfDigest,
		AlternateFindings: evidence.AlternateFindings,
		Paths:             []PathCoverage{}, Uncovered: []UncoveredPath{}, Excluded: []ExcludedPath{},
	}
	worst := "G4"
	for _, tool := range cfg.Tools {
		if tool.Stage == StageRead && (tool.Effect == "" || tool.Effect == "read") {
			report.Excluded = append(report.Excluded, ExcludedPath{
				Harness: "mcp", Tool: tool.Name, System: tool.System, Reason: "non-consequential",
			})
			continue
		}
		custody := (tool.DownstreamURL != "" && tool.CredentialEnv != "") || tool.Connector != nil
		if tool.CredentialEnv != "" && !evidence.credentialResolved(tool.CredentialEnv) {
			custody = false
		}
		noAlternate := (tool.CredentialEnv == "" || !alternate[tool.CredentialEnv]) && len(evidence.AlternateFindings) == 0
		gateOnPath := tool.DownstreamURL != "" || tool.Connector != nil
		var missing []string
		if !custody {
			missing = append(missing, "custody")
		}
		if !noAlternate {
			missing = append(missing, "no_alternate_credential")
		}
		if !gateOnPath {
			missing = append(missing, "gate_on_path")
		}
		if !configOK {
			missing = append(missing, "config_integrity")
		}
		if len(missing) > 0 {
			reason := "missing predicates: " + strings.Join(missing, ",")
			if configReason != "" && !configOK {
				reason += "; " + configReason
			}
			shape := "child-forward"
			if tool.DownstreamURL != "" || tool.Connector != nil {
				shape = "executor"
			}
			report.Uncovered = append(report.Uncovered, UncoveredPath{
				Harness: "mcp", Tool: tool.Name, System: tool.System,
				Owner: owner, Reason: reason, Missing: missing, Shape: shape,
				Deviation: deviationForShape(shape),
			})
			continue
		}
		grade := "G2"
		if validEvidenceDigest(evidence.EgressDigest) {
			grade = "G3"
			if validEvidenceDigest(evidence.OSConfDigest) {
				grade = "G4"
			}
		}
		shape := "child-forward"
		if tool.DownstreamURL != "" || tool.Connector != nil {
			shape = "executor"
		}
		report.Paths = append(report.Paths, PathCoverage{
			Harness: "mcp", Tool: tool.Name, System: tool.System,
			Custody: custody, NoAlternate: noAlternate, GateOnPath: gateOnPath,
			ConfigPinned: configOK, Grade: grade, Shape: shape, Deviation: deviationForShape(shape),
		})
		if gradeRank(grade) < gradeRank(worst) {
			worst = grade
		}
	}
	if len(report.Uncovered) > 0 {
		report.Grade = "UNCOVERED"
	} else if len(report.Paths) > 0 {
		report.Grade = worst
	}
	switch report.Grade {
	case "G2":
		report.GradeBasis = "code-verified predicates (custody, no-alternate inspection input, gate-on-path, config integrity)"
	case "G3", "G4":
		report.GradeBasis = "code-verified predicates plus operator-supplied deployment evidence digests (format-verified and bound into evidence_digest; artifact content verification is deployment evidence, D-15)"
	case "UNCOVERED":
		report.GradeBasis = "one or more consequential paths failed the coverage predicate"
	default:
		report.GradeBasis = "no consequential covered paths"
	}
	report.EvidenceDigest = coverageEvidenceDigest(report)
	return report
}

var evidenceDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// validEvidenceDigest reports whether a G3/G4 evidence artifact digest is
// well-formed. Artifact content verification is deployment evidence
// (DEFERRED D-15); code verifies format and binds digests into the report
// evidence digest, never merely the operator's assertion of grade.
func validEvidenceDigest(digest string) bool {
	return evidenceDigestPattern.MatchString(digest)
}

// credentialResolved reports whether the evidence says this credential name
// resolves gate-side (doctor passes names present in the gate environment).
func (e CoverageEvidence) credentialResolved(name string) bool {
	// Strict: custody requires positive evidence the credential resolves
	// gate-side; an empty evidence list resolves nothing.
	for _, candidate := range e.ResolvedCredentialNames {
		if candidate == name {
			return true
		}
	}
	return false
}

func gradeRank(grade string) int {
	switch grade {
	case "G2":
		return 2
	case "G3":
		return 3
	case "G4":
		return 4
	}
	return 0
}

func coverageEvidenceDigest(report CoverageReport) string {
	clone := report
	clone.EvidenceDigest = ""
	data, err := CanonicalJSON(clone)
	if err != nil {
		return ""
	}
	return DigestSHA256(data)
}

// ScrubChildEnv removes configured credential names and credential-shaped
// variable names from a child environment (P8-R08). Values are never logged.
func ScrubChildEnv(env []string, secretNames []string) []string {
	remove := map[string]bool{}
	for _, name := range secretNames {
		remove[strings.ToUpper(name)] = true
	}
	out := []string{}
	for _, entry := range env {
		name, _, found := strings.Cut(entry, "=")
		if !found {
			out = append(out, entry)
			continue
		}
		if remove[strings.ToUpper(name)] || credentialShapedName(name) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func credentialShapedName(name string) bool {
	upper := strings.ToUpper(name)
	for _, suffix := range []string{"_SECRET", "_TOKEN", "_API_KEY", "_PRIVATE_KEY", "_PASSWORD", "_PASSWD", "_SECRET_KEY", "_CREDENTIAL", "_CREDENTIALS", "_CONNECTION_STRING"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	switch upper {
	case "SECRET", "TOKEN", "PASSWORD", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "DATABASE_URL", "REDIS_URL", "KUBECONFIG", "SSH_AUTH_SOCK":
		return true
	}
	return strings.Contains(upper, "CREDENTIAL") || strings.HasSuffix(upper, "_DATABASE_URL") ||
		strings.HasSuffix(upper, "_ACCESS_KEY_ID") || strings.Contains(upper, "APIKEY")
}

// InspectEnvironmentForSecrets returns which of the named credential
// variables are present in env. Values are never returned (P8-R03).
func InspectEnvironmentForSecrets(env []string, names []string) []string {
	present := map[string]bool{}
	for _, entry := range env {
		if name, _, found := strings.Cut(entry, "="); found {
			present[strings.ToUpper(name)] = true
		}
	}
	found := []string{}
	for _, name := range names {
		if present[strings.ToUpper(name)] {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	return found
}

// fileGroupOrWorldWritable reports whether a file's permission bits allow
// group or world writes (agent-writable surface, NB-E003).
func fileGroupOrWorldWritable(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return info.Mode().Perm()&0o022 != 0, nil
}

// checkHookBinaryPresent verifies a configured hook binary exists and is
// executable (NB-E005).
func checkHookBinaryPresent(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("NB-E005: hook binary %q is absent", path)
	}
	if info.IsDir() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("NB-E005: hook binary %q is not executable", path)
	}
	return nil
}

// irreversibleEffectClass reports whether an effect/stage is irreversible
// for shadow purposes (P8-R06): spend, delete, deploy, export, privilege.
func irreversibleEffectClass(effect, stage string) bool {
	switch strings.ToLower(strings.TrimSpace(effect)) {
	case "spend", "delete", "deploy", "export", "privilege":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(stage)) {
	case "spend", "delete", "deploy":
		return true
	}
	return false
}

// CoverageReportForWrapper generates the report over static config tools
// plus auto-registered snapshot tools (P8-R05: every configured tool).
func (w *MCPWrapper) CoverageReportForWrapper(evidence CoverageEvidence) CoverageReport {
	cfg := w.config
	seen := map[string]bool{}
	for _, tool := range cfg.Tools {
		seen[tool.Name] = true
	}
	for _, tool := range w.toolSnapshot() {
		if !seen[tool.Name] {
			cfg.Tools = append(cfg.Tools, tool)
			seen[tool.Name] = true
		}
	}
	return GenerateCoverageReport(cfg, evidence)
}

// InspectCredentialChecklist scans an agent environment and home directory
// for alternate credential material: credential-shaped env names that are
// not the gate's own configured credentials, and known credential files.
// File contents are never read; findings are names/paths only (P8-R10).
func InspectCredentialChecklist(env []string, homeDir string, configuredNames []string) []string {
	configured := map[string]bool{}
	for _, name := range configuredNames {
		configured[strings.ToUpper(name)] = true
	}
	findings := []string{}
	for _, entry := range env {
		name, _, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		upper := strings.ToUpper(name)
		if configured[upper] {
			continue
		}
		if credentialShapedName(name) {
			findings = append(findings, "env:"+name)
		}
	}
	for _, rel := range []string{".aws/credentials", ".config/gcloud/credentials.db", ".azure/accessTokens.json", ".kube/config", ".docker/config.json", ".git-credentials", ".netrc", ".ssh/id_rsa", ".ssh/id_ed25519"} {
		if homeDir == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(homeDir, rel)); err == nil {
			findings = append(findings, "file:"+rel)
		}
	}
	sort.Strings(findings)
	return findings
}

// EvidenceDigestForFile returns the SHA-256 digest of a deployment evidence
// artifact file (P8-R11: G3/G4 evidence is a real artifact, not a string).
func EvidenceDigestForFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return "sha256:" + DigestSHA256(data), nil
}

// sortedUniqueStrings returns a sorted deduplicated copy (digest-stable
// regardless of KeyPaths assembly order in loader vs compile stamp).
func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := append([]string{}, values...)
	sort.Strings(out)
	deduped := out[:1]
	for _, v := range out[1:] {
		if v != deduped[len(deduped)-1] {
			deduped = append(deduped, v)
		}
	}
	return deduped
}

// existingAncestor returns the nearest existing ancestor directory of path
// (or "" when none exists).
func existingAncestor(path string) string {
	for {
		parent := filepath.Dir(path)
		if parent == path {
			return ""
		}
		path = parent
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
}

// gateBinaryWritable reports whether the gate binary at path is
// world-writable or writable by the agent OS user (when AgentUID is set).
// Extracted for falsifier testing (the live test binary must not be
// chmodded). Single-UID dev deployments (agent == operator UID) will
// refuse: run the gate under a distinct OS user, as in production.
func gateBinaryWritable(path string, agentUIDSet bool, agentUID int) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if info.Mode().Perm()&0o002 != 0 {
		return true
	}
	if agentUIDSet && groupWritableByAgent(path, agentUID) {
		return true
	}
	return agentUIDSet && ownerWritableBy(path, agentUID)
}

// groupWritableByAgent reports whether path is group-writable and uid is a
// member of the owning group (primary or supplementary).
func groupWritableByAgent(path string, uid int) bool {
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm()&0o020 == 0 {
		return false
	}
	_, statGID, ok := statUIDGID(info)
	if !ok {
		return false
	}
	usr, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return false
	}
	gid := strconv.Itoa(statGID)
	if usr.Gid == gid {
		return true
	}
	groups, err := usr.GroupIds()
	if err != nil {
		return false
	}
	for _, g := range groups {
		if g == gid {
			return true
		}
	}
	return false
}

// ShadowTrialReport is the exported, persisted shadow-trial record set
// (P8 §P8.4: expired -> concluded, report written).
type ShadowTrialReport struct {
	GeneratedAt string        `json:"generated_at"`
	Trials      []ShadowTrial `json:"trials"`
	Digest      string        `json:"digest"`
}

// ExportShadowTrialReport renders the wrapper's trial history as a
// digest-bound JSON report (concluded/expired records included).
func (w *MCPWrapper) ExportShadowTrialReport() ([]byte, error) {
	report := ShadowTrialReport{
		GeneratedAt: time.Now().UTC().Format(timeLayout),
		Trials:      w.ShadowTrials(),
	}
	if report.Trials == nil {
		report.Trials = []ShadowTrial{}
	}
	data, err := CanonicalJSON(report)
	if err != nil {
		return nil, err
	}
	report.Digest = DigestSHA256(data)
	return CanonicalJSON(report)
}

// WriteShadowTrialReport persists the exported trial report to path
// (creating parent directories), returning the report digest.
func (w *MCPWrapper) WriteShadowTrialReport(path string) (string, error) {
	return writeShadowReportTo(path, w.ShadowTrials())
}

func writeShadowReportTo(path string, trials []ShadowTrial) (string, error) {
	report := ShadowTrialReport{GeneratedAt: time.Now().UTC().Format(timeLayout), Trials: trials}
	if report.Trials == nil {
		report.Trials = []ShadowTrial{}
	}
	data, err := CanonicalJSON(report)
	if err != nil {
		return "", err
	}
	report.Digest = DigestSHA256(data)
	data, err = CanonicalJSON(report)
	if err != nil {
		return "", err
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return "", err
		}
	}
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", err
	}
	tmpPath := fmt.Sprintf("%s.tmp-%d-%x", path, os.Getpid(), randBytes)
	tmpFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}
	if _, err := tmpFile.Write(append(data, '\n')); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmpFile.Sync(); err != nil {
		tmpFile.Close()
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	if dirHandle, err := os.Open(filepath.Dir(path)); err != nil {
		return "", err
	} else if err := dirHandle.Sync(); err != nil {
		dirHandle.Close()
		return "", err
	} else {
		dirHandle.Close()
	}
	return report.Digest, nil
}

// EgressEvidence is the G3 evidence artifact shape (docs/reference/coverage-evidence.md).
type EgressEvidence struct {
	Kind                   string   `json:"kind"`
	BrokerOnly             bool     `json:"broker_only"`
	AllowsDirectDownstream bool     `json:"allows_direct_downstream"`
	DirectPaths            []string `json:"direct_paths,omitempty"`
}

// ValidateEgressEvidenceContent semantically validates a G3 evidence
// artifact: it must declare broker-only reachability with no direct
// downstream path. Digest-only claims are rejected here.
func ValidateEgressEvidenceContent(content []byte) error {
	var ev EgressEvidence
	if err := DecodeJSONInto(content, &ev); err != nil {
		return fmt.Errorf("egress evidence is not valid JSON: %w", err)
	}
	if ev.Kind != "egress-allowlist" {
		return fmt.Errorf("egress evidence kind = %q, want egress-allowlist", ev.Kind)
	}
	if !ev.BrokerOnly {
		return errors.New("egress evidence does not declare broker_only reachability")
	}
	if ev.AllowsDirectDownstream || len(ev.DirectPaths) > 0 {
		return errors.New("egress evidence permits a direct downstream path (G3 requires broker-only routing)")
	}
	return nil
}

// OSConfEvidence is the G4 evidence artifact shape.
type OSConfEvidence struct {
	Kind              string `json:"kind"`
	SeparateUser      bool   `json:"separate_user"`
	NetworkRestricted bool   `json:"network_restricted"`
}

// ValidateOSConfEvidenceContent semantically validates a G4 evidence
// artifact: separate OS user and restricted network must both hold.
func ValidateOSConfEvidenceContent(content []byte) error {
	var ev OSConfEvidence
	if err := DecodeJSONInto(content, &ev); err != nil {
		return fmt.Errorf("os confinement evidence is not valid JSON: %w", err)
	}
	if ev.Kind != "os-confinement" {
		return fmt.Errorf("os confinement evidence kind = %q, want os-confinement", ev.Kind)
	}
	if !ev.SeparateUser {
		return errors.New("os confinement evidence does not declare a separate OS user")
	}
	if !ev.NetworkRestricted {
		return errors.New("os confinement evidence does not declare restricted network access")
	}
	return nil
}

// dirWritabilityRefused is the pure directory-writability predicate:
// world-writable, agent-owner-writable, or agent-group-writable dirs are
// refused. Extracted for branch-level falsifier tests.
func dirWritabilityRefused(perm os.FileMode, ownerWritable, groupWritable bool) bool {
	return perm&0o002 != 0 || ownerWritable || groupWritable
}

// RedactSecrets replaces every occurrence of each secret (len >= 4; shorter
// strings are not credential material and redacting them would mangle
// legitimate text) with [REDACTED] (P9-R09).
func RedactSecrets(text string, secrets ...string) string {
	out := text
	for _, secret := range secrets {
		if len(secret) >= 4 {
			out = strings.ReplaceAll(out, secret, "[REDACTED]")
		}
	}
	return out
}

// deviationForShape reports executor-preference deviations (P9-R11): a
// child-forward path deviates from the preferred executor shape.
func deviationForShape(shape string) string {
	if shape == "child-forward" {
		return "executor-preferred shape unavailable (child-forward)"
	}
	return ""
}
