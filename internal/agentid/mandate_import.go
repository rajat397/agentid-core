package agentid

import (
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The legacy three-artifact configuration is one deployment directory. The
// paths inside mcp.json are ignored on purpose: a copied deployment imports the
// same way as the original, and the import never follows a path out of the
// directory it was pointed at.
const (
	legacyMCPFile         = "mcp.json"
	legacyProfileFile     = "profile.json"
	legacyDelegationsFile = "delegations.jsonl"
)

// importedApproverRole is the placeholder role of an approval rule imported
// from a legacy amount predicate: the legacy artifact records a threshold but
// never a role, and an approval rule needs one. It is policy (a role), not a
// trust anchor, and the report says it must be reviewed before enforcing.
const importedApproverRole = "imported-cosigner"

// LegacyImportOptions controls how a legacy deployment is imported.
type LegacyImportOptions struct {
	// TrustBaseline is the operator's configured trust. It is the only source
	// of the imported mandate's approver_registry, principal.issuer and
	// trust_source; without it the import is a non-installable draft.
	TrustBaseline *TrustBaseline
}

// LegacyImportReport is the explicit mapping record: what went where, what has
// no mandate equivalent, and what an operator must review.
type LegacyImportReport struct {
	Mapped     []string
	Unmappable []string
	Warnings   []string
}

// LegacyImport is one synthesised v1 mandate, the tools registry it was
// generated with, and the mapping report.
type LegacyImport struct {
	Mandate *Mandate
	Tools   []ToolMapping
	Report  LegacyImportReport
}

// ImportLegacyDeployment reads the legacy three-artifact configuration from dir
// (mcp.json with tool mappings, profile.json, delegations.jsonl) and
// synthesises an agentid-mandate/v1 with provenance imported (P1-R14). The
// mapping is conservative: authority the mandate cannot express refuses the
// import instead of being dropped, and trust comes only from the operator
// baseline.
func ImportLegacyDeployment(dir string, opts LegacyImportOptions) (*LegacyImport, error) {
	mcpData, err := os.ReadFile(filepath.Join(dir, legacyMCPFile))
	if err != nil {
		return nil, fmt.Errorf("mandate import: %w", err)
	}
	var cfg MCPConfigFile
	if err := DecodeJSONInto(mcpData, &cfg); err != nil {
		return nil, fmt.Errorf("mandate import: %s: %w", legacyMCPFile, err)
	}
	tools, err := canonicalTools(append([]ToolMapping(nil), cfg.Tools...))
	if err != nil {
		return nil, fmt.Errorf("mandate import: %w", err)
	}
	for _, tool := range tools {
		if tool.Name == "" || tool.Action == "" || tool.System == "" {
			return nil, fmt.Errorf("mandate import: tool %q needs a name, action and system", tool.Name)
		}
	}
	profileData, err := os.ReadFile(filepath.Join(dir, legacyProfileFile))
	if err != nil {
		return nil, fmt.Errorf("mandate import: %w", err)
	}
	profileValue, err := DecodeJSON(profileData)
	if err != nil {
		return nil, fmt.Errorf("mandate import: %s: %w", legacyProfileFile, err)
	}
	profile, err := ProfileFromMap(AsMap(profileValue))
	if err != nil {
		return nil, fmt.Errorf("mandate import: %s: %w", legacyProfileFile, err)
	}
	leaf, err := readLegacyLeaf(filepath.Join(dir, legacyDelegationsFile))
	if err != nil {
		return nil, err
	}
	return importLegacyParts(cfg, tools, profile, leaf, opts)
}

// readLegacyLeaf returns the last delegation of the chain: its constraints are
// the effective authority (each hop was attenuated when it was created).
func readLegacyLeaf(path string) (Delegation, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Delegation{}, fmt.Errorf("mandate import: %w", err)
	}
	var leaf Delegation
	found := false
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		value, err := DecodeJSON([]byte(line))
		if err != nil {
			return Delegation{}, fmt.Errorf("mandate import: %s line %d: %w", legacyDelegationsFile, i+1, err)
		}
		delegation, err := DelegationFromMap(AsMap(value))
		if err != nil {
			return Delegation{}, fmt.Errorf("mandate import: %s line %d: %w", legacyDelegationsFile, i+1, err)
		}
		leaf = delegation
		found = true
	}
	if !found {
		return Delegation{}, fmt.Errorf("mandate import: %s carries no delegation", legacyDelegationsFile)
	}
	return leaf, nil
}

func importLegacyParts(cfg MCPConfigFile, tools []ToolMapping, profile Profile, leaf Delegation, opts LegacyImportOptions) (*LegacyImport, error) {
	report := LegacyImportReport{}
	constraints := leaf.Constraints

	// 1. Refuse legacy authority the mandate cannot express. Dropping a
	// restriction is a widening, so an unexpressible one is an error, never a
	// warning.
	if value, ok := constraints["aud"]; ok && value != nil {
		return nil, fmt.Errorf("mandate import: legacy constraint aud=%v pins the action audience and has no mandate equivalent; refusing to drop it", value)
	}
	for _, key := range sortedKeys(constraints) {
		switch key {
		case "permissions", "stage", "max_amount", "budget", "requires_human_approval_above", "predicates":
		default:
			return nil, fmt.Errorf("mandate import: legacy constraint %q is not understood; refusing to drop it", key)
		}
	}
	if leaf.Draft {
		return nil, errors.New("mandate import: the leaf delegation is a draft, not authority")
	}
	if leaf.StatusList != nil {
		return nil, errors.New("mandate import: the leaf delegation carries a revocation status list and the mandate has no revocation field; refusing to drop it")
	}
	agentID := stringField(leaf.Actor, "id")
	if agentID == "" {
		return nil, errors.New("mandate import: the leaf delegation has no actor id")
	}
	subject := principalSubject(leaf.Subject)
	if subject == "" {
		return nil, errors.New("mandate import: the leaf delegation subject is empty")
	}
	if leaf.ExpiresAt == "" {
		return nil, errors.New("mandate import: the leaf delegation has no expires_at")
	}
	permissions, atoms, err := Normalize(constraints)
	if err != nil {
		return nil, fmt.Errorf("mandate import: malformed legacy constraints: %w", err)
	}
	report.Mapped = append(report.Mapped,
		"delegations.jsonl#leaf.subject -> principal.subject",
		"delegations.jsonl#leaf.actor.id -> agent_id",
		"delegations.jsonl#leaf.expires_at -> expires_at",
	)

	// 2. The stage ceiling: the legacy delegation stage, the profile allowlist
	// and the tools' own stages all bound which tools may be granted.
	stageLimit := stageRank[StageSideEffect]
	ceilingSource := "tool stages"
	if leafStage := stringField(constraints, "stage"); leafStage != "" {
		rank, ok := stageRank[leafStage]
		if !ok {
			return nil, fmt.Errorf("mandate import: unknown legacy stage %q", leafStage)
		}
		if rank < stageLimit {
			stageLimit = rank
			ceilingSource = "delegation stage"
		}
		report.Mapped = append(report.Mapped,
			fmt.Sprintf("delegations.jsonl#leaf.constraints.stage=%s -> stage_ceiling", leafStage))
	}
	if len(profile.StageAllowlist) > 0 {
		allowed := -1
		for _, stage := range profile.StageAllowlist {
			if rank, ok := stageRank[stage]; ok && rank > allowed {
				allowed = rank
			}
		}
		if allowed >= 0 && allowed < stageLimit {
			stageLimit = allowed
			ceilingSource = "profile stage_allowlist"
		}
	}

	// 3. Grants: one exact tuple per (delegation permission pair, tool effect).
	toolsByPair := map[Permission][]ToolMapping{}
	for _, tool := range tools {
		pair := Permission{Action: tool.Action, System: tool.System}
		toolsByPair[pair] = append(toolsByPair[pair], tool)
	}
	var grants []Grant
	seenGrant := map[Grant]bool{}
	grantedTool := map[string]bool{}
	for _, permission := range permissions {
		matched := toolsByPair[permission]
		if len(matched) == 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"legacy permission %s on %s matches no tool; not imported", permission.Action, permission.System))
			continue
		}
		for _, tool := range matched {
			rank, known := stageRank[tool.Stage]
			if !known || rank > stageLimit {
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"tool %q stage %q exceeds the %s ceiling; no grant", tool.Name, tool.Stage, ceilingSource))
				continue
			}
			effect, ok := legacyGrantEffect(tool)
			if !ok {
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"tool %q has no known effect class; no grant (classify the effect and re-import)", tool.Name))
				continue
			}
			grant := Grant{Effect: effect, Action: tool.Action, System: tool.System}
			if !seenGrant[grant] {
				seenGrant[grant] = true
				grants = append(grants, grant)
			}
			grantedTool[tool.Name] = true
		}
	}
	if len(grants) == 0 {
		return nil, errors.New("mandate import: the legacy deployment yields no grantable permission")
	}
	sort.Slice(grants, func(i, j int) bool {
		if grants[i].Action != grants[j].Action {
			return grants[i].Action < grants[j].Action
		}
		if grants[i].System != grants[j].System {
			return grants[i].System < grants[j].System
		}
		return grants[i].Effect < grants[j].Effect
	})
	report.Mapped = append(report.Mapped, fmt.Sprintf(
		"delegations.jsonl#leaf.constraints.permissions -> allow.permissions (%d grants)", len(grants)))

	// 4. Caps and approval rules from the amount predicates.
	caps := MandateCaps{}
	capByKey := map[string]Cap{}
	var capKeys []string
	var approvals []MandateApproval
	seenApproval := map[string]bool{}
	maxValue, maxCurrency := "", ""
	setMax := func(value, currency string) {
		if value == "" {
			return
		}
		if maxValue == "" {
			maxValue, maxCurrency = value, currency
			return
		}
		if decimalLess(value, maxValue) {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"multiple per-call max amounts; keeping the tighter %s (dropped %s)", value, maxValue))
			maxValue, maxCurrency = value, currency
			return
		}
		if decimalLess(maxValue, value) {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"multiple per-call max amounts; keeping the tighter %s (dropped %s)", maxValue, value))
		}
	}
	addCap := func(key, value string) error {
		entry, err := legacyCapEntry(key, value)
		if err != nil {
			return err
		}
		if prev, ok := capByKey[key]; ok {
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"two sum caps share key %q; keeping the tighter amount", key))
			if entry.Amount < prev.Amount {
				capByKey[key] = entry
			}
			return nil
		}
		capByKey[key] = entry
		capKeys = append(capKeys, key)
		return nil
	}
	addApproval := func(system, value string) {
		if value == "" {
			return
		}
		key := system + "|" + value
		if seenApproval[key] {
			return
		}
		seenApproval[key] = true
		rule := MandateApproval{
			ApproverRole: importedApproverRole,
			AmountAbove:  &MandateAmount{Value: value},
		}
		if system != "" {
			rule.System = system
		}
		approvals = append(approvals, rule)
	}
	maxAmountRaw := AsMap(constraints["max_amount"])
	for _, atom := range atoms {
		switch atom.Legacy {
		case "max_amount":
			setMax(atom.Value, stringField(maxAmountRaw, "currency"))
			report.Mapped = append(report.Mapped,
				"delegations.jsonl#leaf.constraints.max_amount -> allow.caps.max_amount")
		case "budget":
			key := atom.Key
			if key == "" {
				key = "budget"
			}
			if err := addCap(key, atom.Max); err != nil {
				return nil, fmt.Errorf("mandate import: %w", err)
			}
			report.Mapped = append(report.Mapped,
				fmt.Sprintf("delegations.jsonl#leaf.constraints.budget -> allow.caps[%s]", key))
		case "requires_human_approval_above":
			addApproval("", atom.Value)
			report.Mapped = append(report.Mapped,
				"delegations.jsonl#leaf.constraints.requires_human_approval_above -> require_approval")
		default:
			switch atom.Type {
			case "max":
				if atom.Path != "/attributes/amount" {
					return nil, fmt.Errorf("mandate import: legacy max predicate on %s has no mandate equivalent; refusing to drop it", atom.Path)
				}
				setMax(atom.Value, "")
				report.Mapped = append(report.Mapped,
					"delegations.jsonl#leaf.constraints.predicates(max) -> allow.caps.max_amount")
			case "sum_max":
				key := atom.Key
				if key == "" {
					key = "budget"
				}
				if err := addCap(key, atom.Max); err != nil {
					return nil, fmt.Errorf("mandate import: %w", err)
				}
				report.Mapped = append(report.Mapped,
					fmt.Sprintf("delegations.jsonl#leaf.constraints.predicates(sum_max) -> allow.caps[%s]", key))
			case "cosign_above":
				if atom.Path != "/attributes/amount" {
					return nil, fmt.Errorf("mandate import: legacy cosign_above predicate on %s has no mandate equivalent; refusing to drop it", atom.Path)
				}
				systems := grantedSystemsForActions(tools, grantedTool, atom.Actions)
				if len(atom.Actions) > 0 && len(systems) == 0 {
					report.Warnings = append(report.Warnings, fmt.Sprintf(
						"cosign_above %s is scoped to actions with no granted tool; not imported", atom.Value))
					continue
				}
				if len(systems) == 0 {
					addApproval("", atom.Value)
				} else {
					for _, system := range systems {
						addApproval(system, atom.Value)
					}
				}
				report.Mapped = append(report.Mapped,
					"delegations.jsonl#leaf.constraints.predicates(cosign_above) -> require_approval")
			default:
				return nil, fmt.Errorf("mandate import: legacy predicate %q on %s has no mandate equivalent; refusing to drop it", atom.Type, atom.Path)
			}
		}
	}
	sort.Strings(capKeys)
	for _, key := range capKeys {
		caps.List = append(caps.List, capByKey[key])
	}
	if maxValue != "" {
		caps.MaxAmount = &MandateAmount{Value: maxValue, Currency: maxCurrency}
	}
	if err := ensureCapTools(&caps, tools, grantedTool, &report); err != nil {
		return nil, err
	}
	if len(approvals) > 0 {
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"imported approval rules carry the placeholder role %q (the legacy source records no role) and dual=false; review them before enforcing", importedApproverRole))
	}

	// 5. Stage ceiling of the granted tools (the lowest ceiling that covers
	// them; the v1 enum has no write, so write records side_effect).
	highest := -1
	for _, tool := range tools {
		if !grantedTool[tool.Name] {
			continue
		}
		if rank, ok := stageRank[tool.Stage]; ok && rank > highest {
			highest = rank
		}
	}
	if highest < 0 {
		highest = 0
	}
	stageCeiling := map[int]string{0: "plan", 1: "read", 2: "side_effect", 3: "side_effect"}[highest]
	if highest == stageRank[StageWrite] {
		report.Warnings = append(report.Warnings,
			"the highest granted tool stage is write; the mandate stage_ceiling enum has no write, so it is recorded as side_effect")
	}
	if highest < stageRank[StageSideEffect] {
		report.Warnings = append(report.Warnings,
			"stage_ceiling is carried in the mandate but the compiler does not project it into the delegation yet")
	}

	// 6. The mandate. Everything not recorded in the legacy source is an
	// explicit default, listed in the report.
	idMaterial, err := CanonicalJSON(map[string]any{
		"agent_id": agentID, "subject": subject, "expires_at": leaf.ExpiresAt,
	})
	if err != nil {
		return nil, err
	}
	mandate := &Mandate{
		SchemaVersion: mandateSchemaV1,
		ID:            "mnd_import_" + DigestSHA256(idMaterial)[:16],
		Version:       1,
		Principal: PrincipalRef{
			Kind:    mandatePrincipalKind(stringField(leaf.Subject, "type"), &report),
			Subject: subject,
		},
		AgentID:           agentID,
		Environment:       legacyEnvironment(cfg.Fleet, &report),
		Purpose:           "imported legacy deployment for agent " + agentID,
		Allow:             MandateAllow{Permissions: grants, Caps: caps},
		Deny:              DenyList{},
		RequireApproval:   append([]MandateApproval{}, approvals...),
		StageCeiling:      stageCeiling,
		DataClasses:       []string{},
		SessionScope:      "per_call",
		ExpiresAt:         leaf.ExpiresAt,
		RecertifyEvery:    "720h",
		EvidenceRetention: "8760h",
		Provenance:        MandateProvenanceImported,
	}
	report.Warnings = append(report.Warnings,
		"session_scope is not recorded in the legacy source; defaulted to per_call",
		"recertify_every is not recorded in the legacy source; defaulted to 720h",
		"evidence_retention is not recorded in the legacy source; defaulted to 8760h",
	)

	// 7. Trust comes only from the operator baseline (P1-R10/P1-R01).
	if baseline := opts.TrustBaseline; baseline != nil {
		if baseline.ApproverRegistryID == "" || baseline.ApproverRegistryVersion == 0 ||
			baseline.ApproverRegistryDigest == "" || baseline.PrincipalIssuer == "" {
			return nil, errors.New("mandate import: a trust baseline needs approver_registry_id, approver_registry_version, approver_registry_digest and principal_issuer")
		}
		mandate.Principal.Issuer = baseline.PrincipalIssuer
		mandate.ApproverRegistry = &RegistryRef{
			ID: baseline.ApproverRegistryID, Version: baseline.ApproverRegistryVersion,
			Digest: baseline.ApproverRegistryDigest,
		}
		mandate.TrustSource = MandateTrustInherited
		report.Mapped = append(report.Mapped,
			"trust baseline -> principal.issuer, approver_registry, trust_source=inherited")
	} else {
		report.Warnings = append(report.Warnings,
			"no operator trust baseline: the import is a non-installable draft (compile --draft only)")
	}

	report.Unmappable = append(report.Unmappable,
		"mcp.json wrapper settings (mode, keys, sinks, approval, broker, ...) are deployment configuration, not mandate policy; not imported",
		"data_classes: not recorded in the legacy source; empty",
	)
	reportProfileGaps(profile, &report)
	reportToolGaps(tools, &report)

	if err := validateMandate(mandate); err != nil {
		return nil, fmt.Errorf("mandate import: the imported mandate is not policy-valid: %w", err)
	}
	return &LegacyImport{Mandate: mandate, Tools: tools, Report: report}, nil
}

// legacyGrantEffect derives the mandate effect of one tool. A declared known
// effect is exact. Without one the stage is the only signal: plan/read map to
// read and write to write. A side effect (or an unknown stage) with no declared
// effect contributes nothing - an unknown effect class must never become
// authority (P1-R03/P1-P) - and the caller reports it.
func legacyGrantEffect(tool ToolMapping) (string, bool) {
	if tool.Effect != "" {
		return tool.Effect, mandateEffects[tool.Effect]
	}
	switch tool.Stage {
	case StagePlan, StageRead:
		return "read", true
	case StageWrite:
		return "write", true
	}
	return "", false
}

// grantedSystemsForActions lists the systems of the granted tools that carry
// one of the predicate's actions (empty actions = no scope).
func grantedSystemsForActions(tools []ToolMapping, granted map[string]bool, actions []string) []string {
	if len(actions) == 0 {
		return nil
	}
	wanted := map[string]bool{}
	for _, action := range actions {
		wanted[action] = true
	}
	seen := map[string]bool{}
	var systems []string
	for _, tool := range tools {
		if granted[tool.Name] && wanted[tool.Action] && !seen[tool.System] {
			seen[tool.System] = true
			systems = append(systems, tool.System)
		}
	}
	sort.Strings(systems)
	return systems
}

// ensureCapTools makes every list cap compile. mandateConstraints emits a cap
// predicate only for amount-bearing granted tools whose budget_key is the cap
// key, so a cap with no such tool would silently vanish from the compiled
// policy (a widening). A tool with no budget key takes the cap key instead.
func ensureCapTools(caps *MandateCaps, tools []ToolMapping, granted map[string]bool, report *LegacyImportReport) error {
	for _, cap := range caps.List {
		covered := false
		for _, tool := range tools {
			if granted[tool.Name] && hasAmountArg(tool) && tool.BudgetKey == cap.Key {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		assigned := false
		for i := range tools {
			if !granted[tools[i].Name] || !hasAmountArg(tools[i]) || tools[i].BudgetKey != "" {
				continue
			}
			tools[i].BudgetKey = cap.Key
			assigned = true
			report.Warnings = append(report.Warnings, fmt.Sprintf(
				"tool %q had no budget_key; set it to %q so cap %q compiles", tools[i].Name, cap.Key, cap.Key))
		}
		if !assigned {
			return fmt.Errorf("mandate import: cap %q matches no amount-bearing granted tool and no tool can take the key; the cap would silently vanish", cap.Key)
		}
	}
	return nil
}

func hasAmountArg(tool ToolMapping) bool {
	for _, arg := range tool.AllowedArgs {
		if arg == "amount" {
			return true
		}
	}
	return false
}

// legacyCapEntry converts a legacy decimal amount into a v1 cap. The legacy
// predicate carries no currency, so the unit is the 2-decimal label USD: it
// only selects the minor-unit scale, and the compiled predicate compares the
// same decimal it came from. A value that is not exactly representable at that
// scale is refused rather than rounded (rounding up would widen the cap).
func legacyCapEntry(key, value string) (Cap, error) {
	if err := validateNumberBound(value); err != nil {
		return Cap{}, fmt.Errorf("cap %q value %q is not a decimal", key, value)
	}
	amount, ok := new(big.Rat).SetString(value)
	if !ok {
		return Cap{}, fmt.Errorf("cap %q value %q is not a decimal", key, value)
	}
	scaled := new(big.Rat).Mul(amount, big.NewRat(100, 1))
	if !scaled.IsInt() {
		return Cap{}, fmt.Errorf("cap %q value %q is not exactly representable in 2-decimal minor units", key, value)
	}
	minor := scaled.Num().Int64()
	if minor < 0 {
		return Cap{}, fmt.Errorf("cap %q value %q is negative", key, value)
	}
	return Cap{Key: key, Amount: minor, Unit: "USD"}, nil
}

func decimalLess(a, b string) bool {
	if validateNumberBound(a) != nil || validateNumberBound(b) != nil {
		return a < b
	}
	left, okLeft := new(big.Rat).SetString(a)
	right, okRight := new(big.Rat).SetString(b)
	if !okLeft || !okRight {
		return a < b
	}
	return left.Cmp(right) < 0
}

// mandatePrincipalKind maps the legacy subject type onto the PrincipalRef enum.
// The kind shapes identity, not authority; an unrecognised type is reported and
// recorded as human rather than dropping the principal.
func mandatePrincipalKind(legacyType string, report *LegacyImportReport) string {
	switch strings.ToLower(legacyType) {
	case "human", "user", "person":
		return "human"
	case "org", "organization", "company":
		return "org"
	case "":
		report.Warnings = append(report.Warnings,
			"the legacy subject has no type; principal kind defaulted to human")
		return "human"
	default:
		report.Warnings = append(report.Warnings, fmt.Sprintf(
			"legacy subject type %q has no mandate equivalent; principal kind defaulted to human", legacyType))
		return "human"
	}
}

// legacyEnvironment maps the wrapper fleet onto the mandate environment. An
// unset fleet is "unspecified", never "production": production is exact-match
// and must never be claimed by an import.
func legacyEnvironment(fleet string, report *LegacyImportReport) string {
	if fleet != "" {
		report.Mapped = append(report.Mapped, fmt.Sprintf("mcp.json#fleet=%s -> environment", fleet))
		return fleet
	}
	report.Warnings = append(report.Warnings,
		"mcp.json has no fleet; environment recorded as unspecified (never production)")
	return "unspecified"
}

// reportProfileGaps lists every profile option that has no mandate field. The
// compiled bundle carries the stock profile, so each one is a real gap an
// operator must re-establish elsewhere.
func reportProfileGaps(profile Profile, report *LegacyImportReport) {
	options := []struct {
		name  string
		set   bool
		value any
	}{
		{"iss", profile.Iss != "", profile.Iss},
		{"max_clock_skew", profile.MaxClockSkew != 0, profile.MaxClockSkew},
		{"max_pop_window", profile.MaxPopWindow != 0, profile.MaxPopWindow},
		{"max_token_lifetime", profile.MaxTokenLifetime != 0, profile.MaxTokenLifetime},
		{"max_status_age", profile.MaxStatusAge != 0, profile.MaxStatusAge},
		{"max_chain_length", profile.MaxChainLength != 0, profile.MaxChainLength},
		{"predicates", len(profile.Predicates) > 0, profile.Predicates},
		{"signature_algs", len(profile.SignatureAlgs) > 0, profile.SignatureAlgs},
		{"pq_sign", profile.PQSign, profile.PQSign},
		{"require_trusted_provenance", profile.RequireTrustedProvenance, profile.RequireTrustedProvenance},
		{"require_signed_approvals", profile.RequireSignedApprovals, profile.RequireSignedApprovals},
		{"require_approval_for_side_effect", profile.RequireApprovalForSideEffect, profile.RequireApprovalForSideEffect},
		{"allow_unapproved_side_effect", profile.AllowUnapprovedSideEffect, profile.AllowUnapprovedSideEffect},
		{"stage_allowlist", len(profile.StageAllowlist) > 0, profile.StageAllowlist},
		{"combining", profile.Combining != "", profile.Combining},
		{"type_profile", len(profile.TypeProfile) > 0, "set"},
		{"status_values", len(profile.StatusValues) > 0, "set"},
	}
	for _, option := range options {
		if !option.set {
			continue
		}
		report.Unmappable = append(report.Unmappable, fmt.Sprintf(
			"profile.%s=%v: no mandate equivalent (the compiled bundle carries the stock profile)",
			option.name, option.value))
	}
}

// reportToolGaps lists the tool mapping fields the mandate does not represent.
// They are not lost: they stay in the generated tools registry.
func reportToolGaps(tools []ToolMapping, report *LegacyImportReport) {
	for _, tool := range tools {
		var kept []string
		if tool.DownstreamURL != "" {
			kept = append(kept, "downstream_url")
		}
		if tool.DownstreamMethod != "" {
			kept = append(kept, "downstream_method")
		}
		if tool.CredentialEnv != "" {
			kept = append(kept, "credential_env")
		}
		if tool.ResourceType != "" {
			kept = append(kept, "resource_type")
		}
		if tool.ResourceIDField != "" {
			kept = append(kept, "resource_id_field")
		}
		if len(tool.AllowedArgs) > 0 {
			kept = append(kept, "allowed_args")
		}
		if tool.Provenance != "" {
			kept = append(kept, "provenance")
		}
		if tool.SensitivityTier != "" {
			kept = append(kept, "sensitivity_tier")
		}
		if tool.SessionScoped {
			kept = append(kept, "session_scoped")
		}
		if tool.ToolSchema != nil {
			kept = append(kept, "tool_schema")
		}
		if len(kept) > 0 {
			report.Unmappable = append(report.Unmappable, fmt.Sprintf(
				"tools[%s]: %s have no mandate field; kept in the generated tools.json",
				tool.Name, strings.Join(kept, ", ")))
		}
	}
}
