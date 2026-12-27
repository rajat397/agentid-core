package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MandatePack is the single distribution unit (design
// target-completion-design.md §4.1): one signed artifact carrying the
// mandate, tool registry, validation profile and per-harness projections.
// Its digest is stamped into the applied harness descriptor and the
// PACK-DIGEST file; compile --pack-digest stamps it into mcp.json and
// receipts carry it (R4 slice b).
type MandatePack struct {
	SchemaVersion int                       `json:"schema_version"`
	Mandate       map[string]any            `json:"mandate"`
	Tools         []ToolMapping             `json:"tools"`
	Profile       map[string]any            `json:"profile"`
	Projections   map[string]PackProjection `json:"projections,omitempty"`
	// ProvenanceIndex is the mandate's authority lineage (artifact JSON
	// pointer -> mandate JSON pointer, P1-R04). A projection must carry it.
	ProvenanceIndex ProvenanceIndex `json:"provenance_index,omitempty"`
	Signature       *Signature      `json:"signature,omitempty"`
}

// PackProjection is one harness view of the pack. A projection may only
// narrow the pack (subset systems/actions/args); widening is a compile
// error, never a silent deployment difference.
type PackProjection struct {
	Entry            string              `json:"entry"` // hook | wrap | mcp-serve | hook-serve
	Addr             string              `json:"addr,omitempty"`
	SettingsFragment map[string]any      `json:"settings_fragment,omitempty"`
	Systems          []string            `json:"systems,omitempty"`
	Effects          []string            `json:"effects,omitempty"`
	ToolActions      []string            `json:"tool_actions,omitempty"`
	AllowedArgs      map[string][]string `json:"allowed_args,omitempty"`
	// CeilingStage caps every projected tool's stage; a tool above it is a
	// build error (the harness could not fully enforce the pack).
	CeilingStage string `json:"ceiling_stage,omitempty"`
	// MandateVersion and MandateDigest name the mandate this projection was
	// compiled from; ProvenanceIndex is that mandate's authority lineage
	// (P1-R09). The gate refuses a projection below its floor (P1-K rule) or
	// carrying a different mandate than the pack.
	MandateVersion  int             `json:"mandate_version,omitempty"`
	MandateDigest   string          `json:"mandate_digest,omitempty"`
	ProvenanceIndex ProvenanceIndex `json:"provenance_index,omitempty"`
}

var packEntries = map[string]bool{"hook": true, "wrap": true, "mcp-serve": true, "hook-serve": true}

// BuildMandatePack reads a mandate (JSON or YAML subset), tools registry,
// optional profile and optional projections file into a validated pack.
func BuildMandatePack(mandatePath, toolsPath, profilePath, projectionsPath string) (MandatePack, error) {
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		return MandatePack{}, err
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		return MandatePack{}, err
	}
	canonicalMandate, err := canonicalMandateMap(&mandate)
	if err != nil {
		return MandatePack{}, err
	}
	pack := MandatePack{SchemaVersion: 1, Mandate: canonicalMandate}
	if toolsPath != "" {
		toolsData, err := os.ReadFile(toolsPath)
		if err != nil {
			return MandatePack{}, err
		}
		if err := DecodeJSONInto(toolsData, &pack.Tools); err != nil {
			return MandatePack{}, fmt.Errorf("pack tools: %w", err)
		}
	}
	if profilePath != "" {
		profileData, err := os.ReadFile(profilePath)
		if err != nil {
			return MandatePack{}, err
		}
		value, err := DecodeJSON(profileData)
		if err != nil {
			return MandatePack{}, fmt.Errorf("pack profile: %w", err)
		}
		pack.Profile = AsMap(value)
	} else {
		pack.Profile = ExampleProfile().document()
	}
	if projectionsPath != "" {
		projectionsData, err := os.ReadFile(projectionsPath)
		if err != nil {
			return MandatePack{}, err
		}
		if err := DecodeJSONInto(projectionsData, &pack.Projections); err != nil {
			return MandatePack{}, fmt.Errorf("pack projections: %w", err)
		}
	}
	_, _, lineage, err := pack.mandateLineage()
	if err != nil {
		return MandatePack{}, err
	}
	pack.ProvenanceIndex = lineage
	if err := pack.Validate(); err != nil {
		return MandatePack{}, err
	}
	return pack, nil
}

// unsigned is the signed payload, normalized through JSON (json.Number)
// so in-memory and reloaded forms sign identically.
func (p MandatePack) unsigned() map[string]any {
	out := map[string]any{
		"schema_version": p.SchemaVersion,
		"mandate":        p.Mandate,
		"tools":          p.Tools,
		"profile":        p.Profile,
	}
	if len(p.Projections) > 0 {
		out["projections"] = p.Projections
	}
	if len(p.ProvenanceIndex) > 0 {
		out["provenance_index"] = p.ProvenanceIndex
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return out
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		return out
	}
	return AsMap(value)
}

// Digest is the content address of the unsigned pack.
func (p MandatePack) Digest() (string, error) {
	data, err := CanonicalJSON(p.unsigned())
	if err != nil {
		return "", err
	}
	return DigestSHA256(data), nil
}

// Validate checks structure and, critically, that every projection
// narrows the pack rather than widening it.
func (p MandatePack) Validate() error {
	if p.SchemaVersion != 1 {
		return fmt.Errorf("pack: unsupported schema_version %d", p.SchemaVersion)
	}
	mandateRaw, err := json.Marshal(p.Mandate)
	if err != nil {
		return err
	}
	var mandate Mandate
	if err := DecodeJSONInto(mandateRaw, &mandate); err != nil {
		return fmt.Errorf("pack mandate: %w", err)
	}
	if err := validateMandate(&mandate); err != nil {
		return fmt.Errorf("pack mandate: %w", err)
	}
	if len(p.Tools) == 0 {
		return errors.New("pack: at least one tool is required")
	}
	names := map[string]bool{}
	for i, tool := range p.Tools {
		if tool.Name == "" || tool.Action == "" || tool.System == "" {
			return fmt.Errorf("pack tool[%d]: name, action, and system are required", i)
		}
		if !StageIsValid(tool.Stage) {
			return fmt.Errorf("pack tool[%d] %q: invalid stage %q", i, tool.Name, tool.Stage)
		}
		if names[tool.Name] {
			return fmt.Errorf("pack tool[%d]: duplicate tool name %q", i, tool.Name)
		}
		names[tool.Name] = true
	}
	if _, err := ProfileFromMap(p.Profile); err != nil {
		return fmt.Errorf("pack profile: %w", err)
	}
	mandateVersion, mandateDigest, lineage, err := p.mandateLineage()
	if err != nil {
		return fmt.Errorf("pack mandate lineage: %w", err)
	}
	if !equalProvenance(p.ProvenanceIndex, lineage) {
		return errors.New("pack: provenance_index does not match the mandate's compiled lineage")
	}
	for name, projection := range p.Projections {
		if err := p.checkProjection(name, projection); err != nil {
			return err
		}
		if err := checkProjectionMandate(name, projection, mandateVersion, mandateDigest, lineage); err != nil {
			return err
		}
	}
	return nil
}

// mandateLineage is the (version, digest, provenance index) every projection
// of this pack must carry: the mandate compiled to its enforced elements.
func (p MandatePack) mandateLineage() (int, string, ProvenanceIndex, error) {
	raw, err := json.Marshal(p.Mandate)
	if err != nil {
		return 0, "", nil, err
	}
	var mandate Mandate
	if err := DecodeJSONInto(raw, &mandate); err != nil {
		return 0, "", nil, err
	}
	if err := validateMandate(&mandate); err != nil {
		return 0, "", nil, err
	}
	// Constraints are derived on a copy: mandateConstraints stamps budget
	// keys onto tools, and lineage must not mutate the pack.
	tools := append([]ToolMapping(nil), p.Tools...)
	_, constraints, sources, budgetSources, err := mandateConstraints(&mandate, tools)
	if err != nil {
		return 0, "", nil, err
	}
	index, err := buildProvenance(&mandate, constraints, sources, budgetSources)
	if err != nil {
		return 0, "", nil, err
	}
	_, digest, err := canonicalMandateDigest(&mandate)
	if err != nil {
		return 0, "", nil, err
	}
	return mandate.Version, digest, index, nil
}

func equalProvenance(a, b ProvenanceIndex) bool {
	if len(a) != len(b) {
		return false
	}
	for key, value := range a {
		if b[key] != value {
			return false
		}
	}
	return true
}

// checkProjectionMandate enforces P1-R09: a projection carries the mandate
// digest it was compiled from (checked against the configured floor with the
// P1-K rule, never hash ordering) and the mandate's provenance index.
func checkProjectionMandate(name string, projection PackProjection, mandateVersion int, mandateDigest string, mandateProvenance ProvenanceIndex) error {
	if projection.MandateVersion == 0 || projection.MandateDigest == "" {
		return fmt.Errorf("pack projection %q: mandate_version and mandate_digest are required (MD-E010)", name)
	}
	if !mandateAtOrAboveFloor(projection.MandateVersion, projection.MandateDigest, mandateVersion, mandateDigest) {
		return fmt.Errorf("pack projection %q: mandate %d/%q is below the configured floor %d/%q (MD-E010)",
			name, projection.MandateVersion, projection.MandateDigest, mandateVersion, mandateDigest)
	}
	if projection.MandateVersion != mandateVersion {
		return fmt.Errorf("pack projection %q: mandate version %d is not the pack mandate version %d (MD-E010)",
			name, projection.MandateVersion, mandateVersion)
	}
	if len(projection.ProvenanceIndex) == 0 {
		return fmt.Errorf("pack projection %q: provenance_index is required (P1-R09)", name)
	}
	for key, source := range projection.ProvenanceIndex {
		want, ok := mandateProvenance[key]
		if !ok {
			return fmt.Errorf("pack projection %q: provenance %q is not in the mandate index", name, key)
		}
		if want != source {
			return fmt.Errorf("pack projection %q: provenance %q = %q, mandate says %q", name, key, source, want)
		}
	}
	return nil
}

// mandateSystemsAndEffects collects a mandate's granted systems and effects
// from both the legacy allow.systems/effects lists and the v1
// allow.permissions tuples.
func mandateSystemsAndEffects(mandate map[string]any) (systems, effects map[string]bool) {
	systems, effects = map[string]bool{}, map[string]bool{}
	allow := AsMap(mandate["allow"])
	if allow == nil {
		return systems, effects
	}
	for _, system := range AsSlice(allow["systems"]) {
		systems[stringValue(system)] = true
	}
	for _, effect := range AsSlice(allow["effects"]) {
		effects[stringValue(effect)] = true
	}
	for _, raw := range AsSlice(allow["permissions"]) {
		grant := AsMap(raw)
		if system := stringField(grant, "system"); system != "" {
			systems[system] = true
		}
		if effect := stringField(grant, "effect"); effect != "" {
			effects[effect] = true
		}
	}
	return systems, effects
}

// mandateGrantPairs returns the exact (action, system) pairs a v1 mandate
// grants. A legacy systems/effects mandate has no pair list; callers fall
// back to its system set.
func mandateGrantPairs(mandate map[string]any) map[[2]string]bool {
	pairs := map[[2]string]bool{}
	for _, raw := range AsSlice(AsMap(mandate["allow"])["permissions"]) {
		grant := AsMap(raw)
		pairs[[2]string{stringField(grant, "action"), stringField(grant, "system")}] = true
	}
	return pairs
}

// checkProjection enforces projection ⊆ pack: systems, tool actions and
// per-tool allowed args must all be subsets of what the pack grants.
func (p MandatePack) checkProjection(name string, projection PackProjection) error {
	if !packEntries[projection.Entry] {
		return fmt.Errorf("pack projection %q: unknown entry %q", name, projection.Entry)
	}
	systems, effects := mandateSystemsAndEffects(p.Mandate)
	for _, system := range projection.Systems {
		if !systems[system] {
			return fmt.Errorf("pack projection %q: system %q is not granted by the mandate (projection would widen)", name, system)
		}
	}
	for _, effect := range projection.Effects {
		if !effects[effect] {
			return fmt.Errorf("pack projection %q: effect %q is not granted by the mandate (projection would widen)", name, effect)
		}
	}
	actions := map[string]bool{}
	argsByTool := map[string]map[string]bool{}
	for _, tool := range p.Tools {
		actions[tool.Action] = true
		args := map[string]bool{}
		for _, arg := range tool.AllowedArgs {
			args[arg] = true
		}
		argsByTool[tool.Name] = args
	}
	for _, action := range projection.ToolActions {
		if !actions[action] {
			return fmt.Errorf("pack projection %q: action %q is not in the tools registry (projection would widen)", name, action)
		}
	}
	pairs := mandateGrantPairs(p.Mandate)
	selected := 0
	for _, tool := range p.Tools {
		if !projection.selects(tool) {
			continue
		}
		selected++
		// The pair is the grant unit: a tool whose action is granted under a
		// different system is not granted (P2-R02).
		if len(pairs) > 0 {
			if !pairs[[2]string{tool.Action, tool.System}] {
				return fmt.Errorf("pack projection %q: tool %q (%s/%s) is not granted by the mandate (projection would widen)", name, tool.Name, tool.Action, tool.System)
			}
		} else if !systems[tool.System] {
			return fmt.Errorf("pack projection %q: tool %q system %q is not in the mandate (projection would widen)", name, tool.Name, tool.System)
		}
	}
	if selected == 0 {
		return fmt.Errorf("pack projection %q selects no tools (an empty gate is never valid)", name)
	}
	if projection.CeilingStage != "" {
		if !StageIsValid(projection.CeilingStage) {
			return fmt.Errorf("pack projection %q: invalid ceiling_stage %q", name, projection.CeilingStage)
		}
		for _, tool := range p.Tools {
			if !projection.selects(tool) {
				continue
			}
			if stageRank[tool.Stage] > stageRank[projection.CeilingStage] {
				return fmt.Errorf("pack projection %q: tool %q stage %q exceeds ceiling_stage %q", name, tool.Name, tool.Stage, projection.CeilingStage)
			}
		}
	}
	for toolName, args := range projection.AllowedArgs {
		allowed, ok := argsByTool[toolName]
		if !ok {
			return fmt.Errorf("pack projection %q: tool %q is not in the tools registry", name, toolName)
		}
		for _, arg := range args {
			if !allowed[arg] {
				return fmt.Errorf("pack projection %q: tool %q arg %q is not allowed by the registry (projection would widen)", name, toolName, arg)
			}
		}
	}
	return nil
}

// SignMandatePack signs the pack; an already signed or invalid pack refuses.
func SignMandatePack(pack *MandatePack, signer Signer) error {
	if pack == nil || signer == nil {
		return errors.New("pack: nil pack or signer")
	}
	if pack.Signature != nil {
		return errors.New("pack is already signed")
	}
	if err := pack.Validate(); err != nil {
		return err
	}
	signature, err := signer.Sign(pack.unsigned())
	if err != nil {
		return err
	}
	pack.Signature = &signature
	return nil
}

// VerifyMandatePack validates structure and verifies the signature against
// an explicitly trusted public key (PEM). No implicit trust.
func VerifyMandatePack(pack MandatePack, trustedPublicPEM string) error {
	if err := pack.Validate(); err != nil {
		return err
	}
	if pack.Signature == nil {
		return errors.New("pack is not signed")
	}
	if trustedPublicPEM == "" {
		return errors.New("pack verification requires a trusted signer key")
	}
	if !VerifySignature(pack.Signature.Alg, trustedPublicPEM, pack.unsigned(), pack.Signature.Value) {
		return fmt.Errorf("pack signature invalid for kid %q (or key untrusted)", pack.Signature.Kid)
	}
	return nil
}

// ApplyMandatePack writes one harness's view of a (pre-verified) pack:
// the pack itself, mandate, tools, harness descriptor with the pack digest,
// and the digest stamp.
func ApplyMandatePack(pack MandatePack, harness, outDir string) ([]string, error) {
	projection, ok := pack.Projections[harness]
	if !ok {
		known := make([]string, 0, len(pack.Projections))
		for name := range pack.Projections {
			known = append(known, name)
		}
		return nil, fmt.Errorf("pack: no projection for harness %q (known: %s)", harness, strings.Join(known, ", "))
	}
	mandateVersion, mandateDigest, lineage, err := pack.mandateLineage()
	if err != nil {
		return nil, err
	}
	if err := pack.checkProjection(harness, projection); err != nil {
		return nil, err
	}
	if err := checkProjectionMandate(harness, projection, mandateVersion, mandateDigest, lineage); err != nil {
		return nil, err
	}
	digest, err := pack.Digest()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, err
	}
	viewMandate := cloneStringMap(pack.Mandate)
	if len(projection.Systems) > 0 || len(projection.Effects) > 0 {
		allow := cloneStringMap(AsMap(viewMandate["allow"]))
		if permissions, ok := allow["permissions"].([]any); ok {
			// v1 mandate: narrowing means keeping only the exact grants
			// inside the projection, never writing legacy systems/effects
			// beside permissions (the validator forbids the mix).
			kept := make([]any, 0, len(permissions))
			for _, raw := range permissions {
				grant := AsMap(raw)
				if len(projection.Systems) > 0 && !containsString(projection.Systems, stringField(grant, "system")) {
					continue
				}
				if len(projection.Effects) > 0 && !containsString(projection.Effects, stringField(grant, "effect")) {
					continue
				}
				kept = append(kept, raw)
			}
			if len(kept) == 0 {
				return nil, fmt.Errorf("pack projection %q narrows away every granted permission; refusing to write an empty mandate", harness)
			}
			allow["permissions"] = kept
		} else {
			if len(projection.Systems) > 0 {
				allow["systems"] = projection.Systems
			}
			if len(projection.Effects) > 0 {
				allow["effects"] = projection.Effects
			}
		}
		viewMandate["allow"] = allow
	}
	viewTools := make([]ToolMapping, 0, len(pack.Tools))
	for _, tool := range pack.Tools {
		if !projection.selects(tool) {
			continue
		}
		if args, ok := projection.AllowedArgs[tool.Name]; ok {
			tool.AllowedArgs = args
		}
		viewTools = append(viewTools, tool)
	}
	if len(viewTools) == 0 {
		return nil, fmt.Errorf("pack projection %q selects no tools; refusing to write an empty gate", harness)
	}
	writes := map[string]any{
		// The signed pack is named explicitly as the authority source; the
		// mandate/tools files beside it are the narrowed harness view.
		"pack.signed.json": pack,
		"mandate.json":     viewMandate,
		"tools.json":       viewTools,
		"harness.json": map[string]any{
			"harness": harness, "entry": projection.Entry, "addr": projection.Addr,
			"ceiling_stage": projection.CeilingStage, "pack_digest": digest,
			"mandate_version": projection.MandateVersion, "mandate_digest": projection.MandateDigest,
			"provenance_index": projection.ProvenanceIndex,
		},
	}
	if projection.SettingsFragment != nil {
		writes["settings.fragment.json"] = projection.SettingsFragment
	}
	written := make([]string, 0, len(writes)+1)
	for name, value := range writes {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(outDir, name), append(data, '\n'), 0o644); err != nil {
			return nil, err
		}
		written = append(written, name)
	}
	if err := os.WriteFile(filepath.Join(outDir, "PACK-DIGEST"), []byte(digest+"\n"), 0o644); err != nil {
		return nil, err
	}
	written = append(written, "PACK-DIGEST")
	return written, nil
}

// selects reports whether the projection includes a tool: no filters means
// everything; otherwise the tool must match the system and action filters.
func (projection PackProjection) selects(tool ToolMapping) bool {
	if len(projection.Systems) > 0 && !containsString(projection.Systems, tool.System) {
		return false
	}
	if len(projection.ToolActions) > 0 && !containsString(projection.ToolActions, tool.Action) {
		return false
	}
	return true
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

// GenerateProjectionsFromImportDir builds one narrowing projection per
// import-matrix harness draft directory (R4 slice a): systems are the
// draft tools' systems, unique-sorted; the entry comes from the
// harness descriptor registry (unknown harnesses default to wrap);
// the ceiling is side_effect, the drafts' placeholder stage.
// Directories without a tools.json are skipped; a malformed draft
// fails loudly instead of projecting nothing.
func GenerateProjectionsFromImportDir(importDir string) (map[string]PackProjection, error) {
	entries, err := os.ReadDir(importDir)
	if err != nil {
		return nil, err
	}
	entryByHarness := map[string]string{}
	for _, d := range HarnessDescriptors() {
		entryByHarness[d.Name] = d.Projection
	}
	projections := map[string]PackProjection{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		toolsPath := filepath.Join(importDir, entry.Name(), "tools.json")
		data, err := os.ReadFile(toolsPath)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		var tools []ToolMapping
		if err := DecodeJSONInto(data, &tools); err != nil {
			return nil, fmt.Errorf("import draft %s: %w", entry.Name(), err)
		}
		seen := map[string]bool{}
		var systems []string
		for _, tool := range tools {
			if tool.System != "" && !seen[tool.System] {
				seen[tool.System] = true
				systems = append(systems, tool.System)
			}
		}
		sort.Strings(systems)
		projEntry := entryByHarness[entry.Name()]
		if projEntry == "" {
			projEntry = "wrap"
		}
		projections[entry.Name()] = PackProjection{
			Entry:        projEntry,
			Systems:      systems,
			CeilingStage: "side_effect",
		}
	}
	if len(projections) == 0 {
		return nil, fmt.Errorf("pack build --import-dir: no harness drafts (tools.json) under %s", importDir)
	}
	return projections, nil
}

// BuildMandatePackFromImportDir is BuildMandatePack with projections
// generated from an import-matrix draft directory (R4 slice a),
// reusing the existing build+validate path unchanged.
func BuildMandatePackFromImportDir(mandatePath, toolsPath, profilePath, importDir string) (MandatePack, error) {
	projections, err := GenerateProjectionsFromImportDir(importDir)
	if err != nil {
		return MandatePack{}, err
	}
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		return MandatePack{}, err
	}
	mandate, _, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		return MandatePack{}, err
	}
	_, mandateDigest, err := canonicalMandateDigest(&mandate)
	if err != nil {
		return MandatePack{}, err
	}
	canonicalMandate, err := canonicalMandateMap(&mandate)
	if err != nil {
		return MandatePack{}, err
	}
	var packTools []ToolMapping
	if toolsPath != "" {
		toolsData, err := os.ReadFile(toolsPath)
		if err != nil {
			return MandatePack{}, err
		}
		if err := DecodeJSONInto(toolsData, &packTools); err != nil {
			return MandatePack{}, fmt.Errorf("pack tools: %w", err)
		}
	}
	_, _, lineage, err := MandatePack{SchemaVersion: 1, Mandate: canonicalMandate, Tools: packTools}.mandateLineage()
	if err != nil {
		return MandatePack{}, err
	}
	for name, proj := range projections {
		proj.MandateVersion = mandate.Version
		proj.MandateDigest = mandateDigest
		proj.ProvenanceIndex = lineage
		projections[name] = proj
	}
	data, err := json.Marshal(projections)
	if err != nil {
		return MandatePack{}, err
	}
	tmp, err := os.CreateTemp("", "agentid-projections-*.json")
	if err != nil {
		return MandatePack{}, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return MandatePack{}, err
	}
	if err := tmp.Close(); err != nil {
		return MandatePack{}, err
	}
	return BuildMandatePack(mandatePath, toolsPath, profilePath, tmp.Name())
}
