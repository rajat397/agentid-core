package agentid

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ProvenanceIndex maps an artifact JSON pointer to the mandate JSON pointer
// that authorizes the element (P1-R04, MD-E008). An artifact pointer is
// "<artifact>#<RFC 6901 pointer>", e.g.
// "delegations.jsonl#/0/constraints/permissions"; a mandate pointer is an
// RFC 6901 pointer into the canonical mandate document ("" names the whole
// mandate).
type ProvenanceIndex map[string]string

// provenanceArtifacts is the set of compiled documents artifact pointers
// resolve against, keyed by artifact name. delegations.jsonl is a JSONL file
// represented as the list of its records.
type provenanceArtifacts map[string]any

func artifactPointer(artifact, pointer string) string { return artifact + "#" + pointer }

func splitArtifactPointer(key string) (artifact, pointer string, ok bool) {
	i := strings.IndexByte(key, '#')
	if i <= 0 {
		return "", "", false
	}
	return key[:i], key[i+1:], true
}

// resolveJSONPointer walks an RFC 6901 pointer over decoded JSON. An empty
// pointer is the document itself.
func resolveJSONPointer(doc any, pointer string) (any, bool) {
	if pointer == "" {
		return doc, true
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	current := doc
	for _, raw := range strings.Split(pointer[1:], "/") {
		token := strings.ReplaceAll(strings.ReplaceAll(raw, "~1", "/"), "~0", "~")
		switch node := current.(type) {
		case map[string]any:
			next, ok := node[token]
			if !ok {
				return nil, false
			}
			current = next
		case []any:
			i, err := strconv.Atoi(token)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			current = node[i]
		default:
			return nil, false
		}
	}
	return current, true
}

// normalizeJSON renders a typed value as decoded JSON (map[string]any,
// []any, ...) so in-memory and reloaded documents resolve identically.
func normalizeJSON(value any) any {
	raw, err := json.Marshal(value)
	if err != nil {
		return value
	}
	decoded, err := DecodeJSON(raw)
	if err != nil {
		return value
	}
	return decoded
}

func normalizeProvenanceArtifacts(docs provenanceArtifacts) provenanceArtifacts {
	out := provenanceArtifacts{}
	for name, doc := range docs {
		out[name] = normalizeJSON(doc)
	}
	return out
}

func sortedStringKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// requiredProvenance enumerates every enforced artifact element that must be
// accounted for. It reads the emitted documents, so a new enforced element is
// required automatically.
func requiredProvenance(docs provenanceArtifacts) []string {
	var required []string
	if delegations, ok := docs["delegations.jsonl"].([]any); ok {
		for i, raw := range delegations {
			record := AsMap(raw)
			base := "/" + strconv.Itoa(i)
			constraints := AsMap(record["constraints"])
			if len(AsSlice(constraints["permissions"])) > 0 {
				required = append(required, artifactPointer("delegations.jsonl", base+"/constraints/permissions"))
			}
			for j := range AsSlice(constraints["predicates"]) {
				required = append(required, artifactPointer("delegations.jsonl", base+"/constraints/predicates/"+strconv.Itoa(j)))
			}
			for j := range AsSlice(constraints["budgets"]) {
				required = append(required, artifactPointer("delegations.jsonl", base+"/constraints/budgets/"+strconv.Itoa(j)))
			}
			if constraints["stage"] != nil {
				required = append(required, artifactPointer("delegations.jsonl", base+"/constraints/stage"))
			}
			if record["expires_at"] != nil {
				required = append(required, artifactPointer("delegations.jsonl", base+"/expires_at"))
			}
		}
	}
	if profile, ok := docs["profile.json"].(map[string]any); ok {
		for _, key := range sortedStringKeys(profile) {
			if key == "stage_allowlist" {
				// The one profile field that is mandate-derived when emitted:
				// it is required only when present and is never exempted.
				if len(AsSlice(profile["stage_allowlist"])) > 0 {
					required = append(required, artifactPointer("profile.json", "/stage_allowlist"))
				}
				continue
			}
			required = append(required, artifactPointer("profile.json", "/"+key))
		}
	}
	if config, ok := docs["mcp.json"].(map[string]any); ok {
		for i := range AsSlice(config["tools"]) {
			required = append(required, artifactPointer("mcp.json", "/tools/"+strconv.Itoa(i)))
		}
	}
	if bundle, ok := docs["bundle.json"].(map[string]any); ok {
		for i := range AsSlice(bundle["approvals"]) {
			required = append(required, artifactPointer("bundle.json", "/approvals/"+strconv.Itoa(i)))
		}
		for i := range AsSlice(bundle["lease_policies"]) {
			required = append(required, artifactPointer("bundle.json", "/lease_policies/"+strconv.Itoa(i)))
		}
		for i := range AsSlice(bundle["lifecycle_rules"]) {
			required = append(required, artifactPointer("bundle.json", "/lifecycle_rules/"+strconv.Itoa(i)))
		}
		if bundle["approver_registry"] != nil {
			required = append(required, artifactPointer("bundle.json", "/approver_registry"))
		}
	}
	return required
}

// provenanceExemptions documents every enforced element that is NOT
// mandate-derived, with the reason. It is the other half of the P1-R04 ledger:
// each enforced element is indexed or exempted, exactly once. Exemptions are
// declared per category, so a newly emitted category without a mandate pointer
// fails compilation instead of being silently exempted.
func provenanceExemptions(docs provenanceArtifacts) map[string]string {
	exempt := map[string]string{}
	if profile, ok := docs["profile.json"].(map[string]any); ok {
		for _, key := range sortedStringKeys(profile) {
			if key == "stage_allowlist" {
				continue
			}
			exempt[artifactPointer("profile.json", "/"+key)] = "canned ExampleProfile: deployment validation config consumed by the gate, produced by no mandate field"
		}
	}
	if config, ok := docs["mcp.json"].(map[string]any); ok {
		for i := range AsSlice(config["tools"]) {
			exempt[artifactPointer("mcp.json", "/tools/"+strconv.Itoa(i))] = "tool registry input (tools.json): the mapping is operator-supplied, not mandate text; mandate-derived grants are indexed at delegations.jsonl#/0/constraints/permissions"
		}
	}
	return exempt
}

// checkProvenance enforces P1-R04: every enforced element is accounted for
// exactly once (a mandate pointer, or a documented exemption), every artifact
// pointer resolves in its emitted artifact, every mandate pointer resolves in
// the canonical mandate, and every exemption is live and carries a reason.
func checkProvenance(index ProvenanceIndex, exemptions map[string]string, docs provenanceArtifacts, mandate map[string]any) error {
	required := requiredProvenance(docs)
	isRequired := make(map[string]bool, len(required))
	for _, pointer := range required {
		isRequired[pointer] = true
		clause, indexed := index[pointer]
		reason, exempt := exemptions[pointer]
		switch {
		case indexed && exempt:
			return fmt.Errorf("provenance: %s is both indexed (%q) and exempt (%q): one element, one account", pointer, clause, reason)
		case !indexed && !exempt:
			return fmt.Errorf("provenance: enforced artifact element %s has no mandate pointer or documented exemption (MD-E008)", pointer)
		}
	}
	keys := make([]string, 0, len(index))
	for key := range index {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		artifact, pointer, ok := splitArtifactPointer(key)
		if !ok {
			return fmt.Errorf("provenance: malformed artifact pointer %q", key)
		}
		doc, ok := docs[artifact]
		if !ok {
			return fmt.Errorf("provenance: %s names no emitted artifact", key)
		}
		if _, ok := resolveJSONPointer(doc, pointer); !ok {
			return fmt.Errorf("provenance: %s points at no artifact element", key)
		}
		if _, ok := resolveJSONPointer(mandate, index[key]); !ok {
			return fmt.Errorf("provenance: %s points at no mandate clause %q", key, index[key])
		}
	}
	exemptKeys := make([]string, 0, len(exemptions))
	for key := range exemptions {
		exemptKeys = append(exemptKeys, key)
	}
	sort.Strings(exemptKeys)
	for _, key := range exemptKeys {
		if !isRequired[key] {
			return fmt.Errorf("provenance: exemption for %s which is not an enforced element (stale)", key)
		}
		if strings.TrimSpace(exemptions[key]) == "" {
			return fmt.Errorf("provenance: exemption for %s has no documented reason", key)
		}
	}
	return nil
}

// buildProvenance maps every enforced element the compiler emits from a
// mandate to the mandate clause it came from. An emitted predicate with no
// recorded source is an orphan and fails compilation (MD-E008).
func buildProvenance(m *Mandate, constraints map[string]any, predicateSources, budgetSources []string) (ProvenanceIndex, error) {
	index := ProvenanceIndex{}
	if len(AsSlice(constraints["permissions"])) > 0 {
		index[artifactPointer("delegations.jsonl", "/0/constraints/permissions")] = "/allow/permissions"
	}
	predicates := AsSlice(constraints["predicates"])
	if len(predicates) != len(predicateSources) {
		return nil, fmt.Errorf("provenance: %d emitted predicates but %d mandate sources (MD-E008)", len(predicates), len(predicateSources))
	}
	for i, source := range predicateSources {
		if source == "" {
			return nil, fmt.Errorf("provenance: emitted predicate %d has no mandate source (MD-E008)", i)
		}
		index[artifactPointer("delegations.jsonl", "/0/constraints/predicates/"+strconv.Itoa(i))] = source
	}
	budgets := AsSlice(constraints["budgets"])
	if len(budgets) != len(budgetSources) {
		return nil, fmt.Errorf("provenance: %d emitted budgets but %d mandate sources (MD-E008)", len(budgets), len(budgetSources))
	}
	for i, source := range budgetSources {
		if source == "" {
			return nil, fmt.Errorf("provenance: emitted budget %d has no mandate source (MD-E008)", i)
		}
		index[artifactPointer("delegations.jsonl", "/0/constraints/budgets/"+strconv.Itoa(i))] = source
	}
	if m.StageCeiling != "" {
		index[artifactPointer("delegations.jsonl", "/0/constraints/stage")] = "/stage_ceiling"
	}
	index[artifactPointer("delegations.jsonl", "/0/expires_at")] = "/expires_at"
	for i := range m.RequireApproval {
		index[artifactPointer("bundle.json", "/approvals/"+strconv.Itoa(i))] = "/require_approval/" + strconv.Itoa(i)
	}
	if m.ApproverRegistry != nil {
		index[artifactPointer("bundle.json", "/approver_registry")] = "/approver_registry"
	}
	return index, nil
}

// compiledProvenanceDocs is the artifact view of one compile used to resolve
// the index's artifact pointers and to enumerate the enforced elements.
func compiledProvenanceDocs(delegation map[string]any, profile map[string]any, approvals []MandateApproval, registry *RegistryRef, config MCPConfigFile) provenanceArtifacts {
	bundle := map[string]any{"approvals": approvals}
	if registry != nil {
		bundle["approver_registry"] = registry
	}
	return provenanceArtifacts{
		"delegations.jsonl": []any{delegation},
		"profile.json":      profile,
		"mcp.json":          config,
		"bundle.json":       bundle,
	}
}
