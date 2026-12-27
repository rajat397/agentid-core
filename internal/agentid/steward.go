package agentid

import (
	"errors"
	"fmt"
	"sort"
	"time"
)

var errStewardDraftMandate = errors.New("steward draft needs a v1 mandate with version >= 1")

// StewardDriftedTool is one tool whose schema digest changed against
// its active registration: blocked until reclassified + signed off.
type StewardDriftedTool struct {
	HarnessID           string `json:"harness_id"`
	Server              string `json:"server"`
	ToolName            string `json:"tool_name"`
	ActiveSchemaDigest  string `json:"active_schema_digest"`
	DriftedSchemaDigest string `json:"drifted_schema_digest"`
}

// StewardNewTool is an actively registered tool with no current mapping
// in the tools file: it has no gate path until classified and drafted.
type StewardNewTool struct {
	HarnessID    string `json:"harness_id"`
	Server       string `json:"server"`
	ToolName     string `json:"tool_name"`
	SchemaDigest string `json:"schema_digest"`
	EffectClass  string `json:"effect_class"`
	Stage        string `json:"stage"`
	Provenance   string `json:"provenance"`
}

// StewardReport is the R1 slice-(a) weekly-change report: registry
// drift, unmapped new tools, and mandate expiry/recertification state,
// in one owner-facing document. It changes nothing; drafting the
// mandate delta from it is slice (b).
type StewardReport struct {
	SchemaVersion    int                  `json:"schema_version"`
	GeneratedAt      string               `json:"generated_at"`
	Drifted          []StewardDriftedTool `json:"drifted"`
	NewTools         []StewardNewTool     `json:"new_tools"`
	MandateExpiresAt string               `json:"mandate_expires_at,omitempty"`
	MandateExpired   bool                 `json:"mandate_expired"`
	MandateVersion   int                  `json:"mandate_version,omitempty"`
	RecertifyEvery   string               `json:"recertify_every,omitempty"`
	// RecertDue/RecertDueAt are set when the mandate issuance anchor
	// is available (--config mandate_issued_at); omitted otherwise.
	RecertDue   *bool  `json:"recert_due,omitempty"`
	RecertDueAt string `json:"recert_due_at,omitempty"`
	// Simulate carries the draft-vs-sink replay summary when the
	// steward draft was run with --sink (R1b remainder).
	Simulate *StewardSimulateSummary `json:"simulate,omitempty"`
}

// StewardSimulateSummary is the SimulateSummary subset persisted in
// steward reports.
type StewardSimulateSummary struct {
	Receipts          int      `json:"receipts"`
	Replayed          int      `json:"replayed"`
	Skipped           int      `json:"skipped"`
	Excluded          int      `json:"excluded"`
	Matched           int      `json:"matched"`
	WouldDeny         int      `json:"would_deny"`
	WouldDenyApproval int      `json:"would_deny_approval"`
	WouldAllow        int      `json:"would_allow"`
	Diffs             []string `json:"diffs,omitempty"`
}

// ApplyRecertDue stamps recert-due state computed from the mandate
// issuance anchor (gate config mandate_issued_at) and the mandate's
// recertify_every window, mirroring the wrapper predicate
// (RecertDue with no later recertification record — the steward CLI
// has no recert store view; doctor --alerts remains authoritative
// when a recert store is configured).
func (r *StewardReport) ApplyRecertDue(issuedAt time.Time, every time.Duration, now time.Time) {
	if every <= 0 {
		return
	}
	due := RecertDue(issuedAt, time.Time{}, every, now)
	r.RecertDue = &due
	if !issuedAt.IsZero() {
		r.RecertDueAt = issuedAt.Add(every).UTC().Format(timeLayout)
	}
}

func stewardSimulateSummary(s SimulateSummary) *StewardSimulateSummary {
	return &StewardSimulateSummary{
		Receipts: s.Receipts, Replayed: s.Replayed, Skipped: s.Skipped,
		Excluded: s.Excluded, Matched: s.Matched, WouldDeny: s.WouldDeny,
		WouldDenyApproval: s.WouldDenyApproval, WouldAllow: s.WouldAllow,
		Diffs: s.Diffs,
	}
}

// BuildStewardReport aggregates the stewardship signals already
// observed by the gate (registration drift, unmapped registrations,
// mandate expiry) into one report. now is injected for determinism.
func BuildStewardReport(store *RegistrationStore, tools []ToolMapping, mandate *Mandate, now time.Time) StewardReport {
	report := StewardReport{
		SchemaVersion: 1,
		GeneratedAt:   now.UTC().Format(timeLayout),
		Drifted:       []StewardDriftedTool{},
		NewTools:      []StewardNewTool{},
	}
	if store != nil {
		// Drifted: keys in the drifted map, with the last active digest
		// recovered from inventory history.
		activeDigest := map[string]string{}
		for _, rec := range store.Inventory() {
			if rec.TombstonedAt != "" {
				continue
			}
			key := rec.key()
			if _, drifted := store.drifted[key]; drifted {
				if _, seen := activeDigest[key]; !seen {
					activeDigest[key] = rec.SchemaDigest
				}
				continue
			}
			activeDigest[key] = rec.SchemaDigest
		}
		for key, driftedDigest := range store.drifted {
			entry := StewardDriftedTool{
				ActiveSchemaDigest:  activeDigest[key],
				DriftedSchemaDigest: driftedDigest,
			}
			// Recover identity fields from the newest record for the key.
			for _, rec := range store.Inventory() {
				if rec.key() == key {
					entry.HarnessID = rec.HarnessID
					entry.Server = rec.Server
					entry.ToolName = rec.ToolName
				}
			}
			report.Drifted = append(report.Drifted, entry)
		}
		sort.Slice(report.Drifted, func(i, j int) bool { return report.Drifted[i].ToolName < report.Drifted[j].ToolName })

		mapped := map[string]bool{}
		for _, tool := range tools {
			mapped[tool.Name] = true
		}
		for _, rec := range store.Active() {
			if mapped[rec.ToolName] {
				continue
			}
			report.NewTools = append(report.NewTools, StewardNewTool{
				HarnessID: rec.HarnessID, Server: rec.Server, ToolName: rec.ToolName,
				SchemaDigest: rec.SchemaDigest, EffectClass: rec.Effect, Stage: rec.Stage,
				Provenance: rec.Provenance,
			})
		}
		sort.Slice(report.NewTools, func(i, j int) bool { return report.NewTools[i].ToolName < report.NewTools[j].ToolName })
	}
	if mandate != nil {
		report.MandateExpiresAt = mandate.ExpiresAt
		report.MandateVersion = mandate.Version
		report.RecertifyEvery = mandate.RecertifyEvery
		if expiry, err := time.Parse(timeLayout, mandate.ExpiresAt); err == nil && now.After(expiry) {
			report.MandateExpired = true
		}
	}
	return report
}

// GenerateStewardDraft builds the unsigned draft pair from the same
// signals as BuildStewardReport (R1 slice b): the mandate draft is the
// current mandate at Version+1 chained via PrevVersionHash to the
// current canonical mandate digest; new tools enter the tools draft
// staged side_effect / untrusted with their registered effect class.
// Signing and compiling reuse the existing paths unchanged.
func GenerateStewardDraft(store *RegistrationStore, tools []ToolMapping, mandate *Mandate, now time.Time) (StewardReport, *Mandate, []ToolMapping, error) {
	report := BuildStewardReport(store, tools, mandate, now)
	if mandate == nil || mandate.Version < 1 {
		return report, nil, nil, errStewardDraftMandate
	}
	_, prevHash, err := canonicalMandateDigest(mandate)
	if err != nil {
		return report, nil, nil, err
	}
	draft := *mandate
	draft.Allow.Permissions = append([]Grant{}, mandate.Allow.Permissions...)
	draft.PrevVersionHash = prevHash
	draft.Version++
	// Permission grants for new tools (F5): a staged tool with no grant
	// stays denied even after sign-off, forcing the hand-edit the draft
	// exists to remove. Grants mirror the tools-draft triples exactly.
	haveGrant := map[Grant]bool{}
	for _, g := range draft.Allow.Permissions {
		haveGrant[g] = true
	}
	for _, nt := range report.NewTools {
		if nt.EffectClass == "" {
			continue // unclassified stays grantless (fail-closed) until classified
		}
		grant := Grant{Effect: nt.EffectClass, Action: nt.ToolName, System: nt.Server}
		if !haveGrant[grant] {
			draft.Allow.Permissions = append(draft.Allow.Permissions, grant)
			haveGrant[grant] = true
		}
	}
	toolsDraft := append([]ToolMapping{}, tools...)
	for _, nt := range report.NewTools {
		toolsDraft = append(toolsDraft, ToolMapping{
			Name:       nt.ToolName,
			Action:     nt.ToolName,
			System:     nt.Server,
			Stage:      "side_effect",
			Effect:     nt.EffectClass,
			Provenance: "untrusted",
		})
	}
	return report, &draft, toolsDraft, nil
}

// GenerateStewardDraftChild builds the R1 slice-(c) time-boxed variant
// of the slice-(b) draft: only the new-tool grants, inside one UTC
// window. The variant is verified as a true attenuation of the draft
// through the lattice (Attenuate); if it does not attenuate, drafting
// fails instead of emitting an unverified child.
func GenerateStewardDraftChild(store *RegistrationStore, tools []ToolMapping, mandate *Mandate, now time.Time, window time.Duration) (StewardReport, *Mandate, error) {
	report, draft, toolsDraft, err := GenerateStewardDraft(store, tools, mandate, now)
	if err != nil {
		return report, nil, err
	}
	newGrant := map[Grant]bool{}
	for _, nt := range report.NewTools {
		if nt.EffectClass == "" {
			continue
		}
		newGrant[Grant{Effect: nt.EffectClass, Action: nt.ToolName, System: nt.Server}] = true
	}
	child := *draft
	child.Allow.Permissions = nil
	for _, g := range draft.Allow.Permissions {
		if newGrant[g] {
			child.Allow.Permissions = append(child.Allow.Permissions, g)
		}
	}
	child.Allow.Windows = []Window{{
		From:  now.UTC().Format(time.RFC3339),
		Until: now.UTC().Add(window).Format(time.RFC3339),
		TZ:    "UTC",
	}}
	// Lattice verification: child must attenuate the slice-(b) draft.
	_, draftConstraints, _, _, err := mandateConstraints(draft, toolsDraft)
	if err != nil {
		return report, nil, err
	}
	_, childConstraints, _, _, err := mandateConstraints(&child, toolsDraft)
	if err != nil {
		return report, nil, err
	}
	draftView, err := ParseConstraints(draftConstraints)
	if err != nil {
		return report, nil, err
	}
	childView, err := ParseConstraints(childConstraints)
	if err != nil {
		return report, nil, err
	}
	if _, err := Attenuate(draftView, childView); err != nil {
		return report, nil, fmt.Errorf("steward child draft does not attenuate the draft: %w", err)
	}
	return report, &child, nil
}
