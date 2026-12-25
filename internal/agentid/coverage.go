package agentid

import (
	"fmt"
	"os"
	"sort"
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
}

type UncoveredPath struct {
	Harness string   `json:"harness"`
	Tool    string   `json:"tool"`
	System  string   `json:"system"`
	Owner   string   `json:"owner"`
	Reason  string   `json:"reason"`
	Missing []string `json:"missing"`
}

type ExcludedPath struct {
	Harness string `json:"harness"`
	Tool    string `json:"tool"`
	System  string `json:"system"`
	Reason  string `json:"reason"`
}

type CoverageReport struct {
	Grade          string          `json:"grade"`
	Paths          []PathCoverage  `json:"paths"`
	Uncovered      []UncoveredPath `json:"uncovered"`
	Excluded       []ExcludedPath  `json:"excluded"`
	GeneratedAt    string          `json:"generated_at"`
	EvidenceDigest string          `json:"evidence_digest"`
}

type CoverageEvidence struct {
	Owner                    string
	AlternateCredentialNames []string
	EgressDigest             string
	OSConfDigest             string
	GeneratedAt              string
}

type configDigestTool struct {
	Name          string   `json:"name"`
	Action        string   `json:"action"`
	System        string   `json:"system"`
	Stage         string   `json:"stage"`
	Effect        string   `json:"effect,omitempty"`
	DownstreamURL string   `json:"downstream_url,omitempty"`
	CredentialEnv string   `json:"credential_env,omitempty"`
	AllowedArgs   []string `json:"allowed_args,omitempty"`
}

type configDigestInput struct {
	Tools           []configDigestTool `json:"tools"`
	Mode            string             `json:"mode,omitempty"`
	AllowUnmapped   bool               `json:"allow_unmapped,omitempty"`
	StrictUnmapped  bool               `json:"strict_unmapped,omitempty"`
	ChainIDs        []string           `json:"chain_ids,omitempty"`
	RequireTrusted  bool               `json:"require_trusted_approver,omitempty"`
	ShadowExpiresAt string             `json:"shadow_expires_at,omitempty"`
	HookBinary      string             `json:"hook_binary,omitempty"`
}

// EffectiveConfigDigest is the gate's effective config digest (P8-R07): a
// canonical digest over the security-relevant gate configuration.
func EffectiveConfigDigest(cfg MCPWrapperConfig) string {
	return effectiveConfigDigestInput(configDigestInputForConfig(cfg))
}

func effectiveConfigDigestInput(input configDigestInput) string {
	data, err := CanonicalJSON(input)
	if err != nil {
		return ""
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
			Effect: tool.Effect, DownstreamURL: tool.DownstreamURL,
			CredentialEnv: tool.CredentialEnv, AllowedArgs: args,
		})
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i].Name < tools[j].Name })
	var chainIDs []string
	for _, delegation := range cfg.Chain {
		chainIDs = append(chainIDs, delegation.ID)
	}
	return configDigestInput{
		Tools: tools, Mode: cfg.Mode, AllowUnmapped: cfg.AllowUnmapped,
		StrictUnmapped: cfg.StrictUnmapped, ChainIDs: chainIDs,
		ShadowExpiresAt: cfg.ShadowExpiresAt,
		HookBinary:      cfg.HookBinary,
	}
}

// checkConfigIntegrity reports whether the gate config is pinned and not
// group/world-writable (NB-E003/NB-E004 predicate for coverage).
func checkConfigIntegrity(cfg MCPWrapperConfig) (bool, string) {
	if cfg.ConfigPath != "" {
		if writable, err := fileGroupOrWorldWritable(cfg.ConfigPath); err == nil && writable {
			return false, "config file is group/world-writable (NB-E003)"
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
	return true, ""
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
		Grade: "G0", GeneratedAt: generatedAt,
		Paths: []PathCoverage{}, Uncovered: []UncoveredPath{}, Excluded: []ExcludedPath{},
	}
	worst := "G4"
	for _, tool := range cfg.Tools {
		if tool.Stage == StageRead {
			report.Excluded = append(report.Excluded, ExcludedPath{
				Harness: "mcp", Tool: tool.Name, System: tool.System, Reason: "non-consequential",
			})
			continue
		}
		custody := tool.DownstreamURL != "" && tool.CredentialEnv != ""
		noAlternate := tool.CredentialEnv == "" || !alternate[tool.CredentialEnv]
		gateOnPath := tool.DownstreamURL != ""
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
			report.Uncovered = append(report.Uncovered, UncoveredPath{
				Harness: "mcp", Tool: tool.Name, System: tool.System,
				Owner: owner, Reason: reason, Missing: missing,
			})
			continue
		}
		grade := "G2"
		if evidence.EgressDigest != "" {
			grade = "G3"
			if evidence.OSConfDigest != "" {
				grade = "G4"
			}
		}
		report.Paths = append(report.Paths, PathCoverage{
			Harness: "mcp", Tool: tool.Name, System: tool.System,
			Custody: custody, NoAlternate: noAlternate, GateOnPath: gateOnPath,
			ConfigPinned: configOK, Grade: grade,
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
	report.EvidenceDigest = coverageEvidenceDigest(report)
	return report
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
	for _, suffix := range []string{"_SECRET", "_TOKEN", "_API_KEY", "_PRIVATE_KEY", "_PASSWORD", "_PASSWD"} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return upper == "AWS_SECRET_ACCESS_KEY"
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
