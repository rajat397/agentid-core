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
	Principal       map[string]any    `json:"principal"`
	Environment     string            `json:"environment,omitempty"`
	Allow           MandateAllow      `json:"allow"`
	RequireApproval []MandateApproval `json:"require_approval,omitempty"`
	Deny            []string          `json:"deny,omitempty"`
	ExpiresAt       string            `json:"expires_at"`
	SessionScope    string            `json:"session_scope,omitempty"`
	Version         int               `json:"version,omitempty"`
	Promoted        *PromotionRecord  `json:"promoted,omitempty"`
	RetentionYears  int               `json:"retention_years,omitempty"`
}

// PromotionRecord is the sign-off evidence stamped onto a promoted
// mandate version (design §4.11): who approved, to which stage, on the
// basis of how many chain-verified receipts.
type PromotionRecord struct {
	Stage           string `json:"stage"`
	Approver        string `json:"approver"`
	CoApprover      string `json:"co_approver,omitempty"`
	PromotedAt      string `json:"promoted_at"`
	CanaryUntil     string `json:"canary_until,omitempty"`
	Receipts        int    `json:"receipts"`
	SinkHead        string `json:"sink_head"`
	ShadowReportSHA string `json:"shadow_report_sha256,omitempty"`
}

type MandateAllow struct {
	Systems []string    `json:"systems"`
	Effects []string    `json:"effects,omitempty"`
	Caps    MandateCaps `json:"caps,omitempty"`
}

type MandateCaps struct {
	MaxAmount       *MandateAmount `json:"max_amount,omitempty"`
	MonthlySpendUSD string         `json:"monthly_spend_usd,omitempty"`
}

type MandateAmount struct {
	Value    string `json:"value"`
	Currency string `json:"currency,omitempty"`
}

type MandateApproval struct {
	Action   string `json:"action,omitempty"`
	Effect   string `json:"effect,omitempty"`
	AboveUSD string `json:"above_usd,omitempty"`
	Approver string `json:"approver,omitempty"`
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
	mandateData, err := os.ReadFile(mandatePath)
	if err != nil {
		return "", nil, err
	}
	mandate, envelope, err := readMandateFile(mandatePath, mandateData)
	if err != nil {
		return "", nil, err
	}
	if err := validateMandate(&mandate); err != nil {
		return "", nil, err
	}
	signedVerified := false
	var signWarnings []string
	if envelope != nil {
		if opts.RequireSigned || opts.TrustedSignerPub != "" {
			if opts.TrustedSignerPub == "" {
				return "", nil, errors.New("mandate signing: --require-signed needs --trusted-signer <pub.pem>")
			}
			if err := verifyMandateEnvelope(envelope, opts.TrustedSignerPub); err != nil {
				return "", nil, err
			}
			signedVerified = true
		} else {
			signWarnings = append(signWarnings, "signed mandate present but no --trusted-signer; signature NOT verified")
		}
	} else if opts.RequireSigned {
		return "", nil, errors.New("unsigned mandate rejected (--require-signed)")
	}
	var tools []ToolMapping
	if toolsPath != "" {
		toolData, err := os.ReadFile(toolsPath)
		if err != nil {
			return "", nil, err
		}
		if err := json.Unmarshal(toolData, &tools); err != nil {
			return "", nil, fmt.Errorf("tools: %w", err)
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
	warnings, constraints, err := mandateConstraints(&mandate, tools)
	if err != nil {
		return "", nil, err
	}
	delegation, err := CreateDelegation(nil, mandate.Principal, mandate.AgentID, constraints,
		mandate.ExpiresAt, DelegationOptions{
			Signer: signer,
			Attestor: attest.DevAttestor{
				SPIFFEID:  "spiffe://example.trust/agent/" + mandate.AgentID,
				PublicKey: signerPublicPEM(signer),
			},
		})
	if err != nil {
		return "", nil, err
	}
	delegationLine, err := CanonicalJSON(delegation.ToMap())
	if err != nil {
		return "", nil, err
	}
	profileDoc := ExampleProfile().document()
	profileData, err := CanonicalJSON(profileDoc)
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
	}
	configData, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return "", nil, err
	}
	mandateCanonical, err := canonicalMandateMap(&mandate)
	if err != nil {
		return "", nil, err
	}
	mandateCanonJSON, err := CanonicalJSON(mandateCanonical)
	if err != nil {
		return "", nil, err
	}
	mandateHash := sha256.Sum256(mandateCanonJSON)
	digestInput := map[string]any{
		"mandate":     mandateCanonical,
		"subject":     mandate.Principal,
		"actor_id":    mandate.AgentID,
		"expires_at":  mandate.ExpiresAt,
		"constraints": constraints,
		"profile":     profileDoc,
		"tools":       tools,
	}
	digestData, err := CanonicalJSON(digestInput)
	if err != nil {
		return "", nil, err
	}
	digestSum := sha256.Sum256(digestData)
	bundleDigest := hex.EncodeToString(digestSum[:])
	warnings = append(signWarnings, warnings...)
	bundle := map[string]any{
		"compiler":        "v1",
		"bundle_digest":   bundleDigest,
		"mandate_sha256":  hex.EncodeToString(mandateHash[:]),
		"agent_id":        mandate.AgentID,
		"tools":           len(tools),
		"approvals":       mandate.RequireApproval,
		"retention_years": mandate.RetentionYears,
		"warnings":        warnings,
		"mandate_signed":  signedVerified,
		"generated_by":    "agentid compile",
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
	}
	for _, w := range writes {
		if err := os.WriteFile(filepath.Join(absOut, w.name), w.data, 0o644); err != nil {
			return "", nil, err
		}
	}
	if _, err := LoadMCPWrapper(filepath.Join(absOut, "mcp.json")); err != nil {
		return "", nil, fmt.Errorf("compiled bundle does not load: %w", err)
	}
	return bundleDigest, warnings, nil
}

// mandateConstraints derives delegation constraints from the mandate and
// stamps budget keys onto tools when a monthly cap applies. Denied
// actions lose their permission (calls still deny with receipts);
// tools outside allow.systems get no permission either.
func mandateConstraints(mandate *Mandate, tools []ToolMapping) ([]string, map[string]any, error) {
	allowedSystems := map[string]bool{}
	for _, s := range mandate.Allow.Systems {
		allowedSystems[s] = true
	}
	denied := map[string]bool{}
	for _, a := range mandate.Deny {
		denied[a] = true
	}
	seenPerm := map[string]bool{}
	permissions := []any{}
	var warnings []string
	for i := range tools {
		tool := &tools[i]
		if denied[tool.Action] {
			warnings = append(warnings, fmt.Sprintf("deny overrides tool %q permission (%s)", tool.Name, tool.Action))
			continue
		}
		if !allowedSystems[tool.System] {
			warnings = append(warnings, fmt.Sprintf("tool %q system %q not in mandate allow.systems — no permission granted", tool.Name, tool.System))
			continue
		}
		key := tool.Action + "|" + tool.System
		if !seenPerm[key] {
			seenPerm[key] = true
			permissions = append(permissions, map[string]any{"action": tool.Action, "system": tool.System})
		}
		if mandate.Allow.Caps.MonthlySpendUSD != "" && tool.BudgetKey == "" {
			tool.BudgetKey = mandate.AgentID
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
	// Caps are emitted as typed predicates scoped to amount-bearing
	// (spend) actions only — legacy global sugar would fail-closed every
	// amount-less read. Scoping rule: tools whose allowed_args carry
	// "amount" and which received a permission.
	spendActions := []string{}
	seenSpend := map[string]bool{}
	for _, tool := range tools {
		if !allowedSystems[tool.System] || denied[tool.Action] {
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
	if len(spendActions) > 0 {
		var predicates []any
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
		}
		if mandate.Allow.Caps.MonthlySpendUSD != "" {
			predicates = append(predicates, map[string]any{
				"type": "sum_max", "path": "/attributes/amount",
				"max": mandate.Allow.Caps.MonthlySpendUSD, "key": mandate.AgentID,
				"period_seconds": 2592000, "actions": actionList(),
			})
		}
		for _, entry := range mandate.RequireApproval {
			if entry.AboveUSD != "" {
				predicates = append(predicates, map[string]any{
					"type": "cosign_above", "path": "/attributes/amount",
					"value": entry.AboveUSD, "actions": actionList(),
				})
				break
			}
		}
		if len(predicates) > 0 {
			constraints["predicates"] = predicates
		}
	} else if mandate.Allow.Caps.MaxAmount != nil || mandate.Allow.Caps.MonthlySpendUSD != "" {
		warnings = append(warnings, "mandate caps ignored: no amount-bearing tools in allow.systems")
	}
	if len(constraints) == 1 && len(permissions) == 0 {
		warnings = append(warnings, "mandate compiles to zero permissions — every call will deny")
	}
	return warnings, constraints, nil
}

func validateMandate(m *Mandate) error {
	if strings.TrimSpace(m.AgentID) == "" {
		return errors.New("mandate: agent_id is required")
	}
	if stringField(m.Principal, "id") == "" {
		return errors.New("mandate: principal.id is required")
	}
	if len(m.Allow.Systems) == 0 {
		return errors.New("mandate: allow.systems must be non-empty")
	}
	for _, e := range m.Allow.Effects {
		if !mandateEffects[e] {
			return fmt.Errorf("mandate: unknown effect %q (allowed: read, write, spend, deploy, delete, export, privilege)", e)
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
