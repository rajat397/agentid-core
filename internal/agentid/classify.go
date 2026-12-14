package agentid

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// Behavior-derived classification (design target-completion-design.md
// §4.6): evidence comes from verified receipts (result receipts record the
// downstream method), never from tool names or server annotations.
// Classification raises a stage automatically but can only LOWER one
// through a signed operator decision with explicit confirmation.

const minClassificationSamples = 20

type ClassificationProposal struct {
	Tool          string   `json:"tool"`
	Action        string   `json:"action,omitempty"`
	DeclaredStage string   `json:"declared_stage"`
	ProposedStage string   `json:"proposed_stage"`
	Calls         int      `json:"calls"`
	Methods       []string `json:"methods,omitempty"`
	Mutating      int      `json:"mutating"`
	Failed        int      `json:"failed,omitempty"`
	Reason        string   `json:"reason"`
}

type ClassificationReport struct {
	SchemaVersion int                      `json:"schema_version"`
	Receipts      int                      `json:"receipts"`
	Proposals     []ClassificationProposal `json:"proposals"`
	Signature     *Signature               `json:"signature,omitempty"`
}

func (r ClassificationReport) unsigned() map[string]any {
	out := map[string]any{
		"schema_version": r.SchemaVersion,
		"receipts":       r.Receipts,
		"proposals":      r.Proposals,
	}
	return normalizeSignedMap(out)
}

func maxStage(a, b string) string {
	if stageRank[a] >= stageRank[b] {
		return a
	}
	return b
}

// ClassifyProposals derives one proposal per configured tool from result
// receipts. A stage only ever goes up without a signed decision: mutating
// methods or failures raise to at least side_effect; a read floor requires
// at least minClassificationSamples clean calls.
func ClassifyProposals(ledger *Ledger, tools []ToolMapping) ClassificationReport {
	report := ClassificationReport{SchemaVersion: 1, Receipts: len(ledger.Receipts)}
	for _, tool := range tools {
		methods := map[string]bool{}
		calls, mutating, failed := 0, 0, 0
		for _, receipt := range ledger.Receipts {
			if receipt.Action != tool.Action {
				continue
			}
			if _, isResult := receipt.Outcome["downstream_status"]; !isResult {
				continue
			}
			calls++
			method := strings.ToUpper(stringField(receipt.Outcome, "downstream_method"))
			if method != "" {
				methods[method] = true
			}
			switch method {
			case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
				mutating++
			}
			if stringField(receipt.Outcome, "status") == "failed" {
				failed++
			}
		}
		proposed := tool.Stage
		reason := "no downstream evidence: declared stage kept"
		switch {
		case calls == 0:
		case mutating > 0:
			proposed = maxStage(tool.Stage, StageSideEffect)
			reason = fmt.Sprintf("%d of %d downstream calls used a mutating method", mutating, calls)
		case failed > 0:
			proposed = maxStage(tool.Stage, StageSideEffect)
			reason = fmt.Sprintf("%d of %d downstream calls failed", failed, calls)
		case calls >= minClassificationSamples:
			proposed = maxStage(tool.Stage, StageRead)
			reason = fmt.Sprintf("%d calls, no mutation observed", calls)
		default:
			reason = fmt.Sprintf("%d calls (< %d): declared stage kept", calls, minClassificationSamples)
		}
		methodList := make([]string, 0, len(methods))
		for method := range methods {
			methodList = append(methodList, method)
		}
		sort.Strings(methodList)
		report.Proposals = append(report.Proposals, ClassificationProposal{
			Tool: tool.Name, Action: tool.Action, DeclaredStage: tool.Stage,
			ProposedStage: proposed, Calls: calls, Methods: methodList,
			Mutating: mutating, Failed: failed, Reason: reason,
		})
	}
	return report
}

// SignClassification signs the proposal report (refusing double signing).
func SignClassification(report *ClassificationReport, signer Signer) error {
	if report == nil || signer == nil {
		return errors.New("classify: nil report or signer")
	}
	if report.Signature != nil {
		return errors.New("classify: report is already signed")
	}
	signature, err := signer.Sign(report.unsigned())
	if err != nil {
		return err
	}
	report.Signature = &signature
	return nil
}

// ApplyClassification verifies the signed report against an explicitly
// trusted key and applies the proposed stages to a copy of the tools.
// Lowering a stage requires the tool to be explicitly confirmed.
func ApplyClassification(report ClassificationReport, trustedPublicPEM string, tools []ToolMapping, confirmLower map[string]bool) ([]ToolMapping, error) {
	if report.Signature == nil {
		return nil, errors.New("classify: report is not signed")
	}
	if trustedPublicPEM == "" {
		return nil, errors.New("classify: a trusted signer key is required")
	}
	if !VerifySignature(report.Signature.Alg, trustedPublicPEM, report.unsigned(), report.Signature.Value) {
		return nil, errors.New("classify: report signature invalid (or key untrusted)")
	}
	updated := make([]ToolMapping, len(tools))
	copy(updated, tools)
	index := map[string]int{}
	for i, tool := range updated {
		index[tool.Name] = i
	}
	for _, proposal := range report.Proposals {
		i, ok := index[proposal.Tool]
		if !ok {
			return nil, fmt.Errorf("classify: proposal names unknown tool %q", proposal.Tool)
		}
		if proposal.Action != "" && proposal.Action != updated[i].Action {
			return nil, fmt.Errorf("classify: proposal for %q names action %q but the registry has %q", proposal.Tool, proposal.Action, updated[i].Action)
		}
		if !StageIsValid(proposal.ProposedStage) {
			return nil, fmt.Errorf("classify: proposal for %q has invalid stage %q", proposal.Tool, proposal.ProposedStage)
		}
		if proposal.ProposedStage == updated[i].Stage {
			continue
		}
		if stageRank[proposal.ProposedStage] < stageRank[updated[i].Stage] && !confirmLower[proposal.Tool] {
			return nil, fmt.Errorf("classify: lowering %q from %s to %s requires explicit confirmation", proposal.Tool, updated[i].Stage, proposal.ProposedStage)
		}
		updated[i].Stage = proposal.ProposedStage
	}
	return updated, nil
}
