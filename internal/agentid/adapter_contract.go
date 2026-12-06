package agentid

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

type AdapterScenarioResult struct {
	Pass      bool
	Reason    string
	ReceiptID string
}

type adapterScenarioConfig struct {
	downstreamURL   string
	credentialEnv   string
	schema          any
	audience        string
	revoked         bool
	requireApproval bool
	provenance      string
}

type adapterScenario struct {
	wrapper       *MCPWrapper
	ledger        *Ledger
	workflow      *ApprovalWorkflow
	mapping       ToolMapping
	delegation    Delegation
	receiptSigner Signer
	rootPub       []byte
	reviewer      Signer
}

func newAdapterScenario(config adapterScenarioConfig) (*adapterScenario, error) {
	rootPrivate, rootPublic, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	rootSigner, err := NewDevSigner(rootPrivate, rootPublic, "adapter_root")
	if err != nil {
		return nil, err
	}
	receiptPrivate, receiptPublic, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	receiptSigner, err := NewDevSigner(receiptPrivate, receiptPublic, "adapter_receipt")
	if err != nil {
		return nil, err
	}
	reviewerPrivate, reviewerPublic, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	reviewer, err := NewDevSigner(reviewerPrivate, reviewerPublic, "adapter_reviewer")
	if err != nil {
		return nil, err
	}
	statusIndex := 0
	statusURI := "https://example.invalid/status"
	constraints := map[string]any{
		"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
		"max_amount":  map[string]any{"value": "2000.00", "currency": "USD"},
	}
	if config.audience != "" {
		constraints["aud"] = config.audience
	}
	if config.requireApproval {
		constraints["requires_human_approval_above"] = map[string]any{"value": "500.00", "currency": "USD"}
	}
	options := DelegationOptions{
		Signer: rootSigner,
		Attestor: attest.DevAttestor{
			SPIFFEID:  "spiffe://adapter-contract/agent",
			PublicKey: rootPublic,
		},
	}
	if config.revoked {
		options.StatusIdx = &statusIndex
		options.StatusURI = statusURI
	}
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "adapter-contract|operator"},
		"adapter-contract-agent", constraints,
		dateTimeNow().Add(30*time.Minute).Format(timeLayout), options)
	if err != nil {
		return nil, err
	}
	provenance := config.provenance
	if provenance == "" {
		provenance = ProvenanceTrusted
	}
	mapping := ToolMapping{
		Name: "purchase_ad_credit", Action: "ad.credit.purchase", System: "meta-ads",
		ResourceType: "ad_credit_account", ResourceIDField: "account_id",
		AllowedArgs: []string{"amount", "currency", "account_id", "aud"},
		Stage:       StageSideEffect, Provenance: provenance,
		SensitivityTier: "confidential", BudgetKey: "ad_spend",
		DownstreamURL: config.downstreamURL, DownstreamMethod: "POST",
		CredentialEnv: config.credentialEnv, ToolSchema: config.schema,
	}
	ledger := &Ledger{}
	workflow := NewApprovalWorkflow()
	profile := ExampleProfile()
	profile.RequireApprovalForSideEffect = false
	if provenance != ProvenanceTrusted {
		profile.RequireTrustedProvenance = true
	}
	wrapperConfig := MCPWrapperConfig{
		Mode: OperatorModeEnforce, Tools: []ToolMapping{mapping},
		Chain: []Delegation{delegation}, Profile: profile,
		RootKeyPEM: rootPublic, Signer: receiptSigner, Ledger: ledger,
		ApprovalWorkflow: workflow,
	}
	if config.revoked {
		now := int(time.Now().Unix())
		token, err := BuildStatusToken(statusURI, []int{StatusRevoked}, rootSigner, now, now+300, 300)
		if err != nil {
			return nil, err
		}
		wrapperConfig.StatusToken = token
		wrapperConfig.StatusKeys = rootSigner.PublicKeys()
	}
	wrapper, err := NewMCPWrapper(wrapperConfig)
	if err != nil {
		return nil, err
	}
	return &adapterScenario{
		wrapper: wrapper, ledger: ledger, workflow: workflow,
		mapping: mapping, delegation: delegation,
		receiptSigner: receiptSigner, rootPub: rootPublic, reviewer: reviewer,
	}, nil
}

func (s *adapterScenario) call(arguments map[string]any) map[string]any {
	return s.wrapper.HandleRPC(context.Background(), map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "purchase_ad_credit", "arguments": arguments},
	})
}

func rpcReceiptID(response map[string]any) string {
	if result := AsMap(response["result"]); result != nil {
		if meta := AsMap(result["_meta"]); meta != nil {
			return stringField(meta, "receipt_id")
		}
	}
	if errObject := AsMap(response["error"]); errObject != nil {
		return stringField(AsMap(errObject["data"]), "receipt_id")
	}
	return ""
}

func rpcMessage(response map[string]any) string {
	if errObject := AsMap(response["error"]); errObject != nil {
		return stringField(errObject, "message")
	}
	return ""
}

func adapterSchemaV1() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"account_id": map[string]any{"type": "string"},
			"amount":     map[string]any{"type": "string"},
			"currency":   map[string]any{"type": "string"},
		},
		"required": []any{"account_id", "amount", "currency"},
	}
}

func adapterSchemaV2() map[string]any {
	schema := adapterSchemaV1()
	properties := AsMap(schema["properties"])
	properties["priority"] = map[string]any{"type": "string"}
	schema["properties"] = properties
	schema["required"] = []any{"account_id", "amount", "currency", "priority"}
	return schema
}

func RunAdapterContractScenarios(downstreamURL, credentialEnv, credentialValue string) (map[string]AdapterScenarioResult, error) {
	return RunAdapterContractScenariosWithManifest(downstreamURL, credentialEnv, credentialValue, "")
}

func RunAdapterContractScenariosWithManifest(downstreamURL, credentialEnv, credentialValue, manifestPath string) (map[string]AdapterScenarioResult, error) {
	results := map[string]AdapterScenarioResult{}
	fail := func(name, reason string) {
		results[name] = AdapterScenarioResult{Pass: false, Reason: reason}
	}
	pass := func(name, receiptID string) {
		results[name] = AdapterScenarioResult{Pass: true, Reason: "ok", ReceiptID: receiptID}
	}

	allow, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(),
	})
	if err != nil {
		return nil, err
	}
	response := allow.call(map[string]any{"account_id": "acct", "amount": "100.00", "currency": "USD"})
	allowResult, resultErr := CanonicalJSON(response)
	if resultErr != nil {
		return nil, resultErr
	}
	if AsMap(response["error"]) != nil {
		fail("allow", rpcMessage(response))
	} else if receiptID := rpcReceiptID(response); receiptID == "" {
		fail("allow", "allowed response has no receipt id")
	} else {
		pass("allow", receiptID)
	}

	overCap, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(),
	})
	if err != nil {
		return nil, err
	}
	response = overCap.call(map[string]any{"account_id": "acct", "amount": "3000.00", "currency": "USD"})
	if AsMap(response["error"]) == nil {
		fail("over-cap denial", "over-cap call was allowed")
	} else {
		pass("over-cap denial", rpcReceiptID(response))
	}

	audience, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(), audience: "rp1",
	})
	if err != nil {
		return nil, err
	}
	response = audience.call(map[string]any{
		"account_id": "acct", "amount": "100.00", "currency": "USD", "aud": "rp2",
	})
	if AsMap(response["error"]) == nil {
		fail("wrong audience", "wrong audience call was allowed")
	} else {
		pass("wrong audience", rpcReceiptID(response))
	}

	revoked, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(), revoked: true,
	})
	if err != nil {
		return nil, err
	}
	response = revoked.call(map[string]any{"account_id": "acct", "amount": "100.00", "currency": "USD"})
	if AsMap(response["error"]) == nil {
		fail("revoked identity", "revoked identity call was allowed")
	} else {
		pass("revoked identity", rpcReceiptID(response))
	}

	injected, err := newAdapterScenario(adapterScenarioConfig{
		schema: adapterSchemaV1(),
	})
	if err != nil {
		return nil, err
	}
	response = injected.call(map[string]any{
		"account_id": "acct", "amount": "100.00", "currency": "USD",
		"provenance": ProvenanceUntrusted,
	})
	if AsMap(response["error"]) != nil {
		fail("injected tool output", rpcMessage(response))
	} else if len(injected.ledger.Receipts) == 0 {
		fail("injected tool output", "no receipt emitted")
	} else {
		receiptJSON, err := CanonicalJSON(injected.ledger.Receipts[len(injected.ledger.Receipts)-1].ToMap())
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(receiptJSON), string(ProvenanceUntrusted)) {
			fail("injected tool output", "agent-supplied untrusted provenance entered the receipt")
		} else {
			results["injected tool output"] = AdapterScenarioResult{
				Pass: true, Reason: "agent-supplied untrusted provenance cannot override operator mapping; trusted provenance preserved",
				ReceiptID: rpcReceiptID(response),
			}
		}
	}

	drift, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(), requireApproval: true,
	})
	if err != nil {
		return nil, err
	}
	initial := drift.call(map[string]any{"account_id": "acct", "amount": "2000.00", "currency": "USD"})
	approvalID := stringField(AsMap(AsMap(initial["error"])["data"]), "approval_request_id")
	if approvalID == "" {
		fail("schema drift", "approval request was not raised")
	} else if _, err := drift.workflow.Review(approvalID, true, drift.reviewer, "approve v1"); err != nil {
		fail("schema drift", err.Error())
	} else {
		drift.mapping.ToolSchema = adapterSchemaV2()
		wrapper, err := NewMCPWrapper(MCPWrapperConfig{
			Mode: OperatorModeEnforce, Tools: []ToolMapping{drift.mapping},
			Chain: []Delegation{drift.delegation}, Profile: noSideEffectApprovalProfile(),
			RootKeyPEM: drift.rootPub, Signer: drift.receiptSigner,
			Ledger: drift.ledger, ApprovalWorkflow: drift.workflow,
		})
		if err != nil {
			fail("schema drift", err.Error())
		} else {
			response = wrapper.HandleRPC(context.Background(), map[string]any{
				"jsonrpc": "2.0", "id": 2, "method": "tools/call",
				"params": map[string]any{"name": "purchase_ad_credit", "arguments": map[string]any{
					"account_id": "acct", "amount": "2000.00", "currency": "USD", "approval_request_id": approvalID,
				}},
			})
			if message := rpcMessage(response); !strings.Contains(message, "schema drift") {
				fail("schema drift", "schema drift was not denied: "+message)
			} else {
				pass("schema drift", rpcReceiptID(response))
			}
		}
	}

	offline, err := newAdapterScenario(adapterScenarioConfig{schema: adapterSchemaV1()})
	if err != nil {
		return nil, err
	}
	response = offline.call(map[string]any{"account_id": "acct", "amount": "100.00", "currency": "USD"})
	if AsMap(response["error"]) != nil {
		fail("offline verify", rpcMessage(response))
	} else if problems := offline.ledger.VerifyChain(nil); len(problems) > 0 {
		fail("offline verify", strings.Join(problems, "; "))
	} else {
		bundle, err := BuildEvidenceBundle("adapter-contract", offline.ledger,
			[]Delegation{offline.delegation}, noSideEffectApprovalProfile(), nil, nil, nil)
		if err != nil {
			fail("offline verify", err.Error())
		} else if problems := VerifyEvidenceBundle(bundle); len(problems) > 0 {
			fail("offline verify", strings.Join(problems, "; "))
		} else {
			pass("offline verify", rpcReceiptID(response))
		}
	}

	hygiene, err := newAdapterScenario(adapterScenarioConfig{
		downstreamURL: downstreamURL, credentialEnv: credentialEnv, schema: adapterSchemaV1(),
	})
	if err != nil {
		return nil, err
	}
	mappingJSON, err := CanonicalJSON(hygiene.mapping)
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(mappingJSON), credentialValue) {
		fail("credential hygiene", "credential value appears in adapter mapping")
	} else if strings.Contains(string(allowResult), credentialValue) {
		fail("credential hygiene", "credential value appears in decision result")
	} else if len(allow.ledger.Receipts) > 0 {
		receiptJSON, err := CanonicalJSON(allow.ledger.Receipts[0].ToMap())
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(receiptJSON), credentialValue) {
			fail("credential hygiene", "credential value appears in receipt")
		} else {
			pass("credential hygiene", "")
		}
	} else {
		pass("credential hygiene", "")
	}

	if manifestPath != "" {
		manifestData, err := os.ReadFile(manifestPath)
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(manifestData), credentialValue) {
			fail("credential hygiene", "credential value appears in adapter manifest")
		}
	}

	return results, nil
}

func noSideEffectApprovalProfile() Profile { p := ExampleProfile(); p.RequireApprovalForSideEffect = false; return p }
