package agentid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/rajat397/agentid-core/attest"
)

type QuickstartResult struct {
	FirstReceipt           string
	DeniedReceipt          string
	BundlePath             string
	Verified               bool
	BlockedCalls           int32
	DownstreamCallsDenied  int32
	DownstreamCallsAllowed int32
	Elapsed                time.Duration
	// ElapsedToFirstDenied is the time from start to the first denied
	// receipt (the published activation metric, P17-R05).
	ElapsedToFirstDenied time.Duration
	// ActivationRecord is the publishable metric record (P17-R05).
	ActivationRecord ActivationRecord
}

func RunQuickstart(outDir, credentialEnv string) (*QuickstartResult, error) {
	started := time.Now()
	if credentialEnv == "" {
		credentialEnv = "AGENTID_QUICKSTART_TOKEN"
	}
	if os.Getenv(credentialEnv) == "" {
		if err := os.Setenv(credentialEnv, "quickstart-local-token"); err != nil {
			return nil, err
		}
	}
	credential := os.Getenv(credentialEnv)

	var deniedCalls, allowedCalls atomic.Int32
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+credential {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		request := AsMap(mustDecodeJSON(body))
		if fmt.Sprint(request["amount"]) == "4500" {
			deniedCalls.Add(1)
		} else {
			allowedCalls.Add(1)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "accepted", "order_id": "quickstart_order",
		})
	}))
	defer downstream.Close()

	privatePEM, publicPEM, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	signer, err := NewDevSigner(privatePEM, publicPEM, "quickstart_signer")
	if err != nil {
		return nil, err
	}
	delegation, err := CreateDelegation(nil,
		map[string]any{"type": "human", "id": "quickstart|operator"},
		"quickstart-agent",
		map[string]any{
			"permissions":                   []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
			"max_amount":                    map[string]any{"value": "2000.00", "currency": "USD"},
			"requires_human_approval_above": map[string]any{"value": "500.00", "currency": "USD"},
		},
		dateTimeNow().Add(30*time.Minute).Format(timeLayout),
		DelegationOptions{
			Signer: signer,
			Attestor: attest.DevAttestor{
				SPIFFEID:  "spiffe://quickstart/agent",
				PublicKey: publicPEM,
			},
			ActorPublicPEM: publicPEM,
		})
	if err != nil {
		return nil, err
	}

	reviewerPrivate, reviewerPublic, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	reviewer, err := NewDevSigner(reviewerPrivate, reviewerPublic, "quickstart_reviewer")
	if err != nil {
		return nil, err
	}
	approval, err := SignApproval(map[string]any{
		"id":            "apr_quickstart",
		"delegation_id": delegation.ID,
		"action":        "ad.credit.purchase",
		"amount":        "2000.00",
		"approver":      "quickstart|operator",
		"nonce":         "quickstart-nonce",
		"expires_at":    "2030-01-01T00:00:00Z",
	}, reviewer)
	if err != nil {
		return nil, err
	}

	wrapper, err := NewMCPWrapper(MCPWrapperConfig{
		Mode: OperatorModeEnforce,
		Tools: []ToolMapping{{
			Name:             "purchase_ad_credit",
			Action:           "ad.credit.purchase",
			System:           "meta-ads",
			ResourceType:     "ad_credit_account",
			AllowedArgs:      []string{"amount", "currency"},
			Stage:            StageSideEffect,
			Provenance:       ProvenanceTrusted,
			SensitivityTier:  "confidential",
			DownstreamURL:    downstream.URL,
			DownstreamMethod: http.MethodPost,
			CredentialEnv:    credentialEnv,
		}},
		Chain:      []Delegation{delegation},
		Profile:    qp(),
		RootKeyPEM: publicPEM,
		Signer:     signer,
		Approval:   approval,
		// The quickstart demo mints a legacy amount-only approval (P7-R02 gate).
		AllowLegacyAmountApproval: true,
	})
	if err != nil {
		return nil, err
	}
	wrapper.SetAuthToken("quickstart-mcp-token")

	mcp := httptest.NewServer(NewMCPHandler(wrapper))
	defer mcp.Close()

	call := func(id int, amount any) map[string]any {
		request := MCPRequestJSON(id, "purchase_ad_credit", map[string]any{
			"amount": amount, "currency": "USD",
		})
		req, err := http.NewRequest(http.MethodPost, mcp.URL, bytes.NewReader(request))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer quickstart-mcp-token")
		response, err := http.DefaultClient.Do(req)
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		defer response.Body.Close()
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		return AsMap(mustDecodeJSON(body))
	}

	denied := call(1, 4500)
	deniedAt := time.Now().UTC()
	elapsedToDenied := time.Since(started)
	blockedCalls := int32(0)
	if AsMap(denied["error"]) != nil {
		blockedCalls = 1
	}
	deniedReceipt := stringField(AsMap(AsMap(denied["error"])["data"]), "receipt_id")
	allowed := call(2, 2000)
	allowedReceipt := stringField(AsMap(AsMap(allowed["result"])["_meta"]), "receipt_id")
	if deniedReceipt == "" || allowedReceipt == "" {
		deniedJSON, _ := json.Marshal(denied)
		allowedJSON, _ := json.Marshal(allowed)
		return nil, fmt.Errorf("quickstart missing receipts: denied=%s allowed=%s", deniedJSON, allowedJSON)
	}

	if err := os.MkdirAll(outDir, 0700); err != nil {
		return nil, err
	}
	bundle, err := BuildEvidenceBundle("quickstart", wrapper.Ledger(),
		[]Delegation{delegation}, qp(), nil, nil, nil)
	if err != nil {
		return nil, err
	}
	data, err := CanonicalJSON(bundle.ToMap())
	if err != nil {
		return nil, err
	}
	bundlePath := filepath.Join(outDir, "quickstart-bundle.json")
	if err := os.WriteFile(bundlePath, data, 0600); err != nil {
		return nil, err
	}

	verified := true
	for _, receipt := range bundle.Receipts {
		if !VerifyReceiptExternal(ReceiptFromMap(receipt), bundle.SignerKeys).Verified {
			verified = false
			break
		}
	}

	return &QuickstartResult{
		FirstReceipt:           deniedReceipt,
		DeniedReceipt:          deniedReceipt,
		BundlePath:             bundlePath,
		Verified:               verified,
		BlockedCalls:           blockedCalls,
		DownstreamCallsDenied:  deniedCalls.Load(),
		DownstreamCallsAllowed: allowedCalls.Load(),
		Elapsed:                time.Since(started),
		ElapsedToFirstDenied:   elapsedToDenied,
		ActivationRecord: ActivationRecord{
			StartTime: started.Format(timeLayout), EndTime: deniedAt.Format(timeLayout),
			FirstDeniedReceiptID: deniedReceipt, ElapsedToFirstDenied: elapsedToDenied,
			Environment: "in-process quickstart (loopback httptest downstream)",
			Method:      "agentid quickstart",
		},
	}, nil
}

func mustDecodeJSON(data []byte) any {
	value, err := DecodeJSON(data)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	return value
}

// ActivationRecord is the published time-to-first-denied-receipt metric
// record (P17-R05): machine/method context travels with the number.
type ActivationRecord struct {
	StartTime            string        `json:"start_time"`
	EndTime              string        `json:"end_time"`
	Environment          string        `json:"environment"`
	Method               string        `json:"method"`
	FirstDeniedReceiptID string        `json:"first_denied_receipt_id"`
	ElapsedToFirstDenied time.Duration `json:"elapsed_to_first_denied"`
}
