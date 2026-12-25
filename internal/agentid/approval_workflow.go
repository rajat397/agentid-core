package agentid

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ApprovalRequest is a reviewable obligation raised by the PEP.
type ApprovalRequest struct {
	ID                 string         `json:"id"`
	Action             string         `json:"action"`
	System             string         `json:"system"`
	DelegationID       string         `json:"delegation_id"`
	EnvelopeDigest     string         `json:"envelope_digest"`
	ToolSchemaDigest   string         `json:"tool_schema_digest,omitempty"`
	ToolManifestDigest string         `json:"tool_manifest_digest,omitempty"`
	Obligation         string         `json:"obligation"`
	Reason             string         `json:"reason"`
	Notes              string         `json:"notes,omitempty"`
	Status             string         `json:"status"`
	CreatedAt          string         `json:"created_at"`
	ExpiresAt          string         `json:"expires_at"`
	Approval           map[string]any `json:"approval,omitempty"`
}

func (r ApprovalRequest) ToMap() map[string]any {
	return map[string]any{
		"id": r.ID, "action": r.Action, "system": r.System,
		"delegation_id": r.DelegationID, "envelope_digest": r.EnvelopeDigest,
		"tool_schema_digest": r.ToolSchemaDigest, "tool_manifest_digest": r.ToolManifestDigest,
		"obligation": r.Obligation, "reason": r.Reason, "notes": r.Notes, "approval": r.Approval, "status": r.Status,
		"created_at": r.CreatedAt, "expires_at": r.ExpiresAt,
	}
}

// ApprovalWorkflow is the caller-owned review queue for obligations the PEP
// already enforces. It never relaxes policy; it only issues signed evidence.
type ApprovalWorkflow struct {
	mu       sync.Mutex
	requests map[string]*ApprovalRequest
	durable  *DurableApprovalStore
	counter  int
	// StatusCheck, when set, is the uniform live-status contract consulted
	// before an approval is granted. An error fails closed.
	StatusCheck func() error
}

func NewDurableApprovalWorkflow(dir string) *ApprovalWorkflow {
	w := &ApprovalWorkflow{requests: map[string]*ApprovalRequest{}, durable: NewDurableApprovalStore(dir)}
	// Preload persisted requests so a restarted process can still Get /
	// Review / Consume approvals issued before the restart; restore the
	// id counter past every persisted id to avoid collisions.
	for _, req := range w.durable.LoadAllRequests() {
		// Structural expiry at load (P4-R01): an expiry-less persisted
		// request is not admitted back into the workflow.
		if _, err := structuralExpiry(req.ExpiresAt); err != nil {
			continue
		}
		r := req
		w.requests[r.ID] = &r
		if n := requestIDNumber(r.ID); n > w.counter {
			w.counter = n
		}
	}
	return w
}

func requestIDNumber(id string) int {
	idx := strings.LastIndex(id, "_")
	if idx < 0 {
		return 0
	}
	n, err := strconv.Atoi(id[idx+1:])
	if err != nil {
		return 0
	}
	return n
}

// persistLocked snapshots a request to the durable store when configured.
// Callers hold w.mu; persistence failure is non-fatal to the in-memory
// workflow (the durable used-key still guards replay on Consume).
func (w *ApprovalWorkflow) persistLocked(req *ApprovalRequest) {
	if w.durable != nil && req != nil {
		_ = w.durable.SaveRequest(req)
	}
}

func NewApprovalWorkflow() *ApprovalWorkflow {
	return &ApprovalWorkflow{requests: map[string]*ApprovalRequest{}}
}

// Request creates a pending review item for an indeterminate decision.
func (w *ApprovalWorkflow) Request(action, system, delegationID, envelopeDigest,
	obligation, reason string) (*ApprovalRequest, error) {
	return w.RequestWithSchema(action, system, delegationID, envelopeDigest, "", "", obligation, reason)
}

func (w *ApprovalWorkflow) RequestWithSchema(action, system, delegationID, envelopeDigest,
	toolSchemaDigest, toolManifestDigest, obligation, reason string) (*ApprovalRequest, error) {
	if envelopeDigest == "" {
		return nil, errors.New("approval request needs an action envelope digest")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.counter++
	now := dateTimeNow()
	id := fmt.Sprintf("apr_req_%08d", w.counter)
	request := &ApprovalRequest{
		ID: id, Action: action, System: system, DelegationID: delegationID,
		EnvelopeDigest: envelopeDigest, ToolSchemaDigest: toolSchemaDigest, ToolManifestDigest: toolManifestDigest,
		Obligation: obligation, Reason: reason,
		Status: "pending", CreatedAt: now.Format(timeLayout),
		ExpiresAt: now.Add(15 * time.Minute).Format(timeLayout),
	}
	w.requests[id] = request
	w.persistLocked(request)
	return request, nil
}

// lookupLocked returns the in-memory request, falling back to the
// durable store on a miss (cross-restart visibility). Caller holds w.mu.
func (w *ApprovalWorkflow) lookupLocked(id string) (*ApprovalRequest, bool) {
	if req, ok := w.requests[id]; ok {
		return req, true
	}
	if w.durable != nil {
		if loaded, found := w.durable.LoadRequest(id); found {
			w.requests[id] = loaded
			return loaded, true
		}
	}
	return nil, false
}

// Get returns one request by id.
func (w *ApprovalWorkflow) Get(id string) (*ApprovalRequest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.lookupLocked(id)
	if !ok {
		return nil, errors.New("unknown approval request: " + id)
	}
	copy := *request
	return &copy, nil
}

// List returns requests with a given status (or all when empty).
func (w *ApprovalWorkflow) List(status string) []ApprovalRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []ApprovalRequest{}
	for _, request := range w.requests {
		if status == "" || request.Status == status {
			out = append(out, *request)
		}
	}
	return out
}

// Review approves or rejects a pending request. Approval produces a signed
// artifact bound to the request and the action envelope digest.
func (w *ApprovalWorkflow) Review(id string, approve bool,
	reviewer Signer, notes string) (*ApprovalRequest, error) {
	return w.ReviewWithAssertion(id, approve, reviewer, notes, nil)
}

// ReviewWithAssertion is Review plus an optional approver assertion (for
// example the verified OIDC issuer+subject). The assertion is part of the
// signed approval body (P5-R06), never unsigned notes.
func (w *ApprovalWorkflow) ReviewWithAssertion(id string, approve bool,
	reviewer Signer, notes string, assertion map[string]any) (*ApprovalRequest, error) {
	if approve && reviewer == nil {
		return nil, errors.New("approval requires a reviewer signer")
	}
	if approve && w.StatusCheck != nil {
		if err := w.StatusCheck(); err != nil {
			return nil, fmt.Errorf("approval refused: %w", err)
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.requests[id]
	if !ok {
		return nil, errors.New("unknown approval request: " + id)
	}
	if request.Status != "pending" {
		return nil, errors.New("approval request is not pending")
	}
	if !approve {
		request.Status = "rejected"
		w.persistLocked(request)
		return request, nil
	}
	// Structural expiry at issue (P4-R01): never mint an approval over an
	// expired or expiry-less request; approval expiry is enforced again at
	// use by the validator.
	expiry, expiryErr := structuralExpiry(request.ExpiresAt)
	if expiryErr != nil {
		return nil, fmt.Errorf("approval request expiry: %w", expiryErr)
	}
	if dateTimeNow().After(expiry) {
		return nil, errors.New("approval request expired")
	}
	// P5-R01/R04/R06: when a verified assertion (OIDC or channel) is present,
	// its subject is the approver identity (not the shared server-side
	// reviewer key id), so approver != actor and role lookup use the verified
	// identity. Key-only approval records the reviewer key id as its subject.
	if len(assertion) == 0 && reviewer != nil {
		assertion = map[string]any{"source": "key", "subject": reviewer.Kid()}
	}
	approverID := reviewer.Kid()
	if subject := stringField(assertion, "subject"); subject != "" {
		approverID = subject
	}
	approval := map[string]any{
		"id": "apr_" + request.ID, "delegation_id": request.DelegationID,
		"action": request.Action, "envelope_digest": request.EnvelopeDigest,
		"tool_schema_digest": request.ToolSchemaDigest, "tool_manifest_digest": request.ToolManifestDigest,
		"approver": approverID, "nonce": request.ID,
		"approves_request_id": request.ID, "expires_at": request.ExpiresAt,
	}
	if request.Obligation == "cosign_untrusted" {
		approval["acknowledges_untrusted"] = true
	}
	if len(assertion) > 0 {
		approval["approver_assertion"] = assertion
	}
	signed, err := SignApproval(approval, reviewer)
	if err != nil {
		return nil, err
	}
	request.Approval = signed
	request.Status = "approved"
	request.Notes = notes
	w.persistLocked(request)
	return request, nil
}

// Consume transitions an approved request to used once; requests are in-memory; optional durable single-use replay marker; not exactly-once downstream; no crash/network absolute.
func (w *ApprovalWorkflow) Consume(id string) (*ApprovalRequest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.lookupLocked(id)
	if !ok {
		return nil, errors.New("approval request not found")
	}
	if request.Status != "approved" {
		return nil, errors.New("approval request is not approved or already used")
	}
	// F2 durable replay rejection across restart/process when durable store set.
	if w.durable != nil && !w.durable.ConsumeKey("approval_request_id:"+id) {
		return nil, errors.New("approval replay: already used")
	}
	request.Status = "used"
	w.persistLocked(request)
	// S2-22 immutable return.
	copy := *request
	if request.Approval != nil {
		approvalCopy := map[string]any{}
		for k, v := range request.Approval {
			approvalCopy[k] = v
		}
		copy.Approval = approvalCopy
	}
	return &copy, nil
}

// Reject marks a pending request rejected; `notes` recorded, not authority.
func (w *ApprovalWorkflow) Reject(id string, notes string) (*ApprovalRequest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.lookupLocked(id)
	if !ok {
		return nil, errors.New("approval request not found")
	}
	if request.Status != "pending" {
		return nil, errors.New("approval request is not pending")
	}
	request.Status = "rejected"
	w.persistLocked(request)
	request.Notes = notes
	return request, nil
}
