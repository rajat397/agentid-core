package agentid

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rajat397/agentid-core/attest"
	"unicode"
	"unicode/utf8"
)

// ApprovalRequest is a reviewable obligation raised by the PEP.
type ApprovalRequest struct {
	ID                 string `json:"id"`
	Action             string `json:"action"`
	System             string `json:"system"`
	DelegationID       string `json:"delegation_id"`
	EnvelopeDigest     string `json:"envelope_digest"`
	ToolSchemaDigest   string `json:"tool_schema_digest,omitempty"`
	ToolManifestDigest string `json:"tool_manifest_digest,omitempty"`
	Obligation         string `json:"obligation"`
	// P7-R01 context, derived from the envelope at creation time.
	MandateHead   string           `json:"mandate_head,omitempty"`
	ChainHead     string           `json:"chain_head,omitempty"`
	EffectSummary string           `json:"effect_summary,omitempty"`
	Amount        any              `json:"amount,omitempty"`
	Resource      map[string]any   `json:"resource,omitempty"`
	ReasonCode    string           `json:"reason_code,omitempty"`
	ApproverRole  string           `json:"approver_role,omitempty"`
	ThresholdHit  string           `json:"threshold_hit,omitempty"`
	Nonce         string           `json:"nonce,omitempty"`
	Dual          bool             `json:"dual,omitempty"`
	Approvals     []map[string]any `json:"approvals,omitempty"`
	Reason        string           `json:"reason"`
	Notes         string           `json:"notes,omitempty"`
	Status        string           `json:"status"`
	CreatedAt     string           `json:"created_at"`
	ExpiresAt     string           `json:"expires_at"`
	Approval      map[string]any   `json:"approval,omitempty"`
}

func (r ApprovalRequest) ToMap() map[string]any {
	return map[string]any{
		"id": r.ID, "action": r.Action, "system": r.System,
		"delegation_id": r.DelegationID, "envelope_digest": r.EnvelopeDigest,
		"tool_schema_digest": r.ToolSchemaDigest, "tool_manifest_digest": r.ToolManifestDigest,
		"obligation": r.Obligation, "reason": r.Reason, "reason_label": "untrusted", "notes": r.Notes, "approval": cloneAnyMap(r.Approval), "status": r.Status,
		"mandate_head": r.MandateHead, "chain_head": r.ChainHead, "effect_summary": r.EffectSummary,
		"amount": cloneAnyValue(r.Amount), "resource": cloneAnyMap(r.Resource), "reason_code": r.ReasonCode,
		"approver_role": r.ApproverRole, "threshold_hit": r.ThresholdHit, "nonce": r.Nonce,
		"dual": r.Dual, "approvals": func() []map[string]any {
			if r.Approvals == nil {
				return nil
			}
			out := make([]map[string]any, len(r.Approvals))
			for i, a := range r.Approvals {
				out[i] = cloneAnyMap(a)
			}
			return out
		}(),
		"created_at": r.CreatedAt, "expires_at": r.ExpiresAt,
	}
}

// ApprovalWorkflow is the caller-owned review queue for obligations the PEP
// already enforces. It never relaxes policy; it only issues signed evidence.
type ApprovalWorkflow struct {
	// NowFunc, when set, is the injected clock for expiry decisions.
	NowFunc  func() time.Time
	mu       sync.Mutex
	requests map[string]*ApprovalRequest
	durable  *DurableApprovalStore
	counter  int
	// Metrics, when set, counts created vs deduplicated requests (P7-R10).
	Metrics *Metrics
	// OnReject, when set, is called after a request is rejected (P7-R08).
	OnReject func(*ApprovalRequest) error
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
// Callers hold w.mu. When a durable store is configured, a persistence
// failure is returned so the caller fails closed instead of proceeding
// in-memory only (R3 slice a); with no store configured it is a no-op.
func (w *ApprovalWorkflow) persistLocked(req *ApprovalRequest) error {
	if w.durable != nil && req != nil {
		return w.durable.SaveRequest(req)
	}
	return nil
}

func NewApprovalWorkflow() *ApprovalWorkflow {
	return &ApprovalWorkflow{requests: map[string]*ApprovalRequest{}}
}

// Request creates a pending review item for an indeterminate decision.
func (w *ApprovalWorkflow) Request(action, system, delegationID, envelopeDigest,
	obligation, reason string) (*ApprovalRequest, error) {
	return w.RequestWithSchema(action, system, delegationID, envelopeDigest, "", "", obligation, reason)
}

func sanitizeApprovalReason(reason string) string {
	var b strings.Builder
	for _, r := range reason {
		if unicode.IsControl(r) {
			b.WriteRune(' ')
		} else {
			b.WriteRune(r)
		}
	}
	text := strings.Join(strings.Fields(b.String()), " ")
	if utf8.RuneCountInString(text) > 256 {
		text = string([]rune(text)[:256])
	}
	return text
}

// ApprovalContext carries gate-derived facts into a request (P7-R01/R06).
type ApprovalContext struct {
	MandateHead  string
	ChainHead    string
	ApproverRole string
	ThresholdHit string
	Dual         bool
}

func (w *ApprovalWorkflow) findPendingLocked(action, system, obligation, delegationID, approverRole, mandateHead string, dual bool, schemaDigest, manifestDigest string) *ApprovalRequest {
	for _, request := range w.requests {
		if request.Status != "pending" || request.Action != action || request.System != system ||
			request.Obligation != obligation || request.DelegationID != delegationID ||
			request.ApproverRole != approverRole || request.Dual != dual ||
			request.MandateHead != mandateHead ||
			request.ToolSchemaDigest != schemaDigest || request.ToolManifestDigest != manifestDigest {
			continue
		}
		// An expired (or malformed-expiry) pending request never collapses a
		// fresh one back to it.
		expiry, err := structuralExpiry(request.ExpiresAt)
		if err != nil || w.now().After(expiry) {
			continue
		}
		return request
	}
	return nil
}

func (w *ApprovalWorkflow) RequestWithSchema(action, system, delegationID, envelopeDigest,
	toolSchemaDigest, toolManifestDigest, obligation, reason string) (*ApprovalRequest, error) {
	req, _, err := w.createRequest(action, system, delegationID, envelopeDigest,
		toolSchemaDigest, toolManifestDigest, obligation, reason, ApprovalContext{}, "", nil, nil)
	return req, err
}

// RequestFromAction creates (or deduplicates) a request whose context fields
// are derived from the envelope, with agent-derived reason text sanitized
// (P7-R01/R07/R10). The boolean reports whether a new request was created.
func (w *ApprovalWorkflow) RequestFromAction(actionMap map[string]any, delegationID, obligation, reason string, ctx ApprovalContext) (*ApprovalRequest, bool, error) {
	envelopeDigest, err := EnvelopeDigest(actionMap)
	if err != nil {
		return nil, false, err
	}
	envelope, err := BuildEnvelope(actionMap)
	if err != nil {
		return nil, false, err
	}
	effectSummary := envelope.Action + "@" + envelope.System
	if effect := stringField(envelope.Attributes, "effect"); effect != "" {
		effectSummary = effect + " " + effectSummary
	}
	return w.createRequest(envelope.Action, envelope.System, delegationID, envelopeDigest,
		stringValue(actionMap["tool_schema_digest"]), stringValue(actionMap["tool_manifest_digest"]),
		obligation, reason, ctx, effectSummary, envelope.Attributes["amount"], envelope.Resource)
}

func (w *ApprovalWorkflow) createRequest(action, system, delegationID, envelopeDigest,
	toolSchemaDigest, toolManifestDigest, obligation, reason string, ctx ApprovalContext,
	effectSummary string, amount any, resource map[string]any) (*ApprovalRequest, bool, error) {
	if envelopeDigest == "" {
		return nil, false, errors.New("approval request needs an action envelope digest")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if existing := w.findPendingLocked(action, system, obligation, delegationID, ctx.ApproverRole, ctx.MandateHead, ctx.Dual, toolSchemaDigest, toolManifestDigest); existing != nil {
		if w.Metrics != nil {
			w.Metrics.RecordApprovalRequest(false)
		}
		return cloneApprovalRequest(existing), false, nil
	}
	w.counter++
	now := w.now()
	id := fmt.Sprintf("apr_req_%08d", w.counter)
	request := &ApprovalRequest{
		ID: id, Action: action, System: system, DelegationID: delegationID,
		EnvelopeDigest: envelopeDigest, ToolSchemaDigest: toolSchemaDigest, ToolManifestDigest: toolManifestDigest,
		Obligation: obligation, Reason: sanitizeApprovalReason(reason), ReasonCode: obligation,
		MandateHead: ctx.MandateHead, ChainHead: ctx.ChainHead, EffectSummary: effectSummary,
		Amount: amount, Resource: resource, ApproverRole: ctx.ApproverRole,
		ThresholdHit: ctx.ThresholdHit, Dual: ctx.Dual, Nonce: id,
		Status: "pending", CreatedAt: now.Format(timeLayout),
		ExpiresAt: now.Add(15 * time.Minute).Format(timeLayout),
	}
	if w.requests == nil {
		w.requests = map[string]*ApprovalRequest{}
	}
	w.requests[id] = request
	if err := w.persistLocked(request); err != nil {
		delete(w.requests, id)
		return nil, false, fmt.Errorf("persist approval request: %w", err)
	}
	if w.Metrics != nil {
		w.Metrics.RecordApprovalRequest(true)
	}
	return cloneApprovalRequest(request), true, nil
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

// cloneApprovalRequest deep-copies nested maps/slices so callers cannot
// mutate stored workflow state through a returned request.
func cloneApprovalRequest(r *ApprovalRequest) *ApprovalRequest {
	if r == nil {
		return nil
	}
	cpy := *r
	cpy.Approval = cloneAnyMap(r.Approval)
	cpy.Resource = cloneAnyMap(r.Resource)
	cpy.Amount = cloneAnyValue(r.Amount)
	if r.Approvals != nil {
		cpy.Approvals = make([]map[string]any, len(r.Approvals))
		for i, a := range r.Approvals {
			cpy.Approvals[i] = cloneAnyMap(a)
		}
	}
	return &cpy
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = cloneAnyValue(v)
	}
	return out
}

func cloneAnyValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return cloneAnyMap(t)
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneAnyValue(item)
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = cloneAnyMap(item)
		}
		return out
	case []string:
		return append([]string{}, t...)
	}
	return v
}

// Get returns one request by id.
func (w *ApprovalWorkflow) Get(id string) (*ApprovalRequest, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.lookupLocked(id)
	if !ok {
		return nil, errors.New("unknown approval request: " + id)
	}
	return cloneApprovalRequest(request), nil
}

// List returns requests with a given status (or all when empty).
func (w *ApprovalWorkflow) List(status string) []ApprovalRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := []ApprovalRequest{}
	for _, request := range w.requests {
		if status == "" || request.Status == status {
			out = append(out, *cloneApprovalRequest(request))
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
	request, ok := w.lookupLocked(id)
	if !ok {
		return nil, errors.New("unknown approval request: " + id)
	}
	if request.Status != "pending" {
		return nil, errors.New("approval request is not pending")
	}
	if !approve {
		prevStatus, prevNotes := request.Status, request.Notes
		request.Status = "rejected"
		request.Notes = notes
		if err := w.persistLocked(request); err != nil {
			request.Status, request.Notes = prevStatus, prevNotes
			return nil, fmt.Errorf("persist rejection: %w", err)
		}
		if w.OnReject != nil {
			if err := w.OnReject(cloneApprovalRequest(request)); err != nil {
				return cloneApprovalRequest(request), fmt.Errorf("record rejection receipt: %w", err)
			}
		}
		return cloneApprovalRequest(request), nil
	}
	// Structural expiry at issue (P4-R01): never mint an approval over an
	// expired or expiry-less request; approval expiry is enforced again at
	// use by the validator.
	expiry, expiryErr := structuralExpiry(request.ExpiresAt)
	if expiryErr != nil {
		return nil, fmt.Errorf("approval request expiry: %w", expiryErr)
	}
	if w.now().After(expiry) {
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
	if request.MandateHead != "" {
		approval["mandate_head"] = request.MandateHead
	}
	if request.ChainHead != "" {
		approval["chain_head"] = request.ChainHead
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
	// Snapshot before any mutation so a persistence failure below can
	// roll the request back to its exact pre-review state (F3).
	snapStatus, snapNotes, snapApproval, snapApprovals := request.Status, request.Notes, request.Approval, request.Approvals
	// P7-R06 dual control: the first distinct approver leaves the request
	// pending with one signed artifact; a second distinct approver (distinct
	// subject AND distinct key material) completes it.
	if request.Dual {
		if len(request.Approvals) == 0 {
			prevApprovals, prevNotes := request.Approvals, request.Notes
			request.Approvals = []map[string]any{signed}
			request.Notes = notes
			if err := w.persistLocked(request); err != nil {
				request.Approvals, request.Notes = prevApprovals, prevNotes
				return nil, fmt.Errorf("persist first approval: %w", err)
			}
			return cloneApprovalRequest(request), nil
		}
		first := request.Approvals[0]
		if stringField(first, "approver") == approverID {
			return nil, errors.New("dual control requires a distinct approver")
		}
		if approvalKeyFingerprint(first) == approvalKeyFingerprint(signed) {
			// Same server key is acceptable only for distinct authenticated
			// assertion subjects (OIDC/channel transports sign server-side).
			firstSource := stringField(AsMap(first["approver_assertion"]), "source")
			secondSource := stringField(assertion, "source")
			transport := func(src string) bool { return src == "oidc" || src == "channel" }
			if !(transport(firstSource) && transport(secondSource)) {
				return nil, errors.New("dual control requires a distinct approver key")
			}
		}
		request.Approvals = append(request.Approvals, signed)
		primary := map[string]any{}
		for key, value := range request.Approvals[0] {
			primary[key] = value
		}
		primary["co_approvals"] = request.Approvals[1:]
		request.Approval = primary
	} else {
		request.Approval = signed
	}
	request.Status = "approved"
	request.Notes = notes
	if err := w.persistLocked(request); err != nil {
		request.Status, request.Notes, request.Approval, request.Approvals = snapStatus, snapNotes, snapApproval, snapApprovals
		return nil, fmt.Errorf("persist approval: %w", err)
	}
	return cloneApprovalRequest(request), nil
}

// approvalKeyFingerprint returns the canonical fingerprint of an approval's
// signing key material, or "" when it cannot be derived.
func approvalKeyFingerprint(approval map[string]any) string {
	sig := AsMap(approval["signature"])
	material := stringValue(AsMap(approval["approver_keys"])[stringField(sig, "kid")])
	if material == "" {
		return ""
	}
	fp, err := attest.CanonicalCredentialDigest([]byte(material))
	if err != nil {
		return ""
	}
	return fp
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
	if err := w.persistLocked(request); err != nil {
		request.Status = "approved"
		return nil, fmt.Errorf("persist consumption: %w", err)
	}
	return cloneApprovalRequest(request), nil
}

// ConsumeWithKeys transitions an approved request to used and claims
// the given replay keys atomically when a durable store is configured
// (R3 slice b / D-19): a replay-key failure leaves the request
// approved and reusable. Without a durable store it falls back to the
// in-memory consume only (keys are the caller's to claim, sequential —
// labelled limitation of the in-memory path).
func (w *ApprovalWorkflow) ConsumeWithKeys(id string, keys []string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	request, ok := w.lookupLocked(id)
	if !ok {
		return errors.New("approval request not found")
	}
	if request.Status != "approved" {
		return errors.New("approval request is not approved or already used")
	}
	if w.durable != nil {
		snapshot := cloneApprovalRequest(request)
		snapshot.Status = "used"
		atomicKeys := append([]string{"approval_request_id:" + id}, keys...)
		if err := w.durable.ConsumeApprovalAtomic(snapshot, atomicKeys); err != nil {
			return err
		}
		request.Status = "used"
		return nil
	}
	_, err := w.consumeLocked(request)
	return err
}

// consumeLocked is the in-memory Consume transition for callers already
// holding w.mu and the request pointer.
func (w *ApprovalWorkflow) consumeLocked(request *ApprovalRequest) (*ApprovalRequest, error) {
	request.Status = "used"
	if err := w.persistLocked(request); err != nil {
		request.Status = "approved"
		return nil, fmt.Errorf("persist consumption: %w", err)
	}
	return cloneApprovalRequest(request), nil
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
	request.Notes = notes
	if err := w.persistLocked(request); err != nil {
		request.Status = "pending"
		return nil, fmt.Errorf("persist rejection: %w", err)
	}
	if w.OnReject != nil {
		if err := w.OnReject(cloneApprovalRequest(request)); err != nil {
			return cloneApprovalRequest(request), fmt.Errorf("record rejection receipt: %w", err)
		}
	}
	return cloneApprovalRequest(request), nil
}

// now returns the workflow clock (injected or real).
func (w *ApprovalWorkflow) now() time.Time {
	if w.NowFunc != nil {
		return w.NowFunc()
	}
	return dateTimeNow()
}
