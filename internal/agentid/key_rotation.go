package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func writeAtomicFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	file, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	dirHandle, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dirHandle.Close()
	return dirHandle.Sync()
}

// RotateLocalKeys creates or rotates a local keypair in dir. First call
// creates current.pem; subsequent calls move current.pem to retired/<kid>.pem
// and generate a fresh current.pem. Retired keys are published during the
// overlap window (overlapSeconds from rotation time); after expiry they are
// no longer loaded. Operators may also delete retired files early to end
// overlap. Overlap is enforced via retired/<kid>.expires_at.
func RotateLocalKeys(dir string, overlapSeconds int) error {
	return RotateLocalKeysWithRecord(dir, overlapSeconds, "", "")
}

// RotateLocalKeysWithRecord rotates like RotateLocalKeys and additionally
// writes a signed rotation record (retired/<kid>.rotation.json) capturing
// the ceremony: old/new kid, overlap boundary, operator, reason, and the
// successor public key, signed by the successor key itself.
func RotateLocalKeysWithRecord(dir string, overlapSeconds int, operator, reason string) error {
	return rotateLocalKeys(dir, overlapSeconds, operator, reason, nil)
}

func rotateLocalKeys(dir string, overlapSeconds int, operator, reason string, dual *DualControlRecord) error {
	if err := os.MkdirAll(filepath.Join(dir, "retired"), 0o755); err != nil {
		return err
	}
	currentPath := filepath.Join(dir, "current.pem")
	currentPubPath := filepath.Join(dir, "current.pub")
	if _, err := os.Stat(currentPath); os.IsNotExist(err) {
		priv, pub, err := GenerateKeyPair()
		if err != nil {
			return err
		}
		if err := writeAtomicFile(currentPath, priv, 0o600); err != nil {
			return err
		}
		if err := writeAtomicFile(currentPubPath, pub, 0o644); err != nil {
			return err
		}
		return nil
	} else if err != nil {
		return err
	}
	// Rotate: archive current under its kid.
	privData, err := os.ReadFile(currentPath)
	if err != nil {
		return err
	}
	pubData, err := os.ReadFile(currentPubPath)
	if err != nil {
		return err
	}
	kid := KeyFingerprint(pubData)
	retiredPriv := filepath.Join(dir, "retired", kid+".pem")
	if err := writeAtomicFile(retiredPriv, privData, 0o600); err != nil {
		return err
	}
	if overlapSeconds > 0 {
		expiresAt := time.Now().Add(time.Duration(overlapSeconds) * time.Second).UTC().Format(time.RFC3339)
		expiresPath := filepath.Join(dir, "retired", kid+".expires_at")
		if err := writeAtomicFile(expiresPath, []byte(expiresAt), 0o644); err != nil {
			return err
		}
	}
	// retired public key is derived on load; no separate *.pub file.
	newPriv, newPub, err := GenerateKeyPair()
	if err != nil {
		return err
	}
	if err := writeAtomicFile(currentPath, newPriv, 0o600); err != nil {
		return err
	}
	if err := writeAtomicFile(currentPubPath, newPub, 0o644); err != nil {
		return err
	}
	newKid := KeyFingerprint(newPub)
	record := RotationRecord{
		SchemaVersion:   1,
		RetiredKid:      kid,
		SuccessorKid:    newKid,
		RotatedAt:       time.Now().UTC().Format(time.RFC3339),
		Operator:        operator,
		Reason:          reason,
		SuccessorPublic: string(newPub),
		DualControl:     dual,
	}
	if overlapSeconds > 0 {
		record.OverlapUntil = time.Now().Add(time.Duration(overlapSeconds) * time.Second).UTC().Format(time.RFC3339)
	}
	successorSigner, err := NewDevSigner(newPriv, newPub, newKid)
	if err != nil {
		return err
	}
	signature, err := successorSigner.Sign(record.unsigned())
	if err != nil {
		return err
	}
	record.Signature = &signature
	recordData, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(filepath.Join(dir, "retired", kid+".rotation.json"), append(recordData, '\n'), 0o644)
}

// LoadRotatingSigner loads current.pem plus any retired/*.pem as a
// RotatingSigner. Current is the signing key; retired are verification-only
// during the overlap window. Overlap is enforced via retired/*.expires_at
// (written by RotateLocalKeys); callers may also delete retired files early
// to end overlap.
func LoadRotatingSigner(dir string) (*RotatingSigner, error) {
	currentPriv, err := os.ReadFile(filepath.Join(dir, "current.pem"))
	if err != nil {
		return nil, err
	}
	currentPub, err := os.ReadFile(filepath.Join(dir, "current.pub"))
	if err != nil {
		return nil, err
	}
	currentKid := KeyFingerprint(currentPub)
	current, err := NewDevSigner(currentPriv, currentPub, currentKid)
	if err != nil {
		return nil, err
	}
	signers := []Signer{current}
	retiredDir := filepath.Join(dir, "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if filepath.Ext(entry.Name()) != ".pem" {
			continue
		}
		// Enforce overlap window if an expires_at file exists.
		expiresPath := filepath.Join(retiredDir, entry.Name()[:len(entry.Name())-4]+".expires_at")
		if data, err := os.ReadFile(expiresPath); err == nil {
			// Fail closed: an unparsable expiry never keeps a retired key
			// loaded for verification indefinitely.
			expiry, parseErr := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
			if parseErr != nil || time.Now().After(expiry) {
				continue
			}
		} else if !os.IsNotExist(err) {
			continue
		}
		privData, err := os.ReadFile(filepath.Join(retiredDir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		priv, err := ParsePrivatePEM(privData)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		pubPEM, err := PublicPEMFromPrivate(priv)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		kid := KeyFingerprint(pubPEM)
		signer, err := NewDevSigner(privData, pubPEM, kid)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", entry.Name(), err)
		}
		signers = append(signers, signer)
	}
	return NewRotatingSigner(signers)
}

// RotationRecord is the signed audit entry for one key rotation. The
// successor key signs it, so the record proves the holder of the new key
// authored the transition; the retired key's public material is derivable
// from its file.
type RotationRecord struct {
	SchemaVersion   int                `json:"schema_version"`
	RetiredKid      string             `json:"retired_kid"`
	SuccessorKid    string             `json:"successor_kid"`
	RotatedAt       string             `json:"rotated_at"`
	OverlapUntil    string             `json:"overlap_until,omitempty"`
	Operator        string             `json:"operator,omitempty"`
	Reason          string             `json:"reason,omitempty"`
	SuccessorPublic string             `json:"successor_public"`
	DualControl     *DualControlRecord `json:"dual_control,omitempty"`
	Signature       *Signature         `json:"signature,omitempty"`
}

// unsigned is the signed payload, normalized through JSON so on-disk and
// in-memory forms sign identically.
func (r RotationRecord) unsigned() map[string]any {
	out := map[string]any{
		"schema_version":   r.SchemaVersion,
		"retired_kid":      r.RetiredKid,
		"successor_kid":    r.SuccessorKid,
		"rotated_at":       r.RotatedAt,
		"successor_public": r.SuccessorPublic,
	}
	if r.OverlapUntil != "" {
		out["overlap_until"] = r.OverlapUntil
	}
	if r.Operator != "" {
		out["operator"] = r.Operator
	}
	if r.Reason != "" {
		out["reason"] = r.Reason
	}
	if r.DualControl != nil {
		out["dual_control"] = r.DualControl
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

// verify checks the record is self-consistent and signed by the successor.
func (r RotationRecord) verify() error {
	if r.SchemaVersion != 1 {
		return fmt.Errorf("unsupported rotation record version %d", r.SchemaVersion)
	}
	if r.Signature == nil {
		return errors.New("rotation record is not signed")
	}
	if r.SuccessorPublic == "" || KeyFingerprint([]byte(r.SuccessorPublic)) != r.SuccessorKid {
		return errors.New("rotation record successor key does not match its kid")
	}
	if r.Signature.Kid != r.SuccessorKid {
		return fmt.Errorf("rotation record signed by %q, want successor %q", r.Signature.Kid, r.SuccessorKid)
	}
	if !VerifySignature(r.Signature.Alg, r.SuccessorPublic, r.unsigned(), r.Signature.Value) {
		return errors.New("rotation record signature invalid")
	}
	if r.DualControl != nil {
		if err := r.DualControl.verify(); err != nil {
			return err
		}
	}
	return nil
}

// RetiredKeyStatus is one retired key's overlap and record state.
type RetiredKeyStatus struct {
	Kid            string `json:"kid"`
	OverlapUntil   string `json:"overlap_until,omitempty"`
	OverlapActive  bool   `json:"overlap_active"`
	SuccessorKid   string `json:"successor_kid,omitempty"`
	RecordVerified bool   `json:"record_verified"`
	RecordError    string `json:"record_error,omitempty"`
}

// RotationStatusReport summarizes the key directory.
type RotationStatusReport struct {
	CurrentKid string             `json:"current_kid"`
	Retired    []RetiredKeyStatus `json:"retired"`
}

// RotationStatus inspects a keys directory: the current kid, and for each
// retired key its overlap window and whether its rotation record verifies.
func RotationStatus(dir string) (RotationStatusReport, error) {
	report := RotationStatusReport{}
	if currentPub, err := os.ReadFile(filepath.Join(dir, "current.pub")); err == nil {
		report.CurrentKid = KeyFingerprint(currentPub)
	} else if !os.IsNotExist(err) {
		return report, err
	}
	retiredDir := filepath.Join(dir, "retired")
	entries, err := os.ReadDir(retiredDir)
	if err != nil && !os.IsNotExist(err) {
		return report, err
	}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".pem" {
			continue
		}
		kid := entry.Name()[:len(entry.Name())-4]
		status := RetiredKeyStatus{Kid: kid}
		if data, err := os.ReadFile(filepath.Join(retiredDir, kid+".expires_at")); err == nil {
			until := strings.TrimSpace(string(data))
			status.OverlapUntil = until
			if parsed, err := time.Parse(time.RFC3339, until); err == nil && time.Now().Before(parsed) {
				status.OverlapActive = true
			}
		} else if os.IsNotExist(err) {
			// No expiry recorded: overlap stays open for verification.
			status.OverlapActive = true
		}
		if data, err := os.ReadFile(filepath.Join(retiredDir, kid+".rotation.json")); err == nil {
			var record RotationRecord
			if err := json.Unmarshal(data, &record); err != nil {
				status.RecordError = err.Error()
			} else {
				status.SuccessorKid = record.SuccessorKid
				if err := record.verify(); err != nil {
					status.RecordError = err.Error()
				} else if record.RetiredKid != kid {
					status.RecordError = fmt.Sprintf("record names retired kid %q", record.RetiredKid)
				} else {
					status.RecordVerified = true
				}
			}
		} else if !os.IsNotExist(err) {
			status.RecordError = err.Error()
		}
		report.Retired = append(report.Retired, status)
	}
	return report, nil
}

// RotationRequest is a dual-control rotation proposal: one operator asks
// for a rotation of the current key, signed by that operator's own key.
// Nothing rotates until a distinct second operator approves.
type RotationRequest struct {
	SchemaVersion  int        `json:"schema_version"`
	RetiredKid     string     `json:"retired_kid"`
	OverlapSeconds int        `json:"overlap_seconds"`
	Operator       string     `json:"operator"`
	Reason         string     `json:"reason,omitempty"`
	RequestedAt    string     `json:"requested_at"`
	OperatorPublic string     `json:"operator_public"`
	Signature      *Signature `json:"signature,omitempty"`
}

func normalizeSignedMap(in map[string]any) map[string]any {
	raw, err := json.Marshal(in)
	if err != nil {
		return in
	}
	value, err := DecodeJSON(raw)
	if err != nil {
		return in
	}
	return AsMap(value)
}

// unsigned is the signed request payload (normalized through JSON).
func (r RotationRequest) unsigned() map[string]any {
	out := map[string]any{
		"schema_version":  r.SchemaVersion,
		"retired_kid":     r.RetiredKid,
		"overlap_seconds": r.OverlapSeconds,
		"operator":        r.Operator,
		"requested_at":    r.RequestedAt,
		"operator_public": r.OperatorPublic,
	}
	if r.Reason != "" {
		out["reason"] = r.Reason
	}
	return normalizeSignedMap(out)
}

// approvalPayload binds the approver identity and key to the request.
func (r RotationRequest) approvalPayload(approver, approverPublic, approvedAt string) map[string]any {
	out := r.unsigned()
	out["approver"] = approver
	out["approver_public"] = approverPublic
	out["approved_at"] = approvedAt
	return normalizeSignedMap(out)
}

// verify checks the requester signature and key/kid consistency.
func (r RotationRequest) verify() error {
	if r.SchemaVersion != 1 {
		return fmt.Errorf("unsupported rotation request version %d", r.SchemaVersion)
	}
	if r.Signature == nil {
		return errors.New("rotation request is not signed")
	}
	if r.Operator == "" || r.OperatorPublic == "" {
		return errors.New("rotation request lacks operator identity or key")
	}
	if r.Signature.Kid != KeyFingerprint([]byte(r.OperatorPublic)) {
		return errors.New("rotation request signature kid does not match the operator key")
	}
	if !VerifySignature(r.Signature.Alg, r.OperatorPublic, r.unsigned(), r.Signature.Value) {
		return errors.New("rotation request signature invalid")
	}
	return nil
}

// DualControlRecord captures both halves of a two-operator rotation.
// The full signed request is retained so the ceremony can be verified
// after the fact from the record alone.
type DualControlRecord struct {
	RequestedBy       string          `json:"requested_by"`
	ApprovedBy        string          `json:"approved_by"`
	Request           RotationRequest `json:"request"`
	ApprovalPublic    string          `json:"approval_public"`
	ApprovedAt        string          `json:"approved_at"`
	ApprovalSignature Signature       `json:"approval_signature"`
	ApprovalPayload   map[string]any  `json:"approval_payload"`
}

// verify requires two distinct operators with two distinct keys, a valid
// requester signature, and an approver signature over the bound payload.
func (d DualControlRecord) verify() error {
	if err := d.Request.verify(); err != nil {
		return fmt.Errorf("dual control request: %w", err)
	}
	if d.RequestedBy != d.Request.Operator {
		return errors.New("dual control requested_by does not match the signed request")
	}
	if d.ApprovedBy == "" || d.ApprovedBy == d.RequestedBy {
		return errors.New("dual control requires two distinct operators")
	}
	if d.ApprovalPublic == "" || d.ApprovalPublic == d.Request.OperatorPublic ||
		KeyFingerprint([]byte(d.ApprovalPublic)) == KeyFingerprint([]byte(d.Request.OperatorPublic)) {
		return errors.New("dual control requires two distinct operator keys")
	}
	want := d.Request.approvalPayload(d.ApprovedBy, d.ApprovalPublic, d.ApprovedAt)
	wantJSON, err1 := CanonicalJSON(want)
	gotJSON, err2 := CanonicalJSON(normalizeSignedMap(d.ApprovalPayload))
	if err1 != nil || err2 != nil || string(wantJSON) != string(gotJSON) {
		return errors.New("dual control approval payload does not match the request binding")
	}
	if !VerifySignature(d.ApprovalSignature.Alg, d.ApprovalPublic, want, d.ApprovalSignature.Value) {
		return errors.New("dual control approval signature invalid")
	}
	return nil
}

// CreateRotationRequest writes a signed rotation proposal. Nothing
// rotates: a distinct second operator must run ApproveRotationRequest.
func CreateRotationRequest(keysDir, operatorKeyPath, operator, reason string, overlapSeconds int, outPath string) error {
	if operator == "" {
		return errors.New("rotate request: operator identity is required")
	}
	currentPub, err := os.ReadFile(filepath.Join(keysDir, "current.pub"))
	if err != nil {
		return fmt.Errorf("rotate request: no current key in %s: %w", keysDir, err)
	}
	privData, err := os.ReadFile(operatorKeyPath)
	if err != nil {
		return err
	}
	priv, err := ParsePrivatePEM(privData)
	if err != nil {
		return err
	}
	pubPEM, err := PublicPEMFromPrivate(priv)
	if err != nil {
		return err
	}
	signer, err := NewDevSigner(privData, pubPEM, KeyFingerprint(pubPEM))
	if err != nil {
		return err
	}
	request := RotationRequest{
		SchemaVersion:  1,
		RetiredKid:     KeyFingerprint(currentPub),
		OverlapSeconds: overlapSeconds,
		Operator:       operator,
		Reason:         reason,
		RequestedAt:    time.Now().UTC().Format(time.RFC3339),
		OperatorPublic: string(pubPEM),
	}
	signature, err := signer.Sign(request.unsigned())
	if err != nil {
		return err
	}
	request.Signature = &signature
	data, err := json.MarshalIndent(request, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, append(data, '\n'), 0o644)
}

// ApproveRotationRequest verifies a request, requires a distinct operator
// and key, records the approval, and performs exactly one rotation. The
// request is single-use: once the retired kid is no longer current it is
// refused as stale.
func ApproveRotationRequest(keysDir, requestPath, approverKeyPath, approver string) error {
	data, err := os.ReadFile(requestPath)
	if err != nil {
		return err
	}
	var request RotationRequest
	if err := json.Unmarshal(data, &request); err != nil {
		return fmt.Errorf("rotate approve: %w", err)
	}
	if err := request.verify(); err != nil {
		return fmt.Errorf("rotate approve: %w", err)
	}
	// Atomic single-use claim: O_EXCL marker per retired kid. It is kept
	// after a successful rotation (the request is burned) and removed on
	// failure, so concurrent or replayed approvals cannot rotate twice.
	claimPath := filepath.Join(keysDir, "retired", request.RetiredKid+".approving")
	if err := os.MkdirAll(filepath.Dir(claimPath), 0o755); err != nil {
		return err
	}
	claim, err := os.OpenFile(claimPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return errors.New("rotate approve: request already approved or being approved")
		}
		return err
	}
	claim.Close()
	burned := false
	defer func() {
		if !burned {
			_ = os.Remove(claimPath)
		}
	}()
	// Re-check AFTER claiming: a rotation that completed between the
	// request check and the claim must make this one stale.
	currentPub, err := os.ReadFile(filepath.Join(keysDir, "current.pub"))
	if err != nil {
		return err
	}
	if KeyFingerprint(currentPub) != request.RetiredKid {
		return errors.New("rotate approve: request is stale (retired kid is no longer current)")
	}
	if approver == "" || approver == request.Operator {
		return errors.New("rotate approve: a distinct second operator must approve")
	}
	approverData, err := os.ReadFile(approverKeyPath)
	if err != nil {
		return err
	}
	approverPriv, err := ParsePrivatePEM(approverData)
	if err != nil {
		return err
	}
	approverPub, err := PublicPEMFromPrivate(approverPriv)
	if err != nil {
		return err
	}
	if KeyFingerprint(approverPub) == KeyFingerprint([]byte(request.OperatorPublic)) {
		return errors.New("rotate approve: approver key must differ from the requester key")
	}
	approvedAt := time.Now().UTC().Format(time.RFC3339)
	payload := request.approvalPayload(approver, string(approverPub), approvedAt)
	approverSigner, err := NewDevSigner(approverData, approverPub, KeyFingerprint(approverPub))
	if err != nil {
		return err
	}
	approvalSignature, err := approverSigner.Sign(payload)
	if err != nil {
		return err
	}
	dual := &DualControlRecord{
		RequestedBy:       request.Operator,
		ApprovedBy:        approver,
		Request:           request,
		ApprovalPublic:    string(approverPub),
		ApprovedAt:        approvedAt,
		ApprovalSignature: approvalSignature,
		ApprovalPayload:   payload,
	}
	if err := rotateLocalKeys(keysDir, request.OverlapSeconds, request.Operator+"+"+approver, request.Reason, dual); err != nil {
		return err
	}
	burned = true
	return nil
}
