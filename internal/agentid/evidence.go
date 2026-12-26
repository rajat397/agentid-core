package agentid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const evidenceVersion = "agentid-evidence/v1"

// EvidenceBundle is a portable, self-verifying archive of identity evidence.
// Nothing in it requires the issuer's infrastructure to verify.
type EvidenceBundle struct {
	Version      string
	CreatedAt    string
	Fleet        string
	Receipts     []map[string]any
	Delegations  []map[string]any
	Profile      map[string]any
	Profiles     []map[string]any
	Anchors      []map[string]any
	StatusTokens []string
	SignerKeys   map[string]string
	Manifest     map[string]any
}

func (b EvidenceBundle) body() map[string]any {
	return map[string]any{
		"version": b.Version, "created_at": b.CreatedAt, "fleet": b.Fleet,
		"receipts": b.Receipts, "delegations": b.Delegations,
		"profile": b.Profile, "anchors": b.Anchors,
		"status_tokens": b.StatusTokens,
		"signer_keys":   SignerKeysToMap(b.SignerKeys),
	}
}

// ToMap returns the full bundle including its manifest.
type evidenceBundleJSON struct {
	Version      string            `json:"version"`
	CreatedAt    string            `json:"created_at"`
	Fleet        string            `json:"fleet"`
	Receipts     []map[string]any  `json:"receipts"`
	Delegations  []map[string]any  `json:"delegations"`
	Profile      map[string]any    `json:"profile"`
	Profiles     []map[string]any  `json:"profiles,omitempty"`
	Anchors      []map[string]any  `json:"anchors"`
	StatusTokens []string          `json:"status_tokens"`
	SignerKeys   map[string]string `json:"signer_keys"`
	Manifest     map[string]any    `json:"manifest"`
}

func EvidenceBundleFromMap(raw map[string]any) (EvidenceBundle, error) {
	data, err := CanonicalJSON(raw)
	if err != nil {
		return EvidenceBundle{}, err
	}
	var wire evidenceBundleJSON
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&wire); err != nil {
		return EvidenceBundle{}, err
	}
	return EvidenceBundle{
		Version: wire.Version, CreatedAt: wire.CreatedAt, Fleet: wire.Fleet,
		Receipts: wire.Receipts, Delegations: wire.Delegations,
		Profile: wire.Profile, Profiles: wire.Profiles, Anchors: wire.Anchors,
		StatusTokens: wire.StatusTokens, SignerKeys: wire.SignerKeys,
		Manifest: wire.Manifest,
	}, nil
}

// maxBundleBytes bounds untrusted bundle reads (P14-R04).
const maxBundleBytes = 32 << 20

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds size bound %d bytes", path, maxBytes)
	}
	return data, nil
}

func VerifyEvidenceBundleFile(path string) (bool, []string) {
	data, err := readBoundedFile(path, maxBundleBytes)
	if err != nil {
		return false, []string{err.Error()}
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return false, []string{err.Error()}
	}
	bundle, err := EvidenceBundleFromMap(AsMap(value))
	if err != nil {
		return false, []string{err.Error()}
	}
	problems := VerifyEvidenceBundle(bundle)
	return len(problems) == 0, problems
}

func (b EvidenceBundle) ToMap() map[string]any {
	out := b.body()
	if len(b.Profiles) > 0 {
		out["profiles"] = b.Profiles
	}
	out["manifest"] = b.Manifest
	return out
}

// BuildEvidenceBundle collects receipts, chains, profile, anchors, status
// tokens and the public-key registry into one verifiable artifact.
func BuildEvidenceBundle(fleet string, ledger *Ledger, delegations []Delegation,
	profile Profile, anchors []map[string]any, statusTokens []string,
	extraKeys map[string]string, extraProfiles ...Profile) (EvidenceBundle, error) {
	bundle := EvidenceBundle{
		Version: evidenceVersion, CreatedAt: dateTimeNow().Format(timeLayout),
		Fleet: fleet, Profile: profile.Document(),
		SignerKeys: map[string]string{},
	}
	for _, extra := range extraProfiles {
		bundle.Profiles = append(bundle.Profiles, extra.Document())
	}
	for kid, material := range ledger.SignerKeys {
		bundle.SignerKeys[kid] = material
	}
	for kid, material := range extraKeys {
		bundle.SignerKeys[kid] = material
	}
	tombstones := TombstonesFromLedger(ledger)
	for _, receipt := range ledger.Receipts {
		if tb, redacted := tombstones[receipt.ID]; redacted {
			copy := RedactedCopy(receipt, tb)
			bundle.Receipts = append(bundle.Receipts, copy.ToMap())
			continue
		}
		bundle.Receipts = append(bundle.Receipts, receipt.ToMap())
	}
	for _, delegation := range delegations {
		bundle.Delegations = append(bundle.Delegations, delegation.ToMap())
		for kid, material := range delegation.SignerKeys {
			bundle.SignerKeys[kid] = material
		}
	}
	for _, anchor := range anchors {
		bundle.Anchors = append(bundle.Anchors, anchor)
	}
	bundle.StatusTokens = append([]string{}, statusTokens...)
	data, err := CanonicalJSON(bundle.body())
	if err != nil {
		return EvidenceBundle{}, err
	}
	profileDigest, err := profile.Digest()
	if err != nil {
		return EvidenceBundle{}, err
	}
	if len(extraProfiles) > 0 {
		all := append([]Profile{profile}, extraProfiles...)
		profileDigest, err = PolicySetDigest(all)
		if err != nil {
			return EvidenceBundle{}, err
		}
	}
	bundle.Manifest = map[string]any{
		"digest": DigestSHA256(data), "receipt_count": len(bundle.Receipts),
		"delegation_count": len(bundle.Delegations), "anchor_count": len(bundle.Anchors),
		"status_token_count": len(bundle.StatusTokens),
		"profile_digest":     profileDigest,
	}
	return bundle, nil
}

// VerifyEvidenceBundle checks manifest, signatures, chain, profile digests,
// anchors, status tokens and key coverage entirely offline.
func VerifyEvidenceBundle(bundle EvidenceBundle) []string {
	problems := []string{}
	if bundle.Version != evidenceVersion {
		problems = append(problems, "unsupported bundle version: "+bundle.Version)
	}
	data, err := CanonicalJSON(bundle.body())
	if err != nil {
		return append(problems, "bundle not canonicalizable: "+err.Error())
	}
	if got := stringField(bundle.Manifest, "digest"); got != DigestSHA256(data) {
		problems = append(problems, "bundle manifest digest mismatch")
	}
	profile, err := ProfileFromMap(bundle.Profile)
	if err != nil {
		return append(problems, "bundle profile invalid: "+err.Error())
	}
	profileDigest, err := profile.Digest()
	if err != nil {
		return append(problems, "bundle profile digest failed: "+err.Error())
	}
	acceptedProfiles := map[string]bool{profileDigest: true}
	for _, raw := range bundle.Profiles {
		candidate, err := ProfileFromMap(AsMap(raw))
		if err != nil {
			problems = append(problems, "bundled profile invalid: "+err.Error())
			continue
		}
		digest, err := candidate.Digest()
		if err == nil {
			acceptedProfiles[digest] = true
		}
	}
	extraProfiles := bundle.Profiles
	if len(extraProfiles) > 0 {
		all := []Profile{profile}
		for _, raw := range extraProfiles {
			candidate, err := ProfileFromMap(AsMap(raw))
			if err == nil {
				all = append(all, candidate)
			}
		}
		if setDigest, err := PolicySetDigest(all); err == nil {
			acceptedProfiles[setDigest] = true
		}
	}
	if manifestProfile := stringField(bundle.Manifest, "profile_digest"); !acceptedProfiles[manifestProfile] {
		problems = append(problems, "manifest profile digest mismatch")
	}

	delegations := map[string]Delegation{}
	for i, raw := range bundle.Delegations {
		delegation, err := DelegationFromMap(AsMap(raw))
		if err != nil {
			problems = append(problems, fmt.Sprintf("delegation[%d] invalid: %v", i, err))
			continue
		}
		delegations[delegation.ID] = delegation
		if bundle.SignerKeys[delegation.Signature.Kid] == "" {
			problems = append(problems, fmt.Sprintf("delegation[%d] signer key missing (kid %s)", i, delegation.Signature.Kid))
		} else if !VerifySignature(delegation.Signature.Alg,
			bundle.SignerKeys[delegation.Signature.Kid],
			delegation.UnsignedBody(), delegation.Signature.Value) {
			problems = append(problems, fmt.Sprintf("delegation[%d] primary signature invalid", i))
		}
		for j, signature := range delegation.Signatures {
			if bundle.SignerKeys[signature.Kid] == "" {
				problems = append(problems, fmt.Sprintf(
					"delegation[%d] additional signature[%d] signer key missing (kid %s)", i, j, signature.Kid))
			} else if !VerifySignature(signature.Alg, bundle.SignerKeys[signature.Kid],
				delegation.UnsignedBody(), signature.Value) {
				problems = append(problems, fmt.Sprintf(
					"delegation[%d] additional signature[%d] invalid", i, j))
			}
		}
	}

	parsed := make([]Receipt, 0, len(bundle.Receipts))
	for _, raw := range bundle.Receipts {
		parsed = append(parsed, ReceiptFromMap(AsMap(raw)))
	}
	parsedLedger := &Ledger{Receipts: make([]*Receipt, 0, len(parsed))}
	for i := range parsed {
		parsedLedger.Receipts = append(parsedLedger.Receipts, &parsed[i])
	}
	tombTargets := TombstonesFromLedger(parsedLedger)
	ledger := &Ledger{SignerKeys: bundle.SignerKeys}
	if len(tombTargets) == 0 {
		for i, raw := range bundle.Receipts {
			rawMap := AsMap(raw)
			receipt := ReceiptFromMap(rawMap)
			// verify-only: reject missing/empty id instead of Ledger.Append auto-assign.
			if stringField(rawMap, "id") == "" {
				problems = append(problems, fmt.Sprintf("receipt[%d] missing receipt id", i))
				continue
			}
			if err := ledger.Append(&receipt); err != nil {
				problems = append(problems, fmt.Sprintf("receipt[%d] broken chain link: %v", i, err))
				continue
			}
			decision := AsMap(receipt.Decision)
			if got := stringField(decision, "profile_digest"); !acceptedProfiles[got] {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] does not name the bundled profile", i))
			}
			if _, ok := delegations[receipt.DelegationID]; !ok {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] references missing delegation %s", i, receipt.DelegationID))
			}
		}
		problems = append(problems, ledger.VerifyChain(bundle.SignerKeys)...)
	} else {
		// Tombstone-aware walk (P15-R02/R07): redacted copies replace
		// originals in the export; linkage across a redaction is proven by
		// the tombstone's successor_head. Untombstoned redaction fails
		// signature/id checks below (EV-E004).
		expected := stringsRepeatedZero
		for i := range parsed {
			receipt := parsed[i]
			decision := AsMap(receipt.Decision)
			if got := stringField(decision, "profile_digest"); !acceptedProfiles[got] {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] does not name the bundled profile", i))
			}
			if tb, redacted := tombTargets[receipt.ID]; redacted && receipt.ActionType != "tombstone" {
				if receipt.PrevHash != expected {
					problems = append(problems, fmt.Sprintf("receipt[%d] EV-E004 broken successor link before redacted receipt", i))
				}
				attrs := AsMap(AsMap(receipt.Resource)["attributes"])
				listed := map[string]bool{}
				for _, field := range tb.RedactedFields {
					listed[field] = true
					if value, present := attrs[field]; present && value != "REDACTED" {
						problems = append(problems, fmt.Sprintf("receipt[%d] field %q not redacted though tombstoned", i, field))
					}
					if value, present := receipt.Resource[field]; present && value != "REDACTED" {
						problems = append(problems, fmt.Sprintf("receipt[%d] top-level field %q not redacted though tombstoned", i, field))
					}
				}
				for key, value := range attrs {
					if value == "REDACTED" && !listed[key] {
						problems = append(problems, fmt.Sprintf("receipt[%d] EV-E004 field %q redacted beyond tombstone scope", i, key))
					}
				}
				for key, value := range receipt.Resource {
					if key == "attributes" || key == "principal_ref" {
						continue
					}
					if value == "REDACTED" && !listed[key] {
						problems = append(problems, fmt.Sprintf("receipt[%d] EV-E004 top-level field %q redacted beyond tombstone scope", i, key))
					}
				}
				for _, raw := range AsSlice(receipt.Decision["constraints_evaluated"]) {
					entry := AsMap(raw)
					if entry["observed"] != "REDACTED" {
						continue
					}
					path := stringField(entry, "path")
					inScope := false
					for field := range listed {
						if strings.HasSuffix(path, "/"+field) {
							inScope = true
							break
						}
					}
					if !inScope {
						problems = append(problems, fmt.Sprintf("receipt[%d] EV-E004 evaluated %q redacted beyond tombstone scope", i, path))
					}
				}
				for _, raw := range AsSlice(receipt.Decision["constraints_evaluated"]) {
					entry := AsMap(raw)
					path := stringField(entry, "path")
					for field := range listed {
						if strings.HasSuffix(path, "/"+field) {
							if entry["observed"] != "REDACTED" {
								problems = append(problems, fmt.Sprintf("receipt[%d] evaluated %q not redacted though tombstoned", i, path))
							}
						}
					}
				}
				expected = tb.SuccessorHead
				continue
			}
			if receipt.PrevHash != expected {
				problems = append(problems, fmt.Sprintf("receipt[%d] EV-E004 broken successor link", i))
			}
			hash, herr := receipt.Hash()
			if herr != nil {
				problems = append(problems, fmt.Sprintf("receipt[%d] hash failed: %v", i, herr))
				continue
			}
			if receipt.ID != "rcp_"+hash {
				problems = append(problems, fmt.Sprintf("receipt[%d] id does not match body digest", i))
			}
			if receipt.Signature == nil {
				problems = append(problems, fmt.Sprintf("receipt[%d] missing primary signature", i))
			} else if material := bundle.SignerKeys[receipt.Signature.Kid]; material == "" {
				problems = append(problems, fmt.Sprintf("receipt[%d] signer key missing (kid %s)", i, receipt.Signature.Kid))
			} else if !VerifySignature(receipt.Signature.Alg, material, receipt.Body(), receipt.Signature.Value) {
				problems = append(problems, fmt.Sprintf("receipt[%d] signature invalid or kid unknown", i))
			}
			for j, signature := range receipt.Signatures {
				if material := bundle.SignerKeys[signature.Kid]; material == "" {
					problems = append(problems, fmt.Sprintf("receipt[%d] additional signature[%d] signer key missing (kid %s)", i, j, signature.Kid))
				} else if !VerifySignature(signature.Alg, material, receipt.Body(), signature.Value) {
					problems = append(problems, fmt.Sprintf("receipt[%d] additional signature[%d] not verified: key unknown", i, j))
				}
			}
			if _, ok := delegations[receipt.DelegationID]; !ok && receipt.ActionType != "tombstone" {
				problems = append(problems, fmt.Sprintf(
					"receipt[%d] references missing delegation %s", i, receipt.DelegationID))
			}
			expected = hash
			ledger.Receipts = append(ledger.Receipts, &parsed[i])
		}
	}
	problems = append(problems, rederiveBundleVerdicts(bundle, ledger, delegations, profile)...)
	// P15-R09/EV-E005: anchor heads must name a chain head in this bundle.
	if len(bundle.Anchors) > 0 {
		heads := map[string]bool{}
		for i := range parsed {
			if _, redacted := tombTargets[parsed[i].ID]; redacted && parsed[i].ActionType != "tombstone" {
				heads[tombTargets[parsed[i].ID].SuccessorHead] = true
				continue
			}
			if h, err := parsed[i].Hash(); err == nil {
				heads[h] = true
			}
			heads[strings.TrimPrefix(parsed[i].ID, "rcp_")] = true
		}
		for i, anchor := range bundle.Anchors {
			head := stringField(anchor, "head_hash")
			if head != "" && !heads[head] {
				problems = append(problems, fmt.Sprintf("anchor[%d] EV-E005 head %s not in bundle chain", i, head))
			}
		}
	}

	for i, anchor := range bundle.Anchors {
		problems = append(problems, prefixProblems(
			fmt.Sprintf("anchor[%d]", i), VerifyAnchorBinding(anchor))...)
	}
	for i, token := range bundle.StatusTokens {
		if err := verifyArchivedStatusToken(token, bundle.SignerKeys); err != nil {
			problems = append(problems, fmt.Sprintf("status_token[%d]: %v", i, err))
		}
	}
	return problems
}

// VerifyAnchorBinding checks a stamp's request/response binding at any head,
// including historical anchors whose head is no longer the chain tip.
func VerifyAnchorBinding(record map[string]any) []string {
	problems := []string{}
	if stringField(record, "flavor") == "bucket" {
		keys := map[string]string{}
		if material := stringField(record, "signer_public"); material != "" {
			keys[stringField(record, "signer_kid")] = material
		}
		stamp := BucketStamp{
			HeadSeq:   intValue(record["head_seq"]),
			HeadHash:  stringField(record, "head_hash"),
			GenTime:   stringField(record, "gen_time"),
			SignerKid: stringField(record, "signer_kid"),
			Alg:       stringField(record, "alg"),
			Signature: stringField(record, "signature"),
		}
		return VerifyBucketStamp(stamp, keys, stamp.HeadHash)
	}
	response, err := base64.StdEncoding.DecodeString(stringField(record, "response_der_b64"))
	if err != nil {
		return append(problems, "anchor unparsable: "+err.Error())
	}
	info, err := ParseTimestampResp(response)
	if err != nil {
		return append(problems, "anchor unparsable: "+err.Error())
	}
	head := stringField(record, "head_hash")
	if info.MessageImprint != head {
		problems = append(problems, "TSTInfo names a different digest")
	}
	stored, err := base64.StdEncoding.DecodeString(stringField(record, "request_der_b64"))
	if err != nil {
		return append(problems, "anchor unparsable: "+err.Error())
	}
	expected, err := BuildTimestampReq(head)
	if err != nil || !bytes.Equal(stored, expected) {
		problems = append(problems, "stored request does not match the recorded head hash")
	}
	return problems
}

// Offline status-age labels (P4-R08). VALID_AT_DECISION_TIME refuses only
// the authority-now claim; it never invalidates the historical record.
const (
	OfflineStatusCurrent             = "CURRENT"
	OfflineStatusValidAtDecisionTime = "VALID_AT_DECISION_TIME"
	OfflineStatusRevoked             = "REVOKED"
	OfflineStatusUnverifiable        = "UNVERIFIABLE"
)

// OfflineStatusEntry states, for one bundled status token, the age the
// verification relies on and whether that reliance is current, historical
// only, revoked now, or unverifiable.
type OfflineStatusEntry struct {
	Index             int
	IssuedAt          int64
	ExpiresAt         int64
	AgeSeconds        int64
	MaxAgeSeconds     int
	URI               string
	ReferencedRevoked bool
	AnyRevoked        bool
	MissingReference  bool
	RefIndex          int
	Label             string
}

// OfflineStatusReport derives each bundled token's relied status age at
// `now`. The effective max-age is the bundle profile's max_status_age capped
// by the token's ttl (the verifyStatusToken convention); a token past it —
// or past its structural exp — is VALID_AT_DECISION_TIME with its age, never
// current. A revocation at an index a bundled delegation references is
// REVOKED (printed as revocation, never plain valid); revocations at
// unreferenced indexes do not revoke the report for other subjects.
func OfflineStatusReport(bundle EvidenceBundle, now time.Time) []OfflineStatusEntry {
	type statusRef struct {
		URI string
		Idx int
	}
	referenced := map[statusRef]bool{}
	refs := []statusRef{}
	for _, raw := range bundle.Delegations {
		if sl := AsMap(AsMap(raw)["status_list"]); sl != nil {
			ref := statusRef{URI: stringField(sl, "uri"), Idx: intValue(sl["idx"])}
			if !referenced[ref] {
				referenced[ref] = true
				refs = append(refs, ref)
			}
		}
	}
	profileMaxAge := intValue(bundle.Profile["max_status_age"])
	skew := int64(intValue(bundle.Profile["max_clock_skew"]))
	nowUnix := now.Unix()
	entries := make([]OfflineStatusEntry, 0, len(bundle.StatusTokens))
	seen := map[statusRef]bool{}
	markURISeen := func(uri string) {
		for ref := range referenced {
			if ref.URI == uri {
				seen[ref] = true
			}
		}
	}
	for i, token := range bundle.StatusTokens {
		entry := OfflineStatusEntry{Index: i}
		parts := splitToken(token)
		if len(parts) != 3 {
			entry.Label = OfflineStatusUnverifiable
			entries = append(entries, entry)
			continue
		}
		payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			entry.Label = OfflineStatusUnverifiable
			entries = append(entries, entry)
			continue
		}
		value, err := DecodeJSON(payloadJSON)
		if err != nil {
			entry.Label = OfflineStatusUnverifiable
			entries = append(entries, entry)
			continue
		}
		payload := AsMap(value)
		entry.IssuedAt = int64(intValue(payload["iat"]))
		entry.ExpiresAt = int64(intValue(payload["exp"]))
		entry.URI = stringField(payload, "sub")
		// P4-C (F9): report the true signed age, never clamped. A future iat is
		// labelled UNVERIFIABLE below.
		entry.AgeSeconds = nowUnix - entry.IssuedAt
		effectiveMax := profileMaxAge
		if ttl := intValue(payload["ttl"]); ttl > 0 && (effectiveMax == 0 || ttl < effectiveMax) {
			effectiveMax = ttl
		}
		entry.MaxAgeSeconds = effectiveMax
		if err := verifyArchivedStatusToken(token, bundle.SignerKeys); err != nil {
			entry.Label = OfflineStatusUnverifiable
			markURISeen(entry.URI)
			entries = append(entries, entry)
			continue
		}
		count := intValue(payload["status_count"])
		statuses, err := DecodeStatusList(AsMap(payload["status_list"]), count)
		if err != nil {
			entry.Label = OfflineStatusUnverifiable
			markURISeen(entry.URI)
			entries = append(entries, entry)
			continue
		}
		for idx, status := range statuses {
			seen[statusRef{URI: entry.URI, Idx: idx}] = true
			if status != StatusValid {
				entry.AnyRevoked = true
				if referenced[statusRef{URI: entry.URI, Idx: idx}] {
					entry.ReferencedRevoked = true
				}
			}
		}
		future := entry.IssuedAt > nowUnix+skew
		switch {
		case entry.ReferencedRevoked:
			entry.Label = OfflineStatusRevoked
		case future:
			entry.Label = OfflineStatusUnverifiable
		case effectiveMax <= 0 || entry.AgeSeconds > int64(effectiveMax) ||
			(entry.ExpiresAt > 0 && nowUnix > entry.ExpiresAt):
			entry.Label = OfflineStatusValidAtDecisionTime
		default:
			entry.Label = OfflineStatusCurrent
		}
		entries = append(entries, entry)
	}
	// P4-C (F9): a delegation reference with no bundled token is reported as
	// UNVERIFIABLE rather than silently omitted.
	for _, ref := range refs {
		if !seen[ref] {
			entries = append(entries, OfflineStatusEntry{
				Index: -1, URI: ref.URI, RefIndex: ref.Idx,
				MissingReference: true, Label: OfflineStatusUnverifiable,
			})
		}
	}
	return entries
}

func verifyArchivedStatusToken(token string, keys map[string]string) error {
	parts := splitToken(token)
	if len(parts) != 3 {
		return errors.New("malformed statuslist+jwt")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	value, err := DecodeJSON(payloadJSON)
	if err != nil {
		return err
	}
	payload := AsMap(value)
	iat := intValue(payload["iat"])
	ttl := intValue(payload["ttl"])
	if ttl <= 0 {
		ttl = 1 << 30
	}
	_, err = VerifyStatusToken(token, keys, iat, ttl)
	return err
}

func prefixProblems(prefix string, problems []string) []string {
	out := make([]string, 0, len(problems))
	for _, problem := range problems {
		out = append(out, prefix+": "+problem)
	}
	return out
}

// WriteBundle writes a bundle as canonical JSONL-compatible single JSON.
func WriteBundle(path string, bundle EvidenceBundle) error {
	data, err := CanonicalJSON(bundle.ToMap())
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// LoadEvidenceBundle reads a bundle from disk.
func LoadEvidenceBundle(path string) (EvidenceBundle, error) {
	data, err := readBoundedFile(path, maxBundleBytes)
	if err != nil {
		return EvidenceBundle{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return EvidenceBundle{}, err
	}
	return evidenceBundleFromMap(AsMap(value)), nil
}

func evidenceBundleFromMap(raw map[string]any) EvidenceBundle {
	bundle := EvidenceBundle{
		Version: stringField(raw, "version"), CreatedAt: stringField(raw, "created_at"),
		Fleet: stringField(raw, "fleet"), Profile: AsMap(raw["profile"]),
		Manifest: AsMap(raw["manifest"]), SignerKeys: map[string]string{},
	}
	for kid, material := range AsMap(raw["signer_keys"]) {
		bundle.SignerKeys[kid] = stringValue(material)
	}
	// Preserve empty-but-present arrays: the manifest digest covers the exact
	// canonical body, where an empty array ("[]") differs from a missing one
	// ("null"). Appending onto a nil slice would silently convert [] to null
	// and break manifest verification after a file round-trip.
	if raw["receipts"] != nil {
		bundle.Receipts = []map[string]any{}
	}
	for _, item := range AsSlice(raw["receipts"]) {
		bundle.Receipts = append(bundle.Receipts, AsMap(item))
	}
	if raw["delegations"] != nil {
		bundle.Delegations = []map[string]any{}
	}
	for _, item := range AsSlice(raw["delegations"]) {
		bundle.Delegations = append(bundle.Delegations, AsMap(item))
	}
	if raw["profiles"] != nil {
		bundle.Profiles = []map[string]any{}
	}
	for _, item := range AsSlice(raw["profiles"]) {
		bundle.Profiles = append(bundle.Profiles, AsMap(item))
	}
	if raw["anchors"] != nil {
		bundle.Anchors = []map[string]any{}
	}
	for _, item := range AsSlice(raw["anchors"]) {
		bundle.Anchors = append(bundle.Anchors, AsMap(item))
	}
	if raw["status_tokens"] != nil {
		bundle.StatusTokens = []string{}
	}
	for _, item := range AsSlice(raw["status_tokens"]) {
		bundle.StatusTokens = append(bundle.StatusTokens, stringValue(item))
	}
	return bundle
}

// EvidenceStore is the custody boundary: the issuer writes, never reads back
// through our infrastructure.
type EvidenceStore interface {
	Put(bundle EvidenceBundle) (string, error)
}

// LocalStore writes bundles to a customer-controlled directory.
type LocalStore struct{ Dir string }

func (s LocalStore) Put(bundle EvidenceBundle) (string, error) {
	if err := os.MkdirAll(s.Dir, 0o755); err != nil {
		return "", err
	}
	digest := stringField(bundle.Manifest, "digest")
	if len(digest) < 16 {
		digest = DigestSHA256([]byte(bundle.CreatedAt))
	}
	path := filepath.Join(s.Dir, "evidence-"+digest[:16]+".json")
	if err := WriteBundle(path, bundle); err != nil {
		return "", err
	}
	return path, nil
}

// PresignedURLStore writes to S3/GCS via a customer-provided presigned URL.
// Object-lock/retention policy is configured at the provider, not in code.
type PresignedURLStore struct {
	URL    string
	Client *http.Client
}

func (s PresignedURLStore) Put(bundle EvidenceBundle) (string, error) {
	data, err := CanonicalJSON(bundle.ToMap())
	if err != nil {
		return "", err
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	request, err := http.NewRequest(http.MethodPut, s.URL, strings.NewReader(string(data)))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("evidence store returned HTTP %d", response.StatusCode)
	}
	return s.URL, nil
}

// ExportAuditBundle writes a customer-owned audit directory: a portable
// evidence bundle plus a signer-key directory of public verification
// material and a short offline runbook. No private key is written. The
// exported bundle verifies with VerifyEvidenceBundleFile offline.
func ExportAuditBundle(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "signer-keys"), 0o755); err != nil {
		return err
	}
	demo, err := buildDemoLedger()
	if err != nil {
		return err
	}
	token, err := BuildStatusToken("https://example.invalid/status", []int{0x00, 0x01},
		demo.signer, int(dateTimeNow().Unix()), int(dateTimeNow().Unix())+600, 300, 1)
	if err != nil {
		return err
	}
	bundle, err := BuildEvidenceBundle("audit", demo.ledger, []Delegation{demo.delegation},
		ExampleProfile(), nil, []string{token}, nil)
	if err != nil {
		return err
	}
	if err := WriteBundle(filepath.Join(dir, "evidence-bundle.json"), bundle); err != nil {
		return err
	}
	for kid, material := range bundle.SignerKeys {
		if !validKeyID(kid) {
			return fmt.Errorf("signer key id %q is not a safe filename", kid)
		}
		if len(material) > 1000 || strings.Contains(material, "BEGIN PUBLIC KEY") {
			if err := os.WriteFile(filepath.Join(dir, "signer-keys", kid+".pub"), []byte(material), 0o644); err != nil {
				return err
			}
		}
	}
	return os.WriteFile(filepath.Join(dir, "AUDIT.md"), []byte(`# Audit bundle

Offline verification (no network, no agentid service):

    agentid evidence verify --self-consistent --file evidence-bundle.json
    (or pin trusted keys: agentid evidence verify --keys trusted-keys.json --file evidence-bundle.json)

The bundle contains receipts, delegation, profile, signer public keys and
status tokens. signer-keys/ holds public material only (0644). Never
write a private key here. Verify the bundle digest in manifest.digest.
`), 0o644)
}

// VerifyEvidenceBundleRequireAnchors verifies bundle + requires at least one anchor.
func VerifyEvidenceBundleRequireAnchors(bundle EvidenceBundle) []string {
	problems := VerifyEvidenceBundle(bundle)
	if len(bundle.Anchors) == 0 {
		problems = append(problems, "no anchors; --require-anchors")
	}
	return problems
}

// VerifyEvidenceBundleTrustedKeys verifies with external trusted keys instead
// of self-supplied `SignerKeys`; rejects self-crafted bundle keys. NOT claiming
// signed `Manifest`.
func VerifyEvidenceBundleTrustedKeys(bundle EvidenceBundle, trustedKeys map[string]string) []string {
	trusted := map[string]string{}
	for k, v := range trustedKeys {
		trusted[k] = v
	}
	if len(trusted) == 0 {
		return []string{"trusted keys required"}
	}
	// strict no-self-crafted: replace bundle keys with trusted
	bundle.SignerKeys = trusted
	return VerifyEvidenceBundle(bundle)
}

// rederiveBundleVerdicts re-derives each intent verdict from the bundled
// delegations+profile with the gate's own Validate core (P14-R03/R10:
// sans-IO shared core). Only authority-escalation diffs fail verification
// (recorded allow, re-derived deny for non-stateful reasons): conservative
// diffs and stateful-predicate divergences (approval consumption, budget
// windows, sum_max state) are not proof of forgery and are left to the
// operator-facing simulate report.
func rederiveBundleVerdicts(bundle EvidenceBundle, ledger *Ledger, delegations map[string]Delegation, profile Profile) []string {
	var problems []string
	chainFor := func(leafID string) ([]Delegation, []byte, bool) {
		leaf, ok := delegations[leafID]
		if !ok {
			return nil, nil, false
		}
		var reversed []Delegation
		visited := map[string]bool{}
		current := leaf
		for {
			if visited[current.ID] {
				// Cyclic parentage in a crafted bundle: fail closed
				// instead of spinning (P14-R04 availability).
				problems = append(problems, fmt.Sprintf("VF-E007 cyclic delegation chain at %s", current.ID))
				return nil, nil, false
			}
			visited[current.ID] = true
			reversed = append(reversed, current)
			parentID, _ := current.ParentDelegationID.(string)
			if parentID == "" {
				break
			}
			parent, ok := delegations[parentID]
			if !ok {
				return nil, nil, false
			}
			current = parent
		}
		chain := make([]Delegation, 0, len(reversed))
		for i := len(reversed) - 1; i >= 0; i-- {
			chain = append(chain, reversed[i])
		}
		root := chain[0]
		rootPEM := bundle.SignerKeys[root.Signature.Kid]
		if rootPEM == "" {
			return nil, nil, false
		}
		return chain, []byte(rootPEM), true
	}
	targets := TombstonesFromLedger(ledger)
	for _, receipt := range ledger.Receipts {
		if _, redacted := targets[receipt.ID]; redacted {
			continue // envelope/evidence intentionally redacted under tombstone
		}
		if _, isResult := receipt.Outcome["downstream_status"]; isResult {
			continue
		}
		// Integrity first: retained-evidence envelope digest must recompute.
		// (actionFromReceipt is integrity-gated and fails exactly on
		// tampered evidence, so detect that here as VF-E007.)
		if receipt.ActionType == "tombstone" {
			continue
		}
		if recorded := stringField(receipt.Decision, "envelope_digest"); recorded != "" {
			if recomputed, ok := envelopeDigestFromReceipt(receipt); ok && recomputed != recorded {
				problems = append(problems, fmt.Sprintf("VF-E007 receipt[%s] recorded envelope does not recompute (evidence tampered)", receipt.ID))
				continue
			}
		}
		if stringField(receipt.Decision, "result") != "allowed" {
			continue
		}
		action, ok := actionFromReceipt(*receipt)
		if !ok {
			continue
		}
		chain, rootPEM, ok := chainFor(receipt.DelegationID)
		if !ok {
			continue
		}
		result := Validate(chain, action, profile, rootPEM, ValidationOptions{At: receipt.IssuedAt})
		if result.Outcome == "valid" {
			continue
		}
		reason := strings.ToLower(result.Reason)
		if strings.Contains(reason, "approval") || strings.Contains(reason, "budget") || strings.Contains(reason, "sum") {
			continue // stateful classes: simulate-only divergence, not forgery proof
		}
		problems = append(problems, fmt.Sprintf("VF-E007 receipt[%s] recorded allowed but re-derives deny: %s", receipt.ID, result.Reason))
	}
	return problems
}

// validKeyID reports whether kid is safe to use as a filename component
// (no separators, no traversal) for key export (P14-R04).
func validKeyID(kid string) bool {
	if kid == "" || strings.HasPrefix(kid, ".") || strings.Contains(kid, "..") {
		return false
	}
	for _, r := range kid {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			continue
		}
		return false
	}
	return true
}
