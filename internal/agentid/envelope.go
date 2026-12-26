package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

// reservedEnvelopeKeys are structural envelope fields that are never copied
// into attributes (their values live on the Envelope itself).
var reservedEnvelopeKeys = map[string]bool{
	"action": true, "system": true, "resource_type": true,
	"resource_id": true, "nonce": true, "external_ref": true,
	"stage": true, "approval_request_id": true,
	// identity/authority fields that are never envelope attributes; the gate
	// sets the actor from the session/chain and never from payload.
	"principal": true, "approver": true, "actor": true,
	"delegation_id": true, "caps": true, "policy_digest": true,
	"resource": true, "attestation": true,
	// P10 §P10.3 operator-pinned fields live on the Envelope itself.
	"provenance": true, "tool_schema_digest": true, "tool_manifest_digest": true,
}

// reservedAuthorityKeys is the single normative reserved-key list (P10 §3
// plus the gate's own authority fields): agent input can never map to any of
// these. P5-R02/P10-R02. The gate's own action map may still carry legitimate
// authority values (provenance, effect, budget_key, sensitivity_tier,
// tool digests); these are excluded from agent input, not from the envelope's
// attributes when the gate stamps them from operator config.
// envelopeOperatorFields are the §P10.3 operator fields carried on the
// Envelope itself (never attributes, in either direction).
var envelopeOperatorFields = map[string]bool{
	"actor": true, "delegation_id": true, "provenance": true,
	"policy_digest": true, "tool_schema_digest": true, "tool_manifest_digest": true,
}

var reservedAuthorityKeys = map[string]bool{
	"action": true, "system": true, "resource": true,
	"resource_type": true, "resource_id": true,
	"delegation_id": true, "actor": true, "principal": true,
	"approver": true, "caps": true, "stage": true, "nonce": true,
	"external_ref": true, "approval_request_id": true,
	"policy_digest": true, "tool_schema_digest": true,
	"tool_manifest_digest": true, "provenance": true,
	"effect": true, "budget_key": true, "sensitivity_tier": true,
	"attestation": true,
}

// impliedActsForKeys are agent-supplied stand-ins for a delegation link.
// They are never authority: an attempt is denied (ID-E006).
var impliedActsForKeys = map[string]bool{
	"acts_for": true, "on_behalf_of": true, "acting_as": true, "delegated_by": true,
}

// IsReservedAuthorityKey reports whether key is reserved authority input.
func IsReservedAuthorityKey(key string) bool { return reservedAuthorityKeys[key] }

// ReservedKeyAttempts returns the sorted reserved authority keys present in
// agent input. approval_request_id is excluded: it is a recognised reference
// consumed by the approval lookup, not an ignored authority field.
func ReservedKeyAttempts(input map[string]any) []string {
	attempts := []string{}
	for key := range input {
		if reservedAuthorityKeys[key] && key != "approval_request_id" {
			attempts = append(attempts, key)
		}
	}
	sort.Strings(attempts)
	return attempts
}

// ImpliedActsForKey returns the first implied acts-for key present in input,
// or empty when none is present.
func ImpliedActsForKey(input map[string]any) string {
	keys := make([]string, 0)
	for key := range input {
		if impliedActsForKeys[key] {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return ""
	}
	sort.Strings(keys)
	return keys[0]
}

// Envelope is the canonical unit of approval, validation and receipt.
type Envelope struct {
	Action     string
	System     string
	Resource   map[string]any
	Attributes map[string]any
	Nonce      any
	Stage      string
	// P10 §P10.3 operator/session-owned fields (never agent attributes).
	Actor              string
	DelegationID       string
	Provenance         []string
	ToolSchemaDigest   string
	ToolManifestDigest string
	PolicyDigest       string
	// Flat-reconstruction-only fields (never in the digested ToMap):
	// preserved so ToFlatAction reproduces the decided action shape.
	ExternalRef       any
	ApprovalRequestID any
}

// BuildEnvelope projects a flat action request into the canonical envelope.
func BuildEnvelope(request map[string]any) (Envelope, error) {
	action, ok := request["action"].(string)
	if !ok || action == "" {
		return Envelope{}, errors.New("action envelope requires 'action'")
	}
	system, ok := request["system"].(string)
	if !ok || system == "" {
		return Envelope{}, errors.New("action envelope requires 'system'")
	}
	attributes := make(map[string]any)
	for key, value := range request {
		if !reservedEnvelopeKeys[key] {
			// Deep copy: the envelope is immutable after construction
			// (decided == executed, P10-R04/R06) and must not alias the
			// caller's nested maps/slices.
			attributes[key] = cloneAnyValue(value)
		}
	}
	stage, _ := request["stage"].(string)
	if err := validateOperatorFieldTypes(request); err != nil {
		return Envelope{}, err
	}
	if err := synthesizeMoney(attributes); err != nil {
		return Envelope{}, err
	}

	return Envelope{
		Action: action,
		System: system,
		Stage:  stage,
		Resource: map[string]any{
			"type": request["resource_type"],
			"id":   request["resource_id"],
		},
		Attributes:         attributes,
		Nonce:              cloneAnyValue(request["nonce"]),
		Actor:              actorIDValue(request["actor"]),
		DelegationID:       stringValue(request["delegation_id"]),
		Provenance:         stringListValue(request["provenance"]),
		ToolSchemaDigest:   stringValue(request["tool_schema_digest"]),
		ToolManifestDigest: stringValue(request["tool_manifest_digest"]),
		PolicyDigest:       stringValue(request["policy_digest"]),
		ExternalRef:        cloneAnyValue(request["external_ref"]),
		ApprovalRequestID:  cloneAnyValue(request["approval_request_id"]),
	}, nil
}

// stringListValue coerces a JSON array of strings (or []string) to []string.
func stringListValue(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []string:
		return append([]string{}, t...)
	case []any:
		out := []string{}
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// synthesizeMoney turns the `amount` + `currency` envelope attributes into
// the canonical tagged minor-unit money value (founder decision 2, P3-R01):
// {"kind":"decimal","unit":"<CCY>-minor","value":"<integer minor units>"}.
// It runs at the envelope boundary, so every consumer (predicate evaluation,
// envelope digest, approvals bound to that digest) sees the same canonical
// money value, while the authored `currency` attribute stays as evidence.
//
// Exactness is the whole rule: the amount must convert to a whole number of
// minor units of a KNOWN currency (unitDecimals) through the exact decimal
// grammar, never through a float. A fractional minor unit, an unknown or
// non-string currency, a float, or any non-numeric amount is refused here —
// the caller denies, nothing is rounded or guessed. An amount with NO
// currency attribute is left exactly as authored (dimensionless): no
// currency is ever invented for it, so a money predicate against it is a
// unit mismatch downstream. An already-tagged money amount is canonicalized
// (integer-minor spelling) and must agree with the currency attribute.
func synthesizeMoney(attributes map[string]any) error {
	raw, ok := attributes["amount"]
	if !ok {
		return nil
	}
	currencyRaw, hasCurrency := attributes["currency"]
	if !hasCurrency {
		return nil
	}
	currency, ok := currencyRaw.(string)
	if !ok || currency == "" {
		return fmt.Errorf("envelope amount currency must be a currency code string, got %T", currencyRaw)
	}
	if tagged, isMap := raw.(map[string]any); isMap {
		value, err := AttributeValueOf(tagged)
		if err != nil {
			return fmt.Errorf("envelope amount: %w", err)
		}
		if value.Kind != ValueDecimal || !isMoneyUnit(value.Unit) {
			return fmt.Errorf("envelope amount: tagged value is not minor-unit money (kind %s, unit %q)", value.Kind, value.Unit)
		}
		if err := checkMoneyCurrency(value, currency); err != nil {
			return err
		}
		minor, err := moneyMinorUnits(value)
		if err != nil {
			return fmt.Errorf("envelope amount: %w", err)
		}
		attributes["amount"] = map[string]any{
			"kind": "decimal", "unit": value.Unit, "value": minor.String(),
		}
		return nil
	}
	decimals, err := unitDecimals(currency)
	if err != nil {
		return fmt.Errorf("envelope amount: %w", err)
	}
	amount, err := toDecimal(raw)
	if err != nil {
		return fmt.Errorf("envelope amount: %w", err)
	}
	scale := new(big.Rat).SetInt(pow10Big(decimals))
	scaled := new(big.Rat).Mul(amount, scale)
	if !scaled.IsInt() {
		return fmt.Errorf("envelope amount %s is not a whole number of %s minor units and cannot be represented exactly", amount.RatString(), currency)
	}
	attributes["amount"] = map[string]any{
		"kind": "decimal", "unit": currency + "-minor", "value": scaled.Num().String(),
	}
	return nil
}

func checkMoneyCurrency(value AttributeValue, currency string) error {
	taggedCurrency, _ := strings.CutSuffix(value.Unit, "-minor")
	if taggedCurrency != currency {
		return fmt.Errorf("envelope amount: money unit %q does not match the currency attribute %q", value.Unit, currency)
	}
	return nil
}

func pow10Big(n int) *big.Int {
	out := big.NewInt(1)
	for i := 0; i < n; i++ {
		out.Mul(out, big.NewInt(10))
	}
	return out
}

// ToMap produces the exact structure hashed for envelope digests.
func (e Envelope) ToMap() map[string]any {
	out := map[string]any{
		"action":     e.Action,
		"system":     e.System,
		"resource":   e.Resource,
		"attributes": e.Attributes,
		"nonce":      e.Nonce,
	}
	if e.Stage != "" {
		out["stage"] = e.Stage
	}
	if e.Actor != "" {
		out["actor"] = e.Actor
	}
	if e.DelegationID != "" {
		out["delegation_id"] = e.DelegationID
	}
	if len(e.Provenance) > 0 {
		prov := make([]any, len(e.Provenance))
		for i, p := range e.Provenance {
			prov[i] = p
		}
		out["provenance"] = prov
	}
	if e.ToolSchemaDigest != "" {
		out["tool_schema_digest"] = e.ToolSchemaDigest
	}
	if e.ToolManifestDigest != "" {
		out["tool_manifest_digest"] = e.ToolManifestDigest
	}
	if e.PolicyDigest != "" {
		out["policy_digest"] = e.PolicyDigest
	}
	return out
}

// ParseEnvelope reconstructs an Envelope from its canonical ToMap form
// (P10-R09: canonicalize(parse(canonicalize(e))) == canonicalize(e)).
func ParseEnvelope(m map[string]any) (Envelope, error) {
	action, ok := m["action"].(string)
	if !ok || action == "" {
		return Envelope{}, errors.New("action envelope requires 'action'")
	}
	system, ok := m["system"].(string)
	if !ok || system == "" {
		return Envelope{}, errors.New("action envelope requires 'system'")
	}
	resource := AsMap(m["resource"])
	rawAttrs := AsMap(m["attributes"])
	if err := validateOperatorFieldTypes(m); err != nil {
		return Envelope{}, err
	}
	attributes := make(map[string]any, len(rawAttrs))
	for k, v := range rawAttrs {
		// Mirror BuildEnvelope exactly: skip structural envelope keys and
		// operator fields (which live on the Envelope itself); effect /
		// budget_key / sensitivity_tier stay digested attributes.
		if reservedEnvelopeKeys[k] || envelopeOperatorFields[k] {
			continue
		}
		attributes[k] = cloneAnyValue(v)
	}
	if err := synthesizeMoney(attributes); err != nil {
		return Envelope{}, err
	}
	return Envelope{
		Action:             action,
		System:             system,
		Stage:              stringValue(m["stage"]),
		Resource:           map[string]any{"type": resource["type"], "id": resource["id"]},
		Attributes:         attributes,
		Nonce:              cloneAnyValue(m["nonce"]),
		Actor:              actorIDValue(m["actor"]),
		DelegationID:       stringValue(m["delegation_id"]),
		Provenance:         stringListValue(m["provenance"]),
		ToolSchemaDigest:   stringValue(m["tool_schema_digest"]),
		ToolManifestDigest: stringValue(m["tool_manifest_digest"]),
		PolicyDigest:       stringValue(m["policy_digest"]),
		ExternalRef:        cloneAnyValue(m["external_ref"]),
		ApprovalRequestID:  cloneAnyValue(m["approval_request_id"]),
	}, nil
}

// ToFlatAction reconstructs the flat request shape from the envelope
// (execution payload derivation, P10-R04): structural fields flatten back,
// money de-synthesizes to a numeric major amount. Agent-only keys that were
// never envelope attributes cannot reappear here.
func (e Envelope) ToFlatAction() map[string]any {
	out := map[string]any{
		"action": e.Action, "system": e.System,
	}
	if e.Resource != nil {
		out["resource_type"] = e.Resource["type"]
		out["resource_id"] = e.Resource["id"]
	}
	if e.Stage != "" {
		out["stage"] = e.Stage
	}
	if e.Nonce != nil {
		out["nonce"] = cloneAnyValue(e.Nonce)
	}
	if e.Actor != "" {
		out["actor"] = e.Actor
	}
	if e.DelegationID != "" {
		out["delegation_id"] = e.DelegationID
	}
	if len(e.Provenance) > 0 {
		prov := make([]any, len(e.Provenance))
		for i, p := range e.Provenance {
			prov[i] = p
		}
		out["provenance"] = prov
	}
	if e.ToolSchemaDigest != "" {
		out["tool_schema_digest"] = e.ToolSchemaDigest
	}
	if e.ToolManifestDigest != "" {
		out["tool_manifest_digest"] = e.ToolManifestDigest
	}
	if e.PolicyDigest != "" {
		out["policy_digest"] = e.PolicyDigest
	}
	if e.ExternalRef != nil {
		out["external_ref"] = cloneAnyValue(e.ExternalRef)
	}
	if e.ApprovalRequestID != nil {
		out["approval_request_id"] = cloneAnyValue(e.ApprovalRequestID)
	}
	for key, value := range e.Attributes {
		out[key] = cloneAnyValue(desynthesizeMoneyAttribute(key, value))
	}
	return out
}

// desynthesizeMoneyAttribute converts a tagged money attribute back to a
// numeric major-unit amount for the executed payload.
func desynthesizeMoneyAttribute(key string, value any) any {
	if key != "amount" {
		return value
	}
	tagged := AsMap(value)
	if tagged["kind"] != "decimal" {
		return value
	}
	unit := stringValue(tagged["unit"])
	if !strings.HasSuffix(unit, "-minor") {
		return value
	}
	minor, err := strconv.ParseInt(stringValue(tagged["value"]), 10, 64)
	if err != nil {
		return value
	}
	currency := strings.TrimSuffix(unit, "-minor")
	decimals, derr := unitDecimals(currency)
	if derr != nil {
		return value // unknown scale: leave tagged form untouched (no silent corruption)
	}
	return json.Number(formatMajorUnits(minor, decimals))
}

func formatMajorUnits(minor int64, decimals int) string {
	sign := ""
	if minor < 0 {
		sign = "-"
		minor = -minor
	}
	scale := int64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	whole := minor / scale
	frac := minor % scale
	if frac == 0 {
		return sign + strconv.FormatInt(whole, 10)
	}
	fracStr := strconv.FormatInt(frac, 10)
	for len(fracStr) < decimals {
		fracStr = "0" + fracStr
	}
	return sign + strconv.FormatInt(whole, 10) + "." + strings.TrimRight(fracStr, "0")
}

// EnvelopeDigest is the content-address of a canonical action envelope.
func EnvelopeDigest(request map[string]any) (string, error) {
	envelope, err := BuildEnvelope(request)
	if err != nil {
		return "", err
	}
	data, err := CanonicalJSON(envelope.ToMap())
	if err != nil {
		return "", err
	}
	return DigestSHA256(data), nil
}

func CanonicalJSONorEmpty(v any) string {
	b, err := CanonicalJSON(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// validateOperatorFieldTypes rejects non-string operator fields and
// non-string provenance elements (EN-E001) instead of coercing them —
// coercion would let 123 and "123" collide in the digest (P10-R01/R10).
func validateOperatorFieldTypes(m map[string]any) error {
	for _, key := range []string{"delegation_id", "policy_digest", "tool_schema_digest", "tool_manifest_digest"} {
		if v, present := m[key]; present && v != nil {
			if _, ok := v.(string); !ok {
				return fmt.Errorf("EN-E001: envelope field %q must be a string", key)
			}
		}
	}
	// actor may be a bare id string or an AgentRef map with a string id.
	if v, present := m["actor"]; present && v != nil {
		switch actor := v.(type) {
		case string:
		case map[string]any:
			if _, ok := actor["id"].(string); !ok {
				return errors.New("EN-E001: envelope actor map must carry a string id")
			}
		default:
			return errors.New("EN-E001: envelope field \"actor\" must be a string or AgentRef map")
		}
	}
	switch prov := m["provenance"].(type) {
	case nil, string, []string:
	case []any:
		for _, item := range prov {
			if _, ok := item.(string); !ok {
				return errors.New("EN-E001: provenance elements must be strings")
			}
		}
	default:
		return errors.New("EN-E001: provenance must be a string or array of strings")
	}
	return nil
}

// actorIDValue extracts the actor id from a string or AgentRef map.
func actorIDValue(v any) string {
	switch actor := v.(type) {
	case string:
		return actor
	case map[string]any:
		return stringValue(actor["id"])
	}
	return ""
}
