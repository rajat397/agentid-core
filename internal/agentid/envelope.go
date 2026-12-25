package agentid

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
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
}

// reservedAuthorityKeys is the single normative reserved-key list (P10 §3
// plus the gate's own authority fields): agent input can never map to any of
// these. P5-R02/P10-R02. The gate's own action map may still carry legitimate
// authority values (provenance, effect, budget_key, sensitivity_tier,
// tool digests); these are excluded from agent input, not from the envelope's
// attributes when the gate stamps them from operator config.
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
			attributes[key] = value
		}
	}
	stage, _ := request["stage"].(string)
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
		Attributes: attributes,
		Nonce:      request["nonce"],
	}, nil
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
	return out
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
