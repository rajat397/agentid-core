package agentid

import (
	"testing"
)

// Founder decision 2 (P3-R01/R04 closure): `amount` + `currency` envelope
// attributes are synthesized at the envelope boundary into a canonical tagged
// minor-unit money value. Exact representations only: a decimal string (or
// exact JSON number) that converts to whole minor units of a known currency
// is accepted; fractional-minor-unit, unknown-currency, float or otherwise
// ambiguous amounts are refused at the boundary (denied, never rounded or
// guessed). An amount without a currency stays dimensionless: no currency is
// ever guessed for it.

func moneyAttr(t *testing.T, attributes map[string]any) map[string]any {
	t.Helper()
	tagged := AsMap(attributes["amount"])
	if tagged == nil {
		t.Fatalf("amount attribute = %T %v, want a synthesized tagged money value", attributes["amount"], attributes["amount"])
	}
	return tagged
}

func buildMoneyEnvelope(t *testing.T, amount any, currency any) (Envelope, error) {
	t.Helper()
	request := map[string]any{"action": "ad.credit.purchase", "system": "meta-ads", "amount": amount}
	if currency != nil {
		request["currency"] = currency
	}
	return BuildEnvelope(request)
}

func TestEnvelopeSynthesizesMoneyFromAmountAndCurrency(t *testing.T) {
	cases := []struct {
		name     string
		amount   any
		currency string
		wantUnit string
		wantVal  string
	}{
		{"major decimal string", "12.34", "USD", "USD-minor", "1234"},
		{"whole decimal string", "500", "USD", "USD-minor", "50000"},
		{"exact JSON number", jsonNumberOf("12.34"), "USD", "USD-minor", "1234"},
		{"integer amount", 500, "USD", "USD-minor", "50000"},
		{"trailing zero is exact", "1.200", "USD", "USD-minor", "120"},
		{"exponent spelling exact", jsonNumberOf("1e2"), "USD", "USD-minor", "10000"},
		{"eur minor", "0.99", "EUR", "EUR-minor", "99"},
		{"gbp minor", "10.00", "GBP", "GBP-minor", "1000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := buildMoneyEnvelope(t, tc.amount, tc.currency)
			if err != nil {
				t.Fatalf("build envelope: %v", err)
			}
			tagged := moneyAttr(t, env.Attributes)
			if tagged["kind"] != "decimal" || tagged["unit"] != tc.wantUnit || tagged["value"] != tc.wantVal {
				t.Fatalf("synthesized amount = %v, want {kind:decimal unit:%s value:%s}", tagged, tc.wantUnit, tc.wantVal)
			}
			// The original evidence attributes stay: currency is kept.
			if env.Attributes["currency"] != tc.currency {
				t.Fatalf("currency attribute = %v, want %q (evidence preserved)", env.Attributes["currency"], tc.currency)
			}
			// The synthesized value round-trips through the tagged union.
			value, err := AttributeValueOf(env.Attributes["amount"])
			if err != nil {
				t.Fatalf("synthesized amount does not parse as a tagged value: %v", err)
			}
			if value.Kind != ValueDecimal || value.Unit != tc.wantUnit {
				t.Fatalf("tagged union = %+v, want decimal %s", value, tc.wantUnit)
			}
		})
	}
}

func TestEnvelopeMoneySynthesisRejectsAmbiguousAmounts(t *testing.T) {
	cases := []struct {
		name     string
		amount   any
		currency any
	}{
		{"fractional minor unit", "1.234", "USD"},
		{"fractional minor unit number", jsonNumberOf("0.001"), "USD"},
		{"unknown currency", "10.00", "XXX"},
		{"lowercase currency is not a known code", "10.00", "usd"},
		{"non-string currency", "10.00", 840},
		{"non-numeric amount string", "ten", "USD"},
		{"empty amount string", "", "USD"},
		{"float amount is unrepresentable", float64(12.34), "USD"},
		{"bool amount", true, "USD"},
		{"tagged money conflicting with currency", map[string]any{"kind": "decimal", "unit": "EUR-minor", "value": "100"}, "USD"},
		{"tagged money with fractional minor value", map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "12.5"}, "USD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildMoneyEnvelope(t, tc.amount, tc.currency); err == nil {
				t.Fatalf("amount %v currency %v synthesized without error; want boundary refusal", tc.amount, tc.currency)
			}
		})
	}
}

func TestEnvelopeMoneySynthesisIdempotentAndDimensionlessWithoutCurrency(t *testing.T) {
	// Already-tagged money stays canonical (no double conversion).
	env, err := buildMoneyEnvelope(t,
		map[string]any{"kind": "decimal", "unit": "USD-minor", "value": "1234"}, "USD")
	if err != nil {
		t.Fatalf("tagged money with matching currency: %v", err)
	}
	if got := moneyAttr(t, env.Attributes); got["unit"] != "USD-minor" || got["value"] != "1234" {
		t.Fatalf("tagged money = %v, want canonical USD-minor 1234", got)
	}
	// No currency: amount stays exactly as authored (dimensionless), and no
	// currency is guessed. A money-unit predicate against it is Indeterminate
	// downstream (unit mismatch), never silently converted.
	env, err = buildMoneyEnvelope(t, "12.34", nil)
	if err != nil {
		t.Fatalf("amount without currency must stay dimensionless: %v", err)
	}
	if env.Attributes["amount"] != "12.34" {
		t.Fatalf("dimensionless amount = %v, want authored %q", env.Attributes["amount"], "12.34")
	}
	if _, ok := env.Attributes["currency"]; ok {
		t.Fatal("a currency was synthesized although none was authored")
	}
}

// Through the real validator: a money-unit predicate consumes the synthesized
// envelope value; the legacy dimensionless compiled cap keeps its major-unit
// meaning; a fractional-minor amount is denied at the boundary.
func TestDecisionPathMoneySynthesis(t *testing.T) {
	validate := func(t *testing.T, predicate map[string]any, action map[string]any) ValidationResult {
		t.Helper()
		signer, pub := newSigner(t, "money_key")
		constraints := map[string]any{
			"permissions": []any{map[string]any{"action": "ad.credit.purchase", "system": "meta-ads"}},
			"predicates":  []any{predicate},
		}
		leaf, err := CreateDelegation(nil, map[string]any{"type": "human", "id": "usr"}, "agent",
			constraints, "2030-01-01T00:00:00Z", DelegationOptions{Signer: signer})
		if err != nil {
			t.Fatalf("sign delegation: %v", err)
		}
		return Validate([]Delegation{leaf}, action, ExampleProfile(), pub, ValidationOptions{})
	}
	action := func(amount any, currency string) map[string]any {
		return map[string]any{"action": "ad.credit.purchase", "system": "meta-ads",
			"amount": amount, "currency": currency, "resource_type": "ad", "resource_id": "a1"}
	}
	moneyMax := map[string]any{"type": "max", "path": "/attributes/amount",
		"value": "50000", "unit": "USD-minor"}

	if got := validate(t, moneyMax, action(400, "USD")); got.Outcome != "valid" {
		t.Fatalf("400 USD against a USD-minor max of 50000 = %s (%s), want valid", got.Outcome, got.Reason)
	}
	if got := validate(t, moneyMax, action(600, "USD")); got.Outcome != "invalid" {
		t.Fatalf("600 USD against a USD-minor max of 50000 = %s (%s), want invalid", got.Outcome, got.Reason)
	}
	// Legacy dimensionless cap (how the compiler still writes caps): the
	// bound is major units, the envelope currency names the unit.
	legacyMax := map[string]any{"type": "max", "path": "/attributes/amount", "value": "500.00"}
	if got := validate(t, legacyMax, action("400.00", "USD")); got.Outcome != "valid" {
		t.Fatalf("400.00 USD against dimensionless max 500.00 = %s (%s), want valid", got.Outcome, got.Reason)
	}
	if got := validate(t, legacyMax, action("600.00", "USD")); got.Outcome != "invalid" {
		t.Fatalf("600.00 USD against dimensionless max 500.00 = %s (%s), want invalid", got.Outcome, got.Reason)
	}
	// A fractional minor unit never rounds into a decision.
	if got := validate(t, legacyMax, action("1.234", "USD")); got.Outcome == "valid" {
		t.Fatal("fractional-minor amount 1.234 USD was allowed; want boundary denial")
	}
	// An unknown currency never guesses a scale.
	if got := validate(t, legacyMax, action("10.00", "XXX")); got.Outcome == "valid" {
		t.Fatal("amount in unknown currency XXX was allowed; want boundary denial")
	}
	// A money predicate against a dimensionless (currency-less) amount is
	// Indeterminate, never converted.
	bare := map[string]any{"action": "ad.credit.purchase", "system": "meta-ads",
		"amount": 400, "resource_type": "ad", "resource_id": "a1"}
	if got := validate(t, moneyMax, bare); got.Outcome == "valid" {
		t.Fatal("currency-less amount satisfied a USD-minor predicate; want indeterminate/denied")
	}
}
