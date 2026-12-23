package agentid

import (
	"encoding/json"
	"strings"
	"testing"
)

// This file is P3-R07 at the parser level: one strict decoding rule for every
// trust boundary. Duplicate object keys are refused (never last-wins), NaN and
// Infinity are refused, and a number the declared type cannot hold exactly is
// refused instead of rounded.

// TestDecodeJSONRejectsDuplicateKeys is P3-R07: `{"a":1,"a":2}` is rejected
// with PR-E002, at every nesting level and however the second key is spelled
// (an escape that decodes to the same key is the same key).
func TestDecodeJSONRejectsDuplicateKeys(t *testing.T) {
	cases := map[string]string{
		"top level":            `{"a":1,"a":2}`,
		"nested object":        `{"outer":{"a":1,"a":2}}`,
		"object in array":      `[{"a":1,"a":2}]`,
		"second duplicate":     `{"a":1,"b":2,"a":3}`,
		"unicode escape":       `{"a":1,"\u0061":2}`,
		"duplicate null value": `{"a":null,"a":null}`,
	}
	for name, document := range cases {
		t.Run(name, func(t *testing.T) {
			value, err := DecodeJSON([]byte(document))
			if err == nil {
				t.Fatalf("duplicate key accepted, last-wins value %v", value)
			}
			if !strings.Contains(err.Error(), "PR-E002") {
				t.Fatalf("error %q does not name PR-E002", err)
			}
		})
	}
}

// TestDecodeJSONRejectsNonFiniteLiterals is P3-R07 for NaN and Infinity: they
// are not JSON numbers, and no parser in the chain may accept them.
func TestDecodeJSONRejectsNonFiniteLiterals(t *testing.T) {
	for _, document := range []string{
		`NaN`, `Infinity`, `-Infinity`, `{"a":NaN}`, `[1,Infinity]`,
	} {
		if value, err := DecodeJSON([]byte(document)); err == nil {
			t.Errorf("%s accepted as %v", document, value)
		}
	}
}

// TestDecodeJSONRejectsTrailingData: exactly one JSON value per document, so
// a second value or garbage after it is refused rather than ignored.
func TestDecodeJSONRejectsTrailingData(t *testing.T) {
	for _, document := range []string{
		`{"a":1}{"b":2}`, `{"a":1} garbage`, `1 2`, `{} []`,
	} {
		if value, err := DecodeJSON([]byte(document)); err == nil {
			t.Errorf("%s accepted as %v", document, value)
		}
	}
	if _, err := DecodeJSON(nil); err == nil {
		t.Error("empty input accepted")
	}
}

// TestDecodeJSONKeepsExactNumbers: the strict decoder never produces a
// float64 - 2^53+1 survives and every spelling stays as written.
func TestDecodeJSONKeepsExactNumbers(t *testing.T) {
	value, err := DecodeJSON([]byte(`{"big":9007199254740993,"frac":0.1,"exp":1e3}`))
	if err != nil {
		t.Fatal(err)
	}
	object := AsMap(value)
	want := map[string]json.Number{
		"big":  "9007199254740993",
		"frac": "0.1",
		"exp":  "1e3",
	}
	for key, spelling := range want {
		got, ok := object[key].(json.Number)
		if !ok || got != spelling {
			t.Errorf("%s = %v (%T), want json.Number %q", key, object[key], object[key], spelling)
		}
	}
}

// TestDecodeJSONAcceptsWellFormed is the positive control: strictness must not
// refuse ordinary documents.
func TestDecodeJSONAcceptsWellFormed(t *testing.T) {
	document := `{"a":1,"b":[true,null,"x",{"c":1.5e2}],"d":{}}`
	value, err := DecodeJSON([]byte(document))
	if err != nil {
		t.Fatalf("well-formed document refused: %v", err)
	}
	if AsMap(value) == nil {
		t.Fatalf("top level is not an object: %T", value)
	}
}

// TestDecodeJSONIntoRejectsInexactNumbers is P3-R07 for declared types: a
// number the target field cannot hold exactly is an error, never a rounded or
// truncated value, while interface-typed fields keep the exact spelling.
func TestDecodeJSONIntoRejectsInexactNumbers(t *testing.T) {
	type declared struct {
		Count int `json:"count"`
		Note  any `json:"note"`
	}
	bad := map[string]string{
		"exponent into int": `{"count":1e3}`,
		"fraction into int": `{"count":1.5}`,
		"overflow into int": `{"count":9223372036854775808}`,
		"string into int":   `{"count":"500"}`,
		"bool into int":     `{"count":true}`,
	}
	for name, document := range bad {
		var target declared
		if err := DecodeJSONInto([]byte(document), &target); err == nil {
			t.Errorf("%s: accepted as %+v", name, target)
		}
	}
	var target declared
	if err := DecodeJSONInto([]byte(`{"count":9007199254740992,"note":9007199254740993}`), &target); err != nil {
		t.Fatalf("exact values refused: %v", err)
	}
	if target.Count != 9007199254740992 {
		t.Fatalf("count = %d, want 9007199254740992", target.Count)
	}
	if note, ok := target.Note.(json.Number); !ok || note != json.Number("9007199254740993") {
		t.Fatalf("note = %v (%T), want exact json.Number 9007199254740993", target.Note, target.Note)
	}
}

// TestDecodeJSONIntoRejectsDuplicateKeys: the typed path shares the strict
// rule; a duplicate is refused before any field is set.
func TestDecodeJSONIntoRejectsDuplicateKeys(t *testing.T) {
	var target struct {
		Mode string `json:"mode"`
	}
	if err := DecodeJSONInto([]byte(`{"mode":"enforce","mode":"shadow"}`), &target); err == nil {
		t.Fatalf("duplicate key accepted, last-wins mode %q", target.Mode)
	}
}

// TestDecimalParserRejectsNonJSONSpellings is P3-R07 for decimals: only the
// exact JSON number grammar is a decimal. NaN, Infinity, hex, rationals,
// leading-dot forms and negative zero are refused, never approximated.
func TestDecimalParserRejectsNonJSONSpellings(t *testing.T) {
	for _, text := range []string{
		"NaN", "Infinity", "-Infinity", "inf", "0x10", "1/3", ".5", "1_000", "-0", "-0.0",
	} {
		if value, err := parseNumberText(text); err == nil {
			t.Errorf("%q accepted as the decimal %s", text, value.Num.RatString())
		}
	}
	for _, text := range []string{"0", "500", "1e3", "-12.5", "0.30"} {
		if _, err := parseNumberText(text); err != nil {
			t.Errorf("%q refused: %v", text, err)
		}
	}
}

// TestToDecimalRejectsNonJSONSpellings: the legacy decimal reader shares the
// one exact grammar, so a mandate cap of "0x10" or "1/3" is a parse error and
// never 16 or one third.
func TestToDecimalRejectsNonJSONSpellings(t *testing.T) {
	for _, value := range []any{"NaN", "Infinity", "0x10", "1/3", ".5"} {
		if rat, err := toDecimal(value); err == nil {
			t.Errorf("%v accepted as the decimal %s", value, rat.RatString())
		}
	}
	for _, value := range []any{"500.00", json.Number("1e3"), 5, int64(-2)} {
		if _, err := toDecimal(value); err != nil {
			t.Errorf("%v refused: %v", value, err)
		}
	}
}

// TestMalformedInputCorpus drives the published malformed-input corpus
// (P3-R10): every JSON row is refused by the strict decoder and every decimal
// row by the exact number parser, each with the named error.
func TestMalformedInputCorpus(t *testing.T) {
	corpus := loadPredicateVectors(t).malformed
	if len(corpus["json"]) == 0 || len(corpus["decimal"]) == 0 {
		t.Fatalf("corpus stages missing: %d json, %d decimal rows", len(corpus["json"]), len(corpus["decimal"]))
	}
	for _, row := range corpus["json"] {
		t.Run("json/"+row.name, func(t *testing.T) {
			value, err := DecodeJSON([]byte(row.document))
			if err == nil {
				t.Fatalf("%s accepted as %v", row.document, value)
			}
			if !strings.Contains(err.Error(), row.reject) {
				t.Fatalf("error %q does not contain %q", err, row.reject)
			}
		})
	}
	for _, row := range corpus["decimal"] {
		t.Run("decimal/"+row.name, func(t *testing.T) {
			value, err := parseNumberText(row.input)
			if err == nil {
				t.Fatalf("%s accepted as %s", row.input, value.Num.RatString())
			}
			if !strings.Contains(err.Error(), row.reject) {
				t.Fatalf("error %q does not contain %q", err, row.reject)
			}
		})
	}
}
