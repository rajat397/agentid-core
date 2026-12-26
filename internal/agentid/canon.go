// Package agentid is the Go implementation of the universal agent identity
// reference: canonical envelopes, attribute-path constraints, signed chains,
// receipts, revocation status, and offline evidence verification.
package agentid

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalJSON implements the deterministic subset used by signed artifacts:
// sorted object keys, compact separators, no HTML escaping, ASCII-only
// strings, integers only (decimal strings are used for numeric attributes).
func CanonicalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonical(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		if err := validateCanonicalString(v); err != nil {
			return err
		}
		writeCanonicalString(buf, v)
	case json.Number:
		// All spellings normalize through a bounded rational (-0 -> 0,
		// 0500 -> 500, 1e3 -> 1000): exponent/digit bounds prevent
		// agent-triggered big-int allocation attacks (EN-E001).
		if err := validateNumberBound(v.String()); err != nil {
			return err
		}
		rat, ok := new(big.Rat).SetString(v.String())
		if !ok || !rat.IsInt() {
			return fmt.Errorf("floating point values are not allowed in signed artifacts: %s", v)
		}
		buf.WriteString(rat.Num().String())
	default:
		rv := reflect.ValueOf(value)
		switch rv.Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			buf.WriteString(strconv.FormatInt(rv.Int(), 10))
		case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
			buf.WriteString(strconv.FormatUint(rv.Uint(), 10))
		case reflect.Float32, reflect.Float64:
			return errors.New("floating point values are not allowed in signed artifacts")
		case reflect.String:
			if err := validateCanonicalString(rv.String()); err != nil {
				return err
			}
			writeCanonicalString(buf, rv.String())
		case reflect.Bool:
			writeCanonicalBool(buf, rv.Bool())
		case reflect.Slice, reflect.Array:
			if rv.Kind() == reflect.Slice && rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			buf.WriteByte('[')
			for i := 0; i < rv.Len(); i++ {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := writeCanonical(buf, rv.Index(i).Interface()); err != nil {
					return err
				}
			}
			buf.WriteByte(']')
		case reflect.Map:
			if rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			keys := make([]string, 0, rv.Len())
			iter := rv.MapRange()
			for iter.Next() {
				key := iter.Key()
				if key.Kind() != reflect.String {
					return errors.New("canonical JSON map keys must be strings")
				}
				if err := validateCanonicalString(key.String()); err != nil {
					return err
				}
				keys = append(keys, key.String())
			}
			sort.Strings(keys)
			buf.WriteByte('{')
			for i, key := range keys {
				if i > 0 {
					buf.WriteByte(',')
				}
				writeCanonicalString(buf, key)
				buf.WriteByte(':')
				if err := writeCanonical(buf, rv.MapIndex(reflect.ValueOf(key)).Interface()); err != nil {
					return err
				}
			}
			buf.WriteByte('}')
		case reflect.Struct:
			fields := make(map[string]any)
			rt := rv.Type()
			for i := 0; i < rt.NumField(); i++ {
				field := rt.Field(i)
				if field.PkgPath != "" {
					continue
				}
				// encoding/json tag semantics: the name is everything before
				// the first comma; ",omitempty" drops zero values instead of
				// becoming part of a literal key.
				name, opts := field.Tag.Get("json"), ""
				if idx := strings.Index(name, ","); idx >= 0 {
					name, opts = name[:idx], name[idx+1:]
				}
				if name == "-" {
					continue
				}
				if name == "" {
					name = field.Name
				}
				fv := rv.Field(i)
				omitEmpty := false
				for _, opt := range strings.Split(opts, ",") {
					if opt == "omitempty" {
						omitEmpty = true
					}
				}
				if omitEmpty && fv.IsZero() {
					continue
				}
				fields[name] = fv.Interface()
			}
			return writeCanonical(buf, fields)
		case reflect.Pointer, reflect.Interface:
			if rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			return writeCanonical(buf, rv.Elem().Interface())
		default:
			return fmt.Errorf("cannot canonicalize %T", value)
		}
	}
	return nil
}

func writeCanonicalBool(buf *bytes.Buffer, b bool) {
	if b {
		buf.WriteString("true")
	} else {
		buf.WriteString("false")
	}
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 || r > 0x7e {
				for _, unit := range utf16.Encode([]rune{r}) {
					fmt.Fprintf(buf, `\u%04x`, unit)
				}
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// DigestSHA256 returns the lowercase hex SHA-256 of data.
func DigestSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum[:])
}

// B64URLDigestSHA256 returns the unpadded base64url SHA-256 of data.
func B64URLDigestSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func base64RawURL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// DecodeJSON is the one strict JSON decoder for every trust boundary (P3-R07).
// It decodes exactly one JSON value with json.Number preserving exact number
// spellings, and it rejects what encoding/json silently accepts or loses:
// duplicate object keys (PR-E002 - Go keeps the last one otherwise), NaN and
// Infinity literals (PR-E003), and trailing data after the value.
func DecodeJSON(data []byte) (any, error) {
	if err := validateRawJSONUnicode(data); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("PR-E001: trailing data after the JSON value")
	}
	return value, nil
}

// decodeJSONValue reads one value token by token. Objects are built here, not
// by the stdlib map decoder, so a repeated key is an error instead of a
// last-wins overwrite at any nesting depth.
const maxJSONDepth = 512

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	return decodeJSONValueDepth(decoder, 0)
}

func decodeJSONValueDepth(decoder *json.Decoder, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, fmt.Errorf("PR-E004: JSON nesting exceeds depth %d", maxJSONDepth)
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		// string, json.Number, bool or nil: already exact.
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, errors.New("PR-E001: object key is not a string")
			}
			if _, duplicate := object[key]; duplicate {
				return nil, fmt.Errorf("PR-E002: duplicate object key %q", key)
			}
			value, err := decodeJSONValueDepth(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		if _, err := decoder.Token(); err != nil { // consume '}'
			return nil, err
		}
		return object, nil
	case '[':
		// Non-nil even when empty: a decoded [] must stay [] through
		// CanonicalJSON, never become null.
		list := []any{}
		for decoder.More() {
			value, err := decodeJSONValueDepth(decoder, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, value)
		}
		if _, err := decoder.Token(); err != nil { // consume ']'
			return nil, err
		}
		return list, nil
	}
	return nil, fmt.Errorf("PR-E001: unexpected JSON delimiter %q", delim)
}

// DecodeJSONInto decodes one strict JSON document into target. The strict pass
// rejects duplicate keys, non-finite literals and trailing data; the typed
// pass keeps json.Number in interface fields and lets Go's checked
// conversions refuse a number the declared type cannot hold exactly (an
// exponent or fraction for an int, an overflow, a string for a number).
func DecodeJSONInto(data []byte, target any) error {
	if _, err := DecodeJSON(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	return decoder.Decode(target)
}

// ExactInt reads one decoded JSON value as an int without approximation: the
// spelling must be a plain integer (an exponent or fraction is refused, never
// truncated) and it must fit.
func ExactInt(value any) (int, error) {
	var text string
	switch v := value.(type) {
	case int:
		return v, nil
	case int64:
		if int64(int(v)) != v {
			return 0, fmt.Errorf("integer %d does not fit in int", v)
		}
		return int(v), nil
	case jsonNumber:
		text = v.String()
	default:
		return 0, fmt.Errorf("not an integer: %T", value)
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not an exact integer: %v", text, err)
	}
	return int(n), nil
}

// AsMap coerces a decoded JSON value to a string-keyed map.
func AsMap(value any) map[string]any {
	if m, ok := value.(map[string]any); ok {
		return m
	}
	return nil
}

// AsSlice coerces a decoded JSON value to a slice.
func AsSlice(value any) []any {
	if s, ok := value.([]any); ok {
		return s
	}
	return nil
}

func dateTimeNow() time.Time { return time.Now().UTC() }

func TimestampNow() string { return dateTimeNow().Format(timeLayout) }

func FormatTimestamp(at time.Time) string { return at.Format(timeLayout) }

// validateCanonicalString rejects combining marks (decomposed sequences
// must use the precomposed canonical form, P10-R01) and invalid UTF-8.
func validateCanonicalString(s string) error {
	if !utf8.ValidString(s) {
		return errors.New("EN-E001: invalid UTF-8 in canonical string")
	}
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Mc, r) {
			return errors.New("EN-E001: combining mark in canonical string (precomposed form required)")
		}
	}
	return nil
}

// validateRawJSONUnicode rejects invalid UTF-8 bytes and lone surrogate
// escapes in raw JSON before decoding coerces them to U+FFFD (P10-R01).
func validateRawJSONUnicode(data []byte) error {
	inString := false
	for i := 0; i < len(data); {
		b := data[i]
		if !inString {
			if b == '"' {
				inString = true
			}
			i++
			continue
		}
		if b == '"' {
			inString = false
			i++
			continue
		}
		if b == '\\' {
			if i+1 < len(data) && data[i+1] == 'u' {
				if i+5 >= len(data) {
					return errors.New("EN-E001: truncated unicode escape")
				}
				code, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 32)
				if err != nil {
					return errors.New("EN-E001: invalid unicode escape")
				}
				if code >= 0xD800 && code <= 0xDBFF {
					// High surrogate must be followed by a low-surrogate escape.
					if i+11 >= len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
						return errors.New("EN-E001: lone surrogate escape")
					}
					low, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 32)
					if err != nil || low < 0xDC00 || low > 0xDFFF {
						return errors.New("EN-E001: lone surrogate escape")
					}
					i += 12
					continue
				}
				if code >= 0xDC00 && code <= 0xDFFF {
					return errors.New("EN-E001: lone surrogate escape")
				}
				i += 6
				continue
			}
			i += 2
			continue
		}
		if b < 0x80 {
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size <= 1 {
			return errors.New("EN-E001: invalid UTF-8 in JSON string")
		}
		i += size
	}
	return nil
}

// validateNumberBound rejects number spellings whose magnitude/digit count
// could force huge allocations in rational normalization (EN-E001).
func validateNumberBound(s string) error {
	if len(s) > 64 {
		return errors.New("EN-E001: canonical number exceeds length bound")
	}
	mantissa := s
	if idx := strings.IndexAny(s, "eE"); idx >= 0 {
		mantissa = s[:idx]
		exp, err := strconv.Atoi(s[idx+1:])
		if err != nil || exp > 1000 || exp < -1000 {
			return errors.New("EN-E001: canonical number exponent out of bound")
		}
	}
	digits := 0
	for _, r := range mantissa {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	if digits > 38 {
		return errors.New("EN-E001: canonical number exceeds digit bound")
	}
	return nil
}
