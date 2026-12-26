package agentid

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

const (
	StatusValid     = 0x00
	StatusRevoked   = 0x01
	StatusSuspended = 0x02
)

// DefaultStatusListURI is the status-list subject URI used when a caller or
// the compiler does not name one.
const DefaultStatusListURI = "https://example.invalid/status"

// EncodeStatusList packs statuses LSB-first into a ZLIB compressed byte array.
func EncodeStatusList(statuses []int, bits int) (map[string]any, error) {
	switch bits {
	case 1, 2, 4, 8:
	default:
		return nil, errors.New("bits must be 1, 2, 4 or 8")
	}
	perByte := 8 / bits
	raw := make([]byte, (len(statuses)+perByte-1)/perByte)
	for i, status := range statuses {
		if status < 0 || status >= (1<<bits) {
			return nil, fmt.Errorf("status %d does not fit in %d bits", status, bits)
		}
		raw[i/perByte] |= byte(status) << uint((i%perByte)*bits)
	}
	var buf bytes.Buffer
	writer, err := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := writer.Write(raw); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return map[string]any{
		"bits": bits,
		"lst":  base64.RawURLEncoding.EncodeToString(buf.Bytes()),
	}, nil
}

// DecodeStatusList expands a status list into its individual values.
func DecodeStatusList(statusList map[string]any, count int) ([]int, error) {
	bits := intValue(statusList["bits"])
	compressed, err := base64.RawURLEncoding.DecodeString(stringField(statusList, "lst"))
	if err != nil {
		return nil, err
	}
	reader, err := zlib.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	raw, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	perByte := 8 / bits
	mask := byte((1 << bits) - 1)
	out := make([]int, 0, count)
	for i := 0; i < count; i++ {
		var value byte
		if i/perByte < len(raw) {
			value = raw[i/perByte] >> uint((i%perByte)*bits)
		}
		out = append(out, int(value&mask))
	}
	return out, nil
}

// BuildStatusToken returns a compact signed statuslist+jwt. The issuer must
// supply a structural expiry (exp, after iat) and a monotonic version
// (P4-R01/R04): a list that cannot name its expiry or its place in the
// version sequence is not built.
func BuildStatusToken(uri string, statuses []int, signer Signer,
	iat, exp, ttl int, version uint64) (string, error) {
	if strings.TrimSpace(uri) == "" {
		return "", errors.New("status token needs a subject URI (sub)")
	}
	if exp <= 0 || exp <= iat {
		return "", fmt.Errorf("LC-E002: status token needs a structural expiry after issue (iat %d, exp %d)", iat, exp)
	}
	if version == 0 {
		return "", errors.New("LC-E003: status token needs a monotonic version (>= 1)")
	}
	encoded, err := EncodeStatusList(statuses, 2)
	if err != nil {
		return "", err
	}
	header := map[string]any{"alg": "ES256", "typ": "statuslist+jwt", "kid": signer.Kid()}
	payload := map[string]any{
		"sub": uri, "iat": iat, "exp": exp, "ttl": ttl, "version": version,
		"status_list": encoded, "status_count": len(statuses),
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." +
		base64.RawURLEncoding.EncodeToString(payloadJSON)
	signature, err := signer.SignRaw([]byte(signingInput))
	if err != nil {
		return "", err
	}
	return signingInput + "." + signature, nil
}

// VerifyStatusToken checks signature, header and freshness; returns the payload.
func VerifyStatusToken(token string, publicKeys map[string]string,
	now, maxStatusAge int) (map[string]any, error) {
	return verifyStatusToken(token, publicKeys, now, maxStatusAge, 0)
}

// verifyStatusToken is VerifyStatusToken with a declared clock-skew tolerance
// (seconds): an issuer clock ahead of the gate by at most skew is accepted,
// and freshness/exp bounds widen by the same declared amount (P4-R03).
func verifyStatusToken(token string, publicKeys map[string]string,
	now, maxStatusAge, skew int) (map[string]any, error) {
	if skew < 0 {
		skew = 0
	}
	parts := splitToken(token)
	if len(parts) != 3 {
		return nil, errors.New("malformed statuslist+jwt")
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("malformed statuslist+jwt")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("malformed statuslist+jwt")
	}
	headerValue, err := DecodeJSON(headerJSON)
	if err != nil {
		return nil, errors.New("malformed statuslist+jwt")
	}
	payloadValue, err := DecodeJSON(payloadJSON)
	if err != nil {
		return nil, errors.New("malformed statuslist+jwt")
	}
	header, payload := AsMap(headerValue), AsMap(payloadValue)
	if stringField(header, "typ") != "statuslist+jwt" || stringField(header, "alg") != "ES256" {
		return nil, errors.New("unsupported statuslist+jwt header")
	}
	pem, ok := publicKeys[stringField(header, "kid")]
	if !ok {
		return nil, errors.New("unknown status signing key")
	}
	key, err := ParsePublicPEM([]byte(pem))
	if err != nil || !VerifyRaw(key, []byte(parts[0]+"."+parts[1]), parts[2]) {
		return nil, errors.New("invalid statuslist+jwt signature")
	}
	// P4-R04: the monotonic version is required on every verification path,
	// including stateless/archived ones. An older version is rejected by the
	// live consumer's pin; a missing version can never be pinned.
	if _, ok := statusVersionOf(payload); !ok {
		return nil, errors.New("LC-E003: statuslist+jwt missing monotonic version (>= 1)")
	}
	// P4-D: the subject URI is required so every token is bindable to a hop's
	// status_list.uri.
	if strings.TrimSpace(stringField(payload, "sub")) == "" {
		return nil, errors.New("statuslist+jwt missing subject URI (sub)")
	}
	issued := intValue(payload["iat"])
	ttl := intValue(payload["ttl"])
	if ttl == 0 {
		ttl = maxStatusAge
	}
	if ttl > maxStatusAge {
		ttl = maxStatusAge
	}
	if now < issued-skew || now-issued > ttl+skew {
		return nil, errors.New("LC-E002: stale statuslist+jwt")
	}
	// Structural expiry (P4-R01): a token that cannot name exp is rejected,
	// never treated as never-expiring.
	expiry := intValue(payload["exp"])
	if expiry <= 0 {
		return nil, errors.New("LC-E002: statuslist+jwt missing structural expiry (exp)")
	}
	if now > expiry+skew {
		return nil, errors.New("LC-E002: stale statuslist+jwt (expired)")
	}
	if AsMap(payload["status_list"]) == nil || payload["status_count"] == nil {
		return nil, errors.New("malformed statuslist+jwt (missing status fields)")
	}
	return payload, nil
}

// CheckStatus resolves one index, failing closed on malformed or stale input.
func CheckStatus(token string, idx int, publicKeys map[string]string,
	maxStatusAge, now int) (int, error) {
	payload, err := VerifyStatusToken(token, publicKeys, now, maxStatusAge)
	if err != nil {
		return 0, err
	}
	count := intValue(payload["status_count"])
	if idx < 0 || idx >= count {
		return 0, fmt.Errorf("status index %d out of range", idx)
	}
	statuses, err := DecodeStatusList(AsMap(payload["status_list"]), count)
	if err != nil {
		return 0, err
	}
	return statuses[idx], nil
}

func splitToken(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	return append(parts, token[start:])
}

func statusTokenNow() int { return int(time.Now().Unix()) }

// VerifyStatusTokenAtIssuedTime verifies signature and freshness relative to
// the token's own iat — used for archived tokens and offline PEP caches.
func VerifyStatusTokenAtIssuedTime(token string, publicKeys map[string]string,
	maxStatusAge int) (map[string]any, error) {
	parts := splitToken(token)
	if len(parts) != 3 {
		return nil, errors.New("malformed statuslist+jwt")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	value, err := DecodeJSON(payloadJSON)
	if err != nil {
		return nil, err
	}
	return VerifyStatusToken(token, publicKeys, intValue(AsMap(value)["iat"]), maxStatusAge)
}

// CheckStatusAtIssuedTime resolves a status index for archived/offline tokens.
func CheckStatusAtIssuedTime(token string, idx int, publicKeys map[string]string,
	maxStatusAge int) (int, error) {
	payload, err := VerifyStatusTokenAtIssuedTime(token, publicKeys, maxStatusAge)
	if err != nil {
		return 0, err
	}
	count := intValue(payload["status_count"])
	if idx < 0 || idx >= count {
		return 0, fmt.Errorf("status index %d out of range", idx)
	}
	return decodeStatusAt(payload, idx)
}

func decodeStatusAt(payload map[string]any, idx int) (int, error) {
	count := intValue(payload["status_count"])
	statuses, err := DecodeStatusList(AsMap(payload["status_list"]), count)
	if err != nil {
		return 0, err
	}
	return statuses[idx], nil
}

// VerifyStatusTokenLive verifies signature and wall-clock freshness for a
// running PEP. Archived verification must use VerifyStatusTokenAtIssuedTime.
func VerifyStatusTokenLive(token string, publicKeys map[string]string,
	maxStatusAge int) (map[string]any, error) {
	return VerifyStatusToken(token, publicKeys, int(time.Now().Unix()), maxStatusAge)
}

// CheckStatusLive resolves one index under wall-clock freshness bounds.
func CheckStatusLive(token string, idx int, publicKeys map[string]string,
	maxStatusAge int) (int, error) {
	return CheckStatus(token, idx, publicKeys, maxStatusAge, int(time.Now().Unix()))
}

// checkStatusLiveSkew is CheckStatusLive with the gate's declared clock skew.
func checkStatusLiveSkew(token string, idx int, publicKeys map[string]string,
	maxStatusAge, skew int) (int, error) {
	return checkStatusLiveSkewAt(token, idx, publicKeys, maxStatusAge, skew, time.Now)
}

func checkStatusLiveSkewAt(token string, idx int, publicKeys map[string]string,
	maxStatusAge, skew int, nowFn func() time.Time) (int, error) {
	payload, err := verifyStatusToken(token, publicKeys, int(nowFn().Unix()), maxStatusAge, skew)
	if err != nil {
		return 0, err
	}
	count := intValue(payload["status_count"])
	if idx < 0 || idx >= count {
		return 0, fmt.Errorf("status index %d out of range", idx)
	}
	return decodeStatusAt(payload, idx)
}

// verifyStatusTokenLiveSkew verifies wall-clock freshness with declared skew.
func verifyStatusTokenLiveSkew(token string, publicKeys map[string]string,
	maxStatusAge, skew int) (map[string]any, error) {
	return verifyStatusTokenLiveSkewAt(token, publicKeys, maxStatusAge, skew, time.Now)
}

func verifyStatusTokenLiveSkewAt(token string, publicKeys map[string]string,
	maxStatusAge, skew int, nowFn func() time.Time) (map[string]any, error) {
	return verifyStatusToken(token, publicKeys, int(nowFn().Unix()), maxStatusAge, skew)
}

// statusLookupFromToken is the one live-status contract used by every live
// authority consumer (the MCP gate and the lease broker): it verifies the
// signed token at startup/refresh (signature, structural expiry, freshness,
// monotonic version) and returns the accepted version, content digest and a
// per-index lookup bound to the token's subject URI.
func statusLookupFromToken(token string, keys map[string]string,
	maxAge, skew int) (uint64, string, func(uri string, idx int) (int, error), error) {
	return statusLookupFromTokenAt(token, keys, maxAge, skew, time.Now)
}

func statusLookupFromTokenAt(token string, keys map[string]string,
	maxAge, skew int, nowFn func() time.Time) (uint64, string, func(uri string, idx int) (int, error), error) {
	if len(keys) == 0 {
		return 0, "", nil, errors.New("status token supplied without signing keys")
	}
	payload, err := verifyStatusTokenLiveSkewAt(token, keys, maxAge, skew, nowFn)
	if err != nil {
		return 0, "", nil, err
	}
	version, digest, err := statusAcceptance(payload)
	if err != nil {
		return 0, "", nil, err
	}
	tokenURI := stringField(payload, "sub")
	if strings.TrimSpace(tokenURI) == "" {
		return 0, "", nil, errors.New("statuslist+jwt missing subject URI (sub)")
	}
	lookup := func(uri string, idx int) (int, error) {
		if strings.TrimSpace(uri) == "" {
			return 0, errors.New("delegation status_list missing uri (fail closed)")
		}
		if uri != tokenURI {
			return 0, fmt.Errorf("status list URI %q does not match configured status token %q", uri, tokenURI)
		}
		return checkStatusLiveSkewAt(token, idx, keys, maxAge, skew, nowFn)
	}
	return version, digest, lookup, nil
}

// statusVersionOf reads the monotonic version claim. Every verification path
// requires it (P4-R04); the stateful live consumer additionally pins the
// accepted version + content digest across refreshes.
func statusVersionOf(payload map[string]any) (uint64, bool) {
	raw, ok := payload["version"]
	if !ok || raw == nil {
		return 0, false
	}
	v := intValue(raw)
	if v <= 0 {
		return 0, false
	}
	return uint64(v), true
}

// statusContentDigest pins a version's content: same version, same bitmap
// and count is a refresh; same version, different content is a fork (LC-E003).
func statusContentDigest(payload map[string]any) (string, error) {
	data, err := CanonicalJSON(map[string]any{
		"status_list":  AsMap(payload["status_list"]),
		"status_count": payload["status_count"],
	})
	if err != nil {
		return "", err
	}
	return DigestSHA256(data), nil
}
