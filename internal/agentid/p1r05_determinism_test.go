package agentid

// P1-R05 golden vectors: compilation is deterministic. The same mandate plus
// the same tools registry compiles to the identical bundle digest no matter
// how the input JSON object keys are ordered (the map-iteration trap - the
// provenance index is map-based), no matter the registry array order (a
// registry is a set of mappings, canonicalised at compile), and a
// one-character semantic change yields a different digest. The fixtures and
// the expected digest live in testdata/p1r05 so determinism is checked
// against a fixed reference, never against a recompile of the same code
// compared with itself.
//
// Regenerate the pinned digest after an intended change with:
//   UPDATE_GOLDEN=1 go test ./internal/agentid -run TestP1R05

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type p1r05Golden struct {
	BundleDigest  string `json:"bundle_digest"`
	MandateDigest string `json:"mandate_digest"`
}

func p1r05Path(name string) string { return filepath.Join("testdata", "p1r05", name) }

func p1r05Read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(p1r05Path(name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return data
}

func p1r05GoldenVector(t *testing.T) p1r05Golden {
	t.Helper()
	data, err := os.ReadFile(p1r05Path("golden.json"))
	if err != nil {
		if os.Getenv("UPDATE_GOLDEN") == "1" {
			return p1r05Golden{}
		}
		t.Fatalf("read golden vector: %v (generate it with UPDATE_GOLDEN=1 go test ./internal/agentid -run TestP1R05)", err)
	}
	var golden p1r05Golden
	if err := json.Unmarshal(data, &golden); err != nil {
		t.Fatalf("parse golden vector: %v", err)
	}
	if golden.BundleDigest == "" {
		t.Fatal("golden vector has no bundle_digest")
	}
	return golden
}

// p1r05Compile compiles one mandate/tools pair into a fresh directory and
// returns the output dir with the recorded bundle digest.
func p1r05Compile(t *testing.T, mandatePath, toolsPath string) (string, string) {
	t.Helper()
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d: %s", code, errOut)
	}
	return out, p1r05BundleDigest(t, out)
}

func p1r05BundleDigest(t *testing.T, dir string) string {
	t.Helper()
	doc := AsMap(p1r05Decode(t, filepath.Join(dir, "bundle.json")))
	digest := stringField(doc, "bundle_digest")
	if digest == "" {
		t.Fatalf("%s/bundle.json records no bundle_digest", dir)
	}
	return digest
}

func p1r05Decode(t *testing.T, path string) any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(data)
	if err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return value
}

// p1r05PolicyBody rebuilds the canonical unsigned policy body from the
// artifacts on disk exactly as the gate does at load (bundle_sign.go) and
// checks the reconstruction against the stored digest. Two compiles agree on
// this byte string iff they agree on everything the bundle digest covers.
func p1r05PolicyBody(t *testing.T, dir string) []byte {
	t.Helper()
	bundleDoc := AsMap(p1r05Decode(t, filepath.Join(dir, "bundle.json")))

	var config MCPConfigFile
	if err := json.Unmarshal(func() []byte {
		data, err := os.ReadFile(filepath.Join(dir, "mcp.json"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}(), &config); err != nil {
		t.Fatal(err)
	}

	delegationData, err := os.ReadFile(filepath.Join(dir, "delegations.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	line := strings.SplitN(string(delegationData), "\n", 2)[0]
	delegationValue, err := DecodeJSON([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := DelegationFromMap(AsMap(delegationValue))
	if err != nil {
		t.Fatal(err)
	}

	profile := AsMap(p1r05Decode(t, filepath.Join(dir, "profile.json")))
	// The policy body commits the installable marker when it is false, so the
	// reconstruction reads it exactly as the gate does (P1-U).
	installable, err := bundleInstallable(bundleDoc)
	if err != nil {
		t.Fatal(err)
	}
	widening, err := bundleWidening(bundleDoc)
	if err != nil {
		t.Fatal(err)
	}
	version, err := intField(bundleDoc, "mandate_version")
	if err != nil {
		t.Fatal(err)
	}
	registry, err := registryRefFromDoc(bundleDoc["approver_registry"])
	if err != nil {
		t.Fatal(err)
	}
	policy := BundlePolicy{
		MandateDigest:        config.MandateDigest,
		MandateVersion:       version,
		MandatePrevDigest:    stringField(bundleDoc, "mandate_prev_digest"),
		ApproverRegistry:     registry,
		Subject:              leaf.Subject,
		ActorID:              stringField(leaf.Actor, "id"),
		ExpiresAt:            leaf.ExpiresAt,
		Constraints:          leaf.Constraints,
		Profile:              profile,
		Tools:                config.Tools,
		ProvenanceIndex:      AsMap(bundleDoc["provenance_index"]),
		ProvenanceExemptions: AsMap(bundleDoc["provenance_exemptions"]),
		Installable:          installable,
		Widening:             widening,
	}
	digest, err := policy.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if stored := stringField(bundleDoc, "bundle_digest"); digest != stored {
		t.Fatalf("rebuilt policy digest %s != stored bundle digest %s: the test is not comparing the signed policy", digest, stored)
	}
	body, err := CanonicalJSON(policy.Body())
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// p1r05BundleWithoutMetadata canonicalizes bundle.json without the two members
// P1-R06 deliberately excludes from the digest: issued_at (a timestamp) and
// signatures (randomized ECDSA bytes). Everything else must be byte-identical.
func p1r05BundleWithoutMetadata(t *testing.T, dir string) []byte {
	t.Helper()
	doc := AsMap(p1r05Decode(t, filepath.Join(dir, "bundle.json")))
	delete(doc, "issued_at")
	delete(doc, "signatures")
	data, err := CanonicalJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// p1r05ShuffleObjectKeys re-encodes a decoded JSON document with every object's
// keys in reverse-sorted order. The bytes differ, the semantic value does not.
func p1r05ShuffleObjectKeys(t *testing.T, raw []byte) []byte {
	t.Helper()
	value, err := DecodeJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	var write func(v any)
	write = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Sort(sort.Reverse(sort.StringSlice(keys)))
			buf.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					buf.WriteByte(',')
				}
				key, err := json.Marshal(k)
				if err != nil {
					t.Fatal(err)
				}
				buf.Write(key)
				buf.WriteByte(':')
				write(x[k])
			}
			buf.WriteByte('}')
		case []any:
			buf.WriteByte('[')
			for i, item := range x {
				if i > 0 {
					buf.WriteByte(',')
				}
				write(item)
			}
			buf.WriteByte(']')
		case json.Number:
			buf.WriteString(x.String())
		default:
			data, err := json.Marshal(x)
			if err != nil {
				t.Fatal(err)
			}
			buf.Write(data)
		}
	}
	write(value)
	return buf.Bytes()
}

func p1r05Write(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestP1R05GoldenVectorDeterministicCompilation proves (a): the same mandate
// compiled twice yields the identical digest and the identical policy bytes,
// and both match the committed golden vector.
func TestP1R05GoldenVectorDeterministicCompilation(t *testing.T) {
	golden := p1r05GoldenVector(t)
	mandatePath, toolsPath := p1r05Path("mandate.json"), p1r05Path("tools.json")

	out1, digest1 := p1r05Compile(t, mandatePath, toolsPath)
	out2, digest2 := p1r05Compile(t, mandatePath, toolsPath)

	if digest1 != digest2 {
		t.Fatalf("same mandate compiled twice gave different digests: %s vs %s", digest1, digest2)
	}
	if !bytes.Equal(p1r05PolicyBody(t, out1), p1r05PolicyBody(t, out2)) {
		t.Fatal("same mandate compiled twice gave different canonical policy bytes")
	}
	if !bytes.Equal(p1r05BundleWithoutMetadata(t, out1), p1r05BundleWithoutMetadata(t, out2)) {
		t.Fatal("same mandate compiled twice gave different bundle bytes (excluding issued_at and signatures)")
	}

	if os.Getenv("UPDATE_GOLDEN") == "1" {
		golden.BundleDigest = digest1
		var config MCPConfigFile
		configData, err := os.ReadFile(filepath.Join(out1, "mcp.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(configData, &config); err != nil {
			t.Fatal(err)
		}
		golden.MandateDigest = config.MandateDigest
		data, err := json.MarshalIndent(golden, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p1r05Path("golden.json"), append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("rewrote golden vector: %+v", golden)
		return
	}
	if digest1 != golden.BundleDigest {
		t.Fatalf("bundle digest %s does not match the golden vector %s: compilation changed (if intended, regenerate with UPDATE_GOLDEN=1 and say why)", digest1, golden.BundleDigest)
	}
}

// TestP1R05ShuffledInputKeepsDigest proves (b): a byte-different but
// semantically identical input (object keys in reverse order) compiles to the
// same digest as the golden vector.
func TestP1R05ShuffledInputKeepsDigest(t *testing.T) {
	golden := p1r05GoldenVector(t)
	mandateRaw := p1r05Read(t, "mandate.json")
	toolsRaw := p1r05Read(t, "tools.json")
	shuffledMandate := p1r05ShuffleObjectKeys(t, mandateRaw)
	shuffledTools := p1r05ShuffleObjectKeys(t, toolsRaw)
	if bytes.Equal(shuffledMandate, mandateRaw) || bytes.Equal(shuffledTools, toolsRaw) {
		t.Fatal("shuffle produced identical bytes: the test would be vacuous")
	}
	mandatePath := p1r05Write(t, "mandate.json", shuffledMandate)
	toolsPath := p1r05Write(t, "tools.json", shuffledTools)
	_, digest := p1r05Compile(t, mandatePath, toolsPath)
	if digest != golden.BundleDigest {
		t.Fatalf("shuffled key order changed the digest: %s vs golden %s", digest, golden.BundleDigest)
	}
}

// TestP1R05ProvenanceIndexInsertionOrderDoesNotChangeDigest targets the
// map-iteration trap directly: the provenance index is a map, and its
// insertion order must never reach the digest (CanonicalJSON sorts keys).
func TestP1R05ProvenanceIndexInsertionOrderDoesNotChangeDigest(t *testing.T) {
	entries := [][2]string{
		{"delegations.jsonl#/0/constraints/permissions", "/allow/permissions"},
		{"delegations.jsonl#/0/constraints/predicates/0", "/allow/caps/0"},
		{"delegations.jsonl#/0/constraints/predicates/1", "/require_approval/0"},
		{"delegations.jsonl#/0/expires_at", "/expires_at"},
		{"bundle.json#/approvals/0", "/require_approval/0"},
		{"bundle.json#/approver_registry", "/approver_registry"},
	}
	index := func(order []int) map[string]any {
		out := map[string]any{}
		for _, i := range order {
			out[entries[i][0]] = entries[i][1]
		}
		return out
	}
	forward := make([]int, len(entries))
	reverse := make([]int, len(entries))
	for i := range entries {
		forward[i] = i
		reverse[i] = len(entries) - 1 - i
	}
	forwardDigest, err := BundlePolicy{ProvenanceIndex: index(forward)}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	reverseDigest, err := BundlePolicy{ProvenanceIndex: index(reverse)}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if forwardDigest != reverseDigest {
		t.Fatalf("provenance insertion order reached the digest: %s vs %s", forwardDigest, reverseDigest)
	}
}

// TestP1R05ReversedToolsRegistryKeepsDigest: a tools registry is a set of tool
// mappings, so its array order is not authority. Reversing the array must
// compile to the same policy (same digest) as the golden vector.
func TestP1R05ReversedToolsRegistryKeepsDigest(t *testing.T) {
	golden := p1r05GoldenVector(t)
	var tools []any
	if err := json.Unmarshal(p1r05Read(t, "tools.json"), &tools); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	for i, j := 0, len(tools)-1; i < j; i, j = i+1, j-1 {
		tools[i], tools[j] = tools[j], tools[i]
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	toolsPath := p1r05Write(t, "tools-reversed.json", raw)
	_, digest := p1r05Compile(t, p1r05Path("mandate.json"), toolsPath)
	if digest != golden.BundleDigest {
		t.Fatalf("reversing the tools registry changed the digest: %s vs golden %s", digest, golden.BundleDigest)
	}
}

// TestP1R05ReversedAllowedArgsKeepsDigest: allowed_args is a set of argument
// names (the runtime only tests membership), so its order inside one tool
// mapping is not authority. Reversing it must compile to the same policy
// (same digest) as the golden vector.
func TestP1R05ReversedAllowedArgsKeepsDigest(t *testing.T) {
	golden := p1r05GoldenVector(t)
	var tools []any
	if err := json.Unmarshal(p1r05Read(t, "tools.json"), &tools); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	reversed := 0
	for _, entry := range tools {
		args, ok := AsMap(entry)["allowed_args"].([]any)
		if !ok || len(args) < 2 {
			continue
		}
		for i, j := 0, len(args)-1; i < j; i, j = i+1, j-1 {
			args[i], args[j] = args[j], args[i]
		}
		reversed++
	}
	if reversed == 0 {
		t.Fatal("fixture has no multi-entry allowed_args to reverse: the test would be vacuous")
	}
	raw, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	toolsPath := p1r05Write(t, "tools-reversed-args.json", raw)
	_, digest := p1r05Compile(t, p1r05Path("mandate.json"), toolsPath)
	if digest != golden.BundleDigest {
		t.Fatalf("reversing allowed_args changed the digest: %s vs golden %s", digest, golden.BundleDigest)
	}
}

// TestP1R05DuplicateAllowedArgsRejected: allowed_args is a set, so a repeated
// argument name adds nothing at runtime. Like a duplicate tool name, grant or
// cap key it is rejected as ambiguous registry input rather than silently
// deduped.
func TestP1R05DuplicateAllowedArgsRejected(t *testing.T) {
	var tools []any
	if err := json.Unmarshal(p1r05Read(t, "tools.json"), &tools); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	mapping := AsMap(tools[0])
	args := mapping["allowed_args"].([]any)
	mapping["allowed_args"] = append(args, args[0])
	raw, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	toolsPath := p1r05Write(t, "tools-duplicate-args.json", raw)
	out, errOut, code := runCLI(t, "compile", "--mandate", p1r05Path("mandate.json"), "--tools", toolsPath, "--out", t.TempDir())
	if code == 0 {
		t.Fatalf("compile accepted a tool with a duplicate allowed_args entry:\n%s", out)
	}
	if !strings.Contains(errOut, "duplicate allowed_args") {
		t.Fatalf("compile error does not name the duplicate allowed_args entry: %q", errOut)
	}
}

// TestP1R05DuplicateToolNamesRejected: one tool name maps to exactly one
// mapping. Two mappings for the same name are ambiguous authority (which one
// does first-match lookup return?), so compilation rejects them instead of
// picking by array position.
func TestP1R05DuplicateToolNamesRejected(t *testing.T) {
	var tools []any
	if err := json.Unmarshal(p1r05Read(t, "tools.json"), &tools); err != nil {
		t.Fatalf("parse tools.json: %v", err)
	}
	tools = append(tools, tools[0])
	raw, err := json.Marshal(tools)
	if err != nil {
		t.Fatal(err)
	}
	toolsPath := p1r05Write(t, "tools-duplicate.json", raw)
	out, errOut, code := runCLI(t, "compile", "--mandate", p1r05Path("mandate.json"), "--tools", toolsPath, "--out", t.TempDir())
	if code == 0 {
		t.Fatalf("compile accepted a registry with a duplicate tool name:\n%s", out)
	}
	if !strings.Contains(errOut, "duplicate tool name") {
		t.Fatalf("compile error does not name the duplicate: %q", errOut)
	}
}

// TestP1R05OneCharacterSemanticChangeChangesDigest proves (c): a single digit
// change in a cap amount is a different mandate and a different digest.
func TestP1R05OneCharacterSemanticChangeChangesDigest(t *testing.T) {
	golden := p1r05GoldenVector(t)
	mandate := AsMap(p1r05Decode(t, p1r05Path("mandate.json")))
	caps := AsSlice(AsMap(mandate["allow"])["caps"])
	if len(caps) == 0 {
		t.Fatal("fixture has no caps list")
	}
	first := AsMap(caps[0])
	amount, ok := first["amount"].(json.Number)
	if !ok {
		t.Fatalf("cap amount is %T, want json.Number", first["amount"])
	}
	changed := amount.String()
	if strings.HasSuffix(changed, "0") {
		changed = changed[:len(changed)-1] + "1"
	} else {
		changed = changed[:len(changed)-1] + "0"
	}
	if changed == amount.String() {
		t.Fatal("one-character change was a no-op")
	}
	first["amount"] = json.Number(changed)
	raw, err := json.Marshal(mandate)
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := p1r05Write(t, "mandate.json", raw)
	_, digest := p1r05Compile(t, mandatePath, p1r05Path("tools.json"))
	if digest == golden.BundleDigest {
		t.Fatalf("one-character change to cap amount %s -> %s kept the digest %s", amount, changed, digest)
	}
}

// reverseList reverses a slice in place (the authored order is the point).
func reverseList[T any](s []T) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

// TestP1R05ReorderedAuthoredListsChangeMandateDigest pins the authored-order
// ruling (characterisation, not new behaviour): every mandate list is signed
// content, so reordering one is a semantically different mandate and MUST
// produce a different digest. All six authored lists are exercised on one
// fully populated mandate.
func TestP1R05ReorderedAuthoredListsChangeMandateDigest(t *testing.T) {
	full := map[string]any{
		"allow": map[string]any{
			"permissions": []any{
				map[string]any{"effect": "read", "action": "a.get", "system": "s1"},
				map[string]any{"effect": "write", "action": "b.put", "system": "s2"},
			},
			"caps": []any{
				map[string]any{"key": "k1", "amount": 100, "unit": "USD"},
				map[string]any{"key": "k2", "amount": 200, "unit": "USD"},
			},
			"windows": []any{
				map[string]any{"from": "2030-01-01T00:00:00Z", "until": "2030-02-01T00:00:00Z", "tz": "UTC"},
				map[string]any{"from": "2030-03-01T00:00:00Z", "until": "2030-04-01T00:00:00Z", "tz": "UTC"},
			},
		},
		"deny": []any{
			map[string]any{"action": "a.get", "system": "s1"},
			map[string]any{"action": "b.put", "system": "s2"},
		},
		"require_approval": []any{
			map[string]any{"system": "s1", "approver_role": "r1"},
			map[string]any{"system": "s2", "approver_role": "r2"},
		},
		"data_classes": []any{"pii", "financial"},
	}
	lists := []struct {
		name string
		len  func(*Mandate) int
		flip func(*Mandate)
	}{
		{"allow.permissions", func(m *Mandate) int { return len(m.Allow.Permissions) }, func(m *Mandate) { reverseList(m.Allow.Permissions) }},
		{"allow.caps", func(m *Mandate) int { return len(m.Allow.Caps.List) }, func(m *Mandate) { reverseList(m.Allow.Caps.List) }},
		{"allow.windows", func(m *Mandate) int { return len(m.Allow.Windows) }, func(m *Mandate) { reverseList(m.Allow.Windows) }},
		{"deny", func(m *Mandate) int { return len(m.Deny) }, func(m *Mandate) { reverseList(m.Deny) }},
		{"require_approval", func(m *Mandate) int { return len(m.RequireApproval) }, func(m *Mandate) { reverseList(m.RequireApproval) }},
		{"data_classes", func(m *Mandate) int { return len(m.DataClasses) }, func(m *Mandate) { reverseList(m.DataClasses) }},
	}
	for _, list := range lists {
		m := v1MandateStruct(t, full)
		if err := validateMandate(m); err != nil {
			t.Fatalf("%s: fixture mandate invalid: %v", list.name, err)
		}
		if list.len(m) < 2 {
			t.Fatalf("%s: fixture has fewer than two entries, the reorder would be a no-op", list.name)
		}
		_, before, err := canonicalMandateDigest(m)
		if err != nil {
			t.Fatal(err)
		}
		list.flip(m)
		_, after, err := canonicalMandateDigest(m)
		if err != nil {
			t.Fatal(err)
		}
		if before == after {
			t.Errorf("%s: reordering kept the mandate digest %s, want a different one", list.name, before)
		}
	}
}

// TestP1R05ReorderedGrantChangesBundleDigest proves the mandate digest
// propagates: reversing allow.permissions in the golden fixture changes the
// compiled bundle digest even though the projected delegation constraints stay
// identical (permissions are sorted when projected).
func TestP1R05ReorderedGrantChangesBundleDigest(t *testing.T) {
	golden := p1r05GoldenVector(t)
	mandate := AsMap(p1r05Decode(t, p1r05Path("mandate.json")))
	perms := AsSlice(AsMap(mandate["allow"])["permissions"])
	if len(perms) < 2 {
		t.Fatal("fixture has fewer than two grants, the reorder would be a no-op")
	}
	reverseList(perms)
	raw, err := json.Marshal(mandate)
	if err != nil {
		t.Fatal(err)
	}
	mandatePath := p1r05Write(t, "mandate-reordered.json", raw)
	out, digest := p1r05Compile(t, mandatePath, p1r05Path("tools.json"))
	if digest == golden.BundleDigest {
		t.Fatalf("reordering allow.permissions kept the bundle digest %s, want a different one", digest)
	}
	t.Logf("reordered allow.permissions: bundle digest %s (golden %s)", digest, golden.BundleDigest)
	var config MCPConfigFile
	configData, err := os.ReadFile(filepath.Join(out, "mcp.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(configData, &config); err != nil {
		t.Fatal(err)
	}
	if config.MandateDigest == golden.MandateDigest {
		t.Fatalf("reordering allow.permissions kept the mandate digest %s", config.MandateDigest)
	}
}
