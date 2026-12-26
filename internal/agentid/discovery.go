package agentid

import (
	"fmt"
	"sort"
	"strings"
)

// Discovery (design §9 Discovery row): register an MCP server's tools from
// a captured tools/list response and classify each tool's effect from its
// server-declared annotations. Classification is fail-closed: anything
// undeclared, contradictory, or malformed is a side effect, never a read.

// validDiscoveryName allows MCP tool/server names: letters, digits,
// underscore, dash, dot. It rejects whitespace and everything else so
// names cannot smuggle structure into action strings.
func validDiscoveryName(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return true
}

// validEffectClass reports whether effect is in the closed effect set
// (P16-R02): read, write, spend, deploy, delete, export, privilege.
func validEffectClass(effect string) bool {
	switch effect {
	case "read", "write", "spend", "deploy", "delete", "export", "privilege":
		return true
	}
	return false
}

// classifyRegistration derives (stage, effect class) from server
// annotations under the P16 priority chain. Untrusted annotations never
// produce a read floor: without trust, only raise-only destructive
// declarations are honored (effect=delete); everything else fails closed
// to stage side_effect + effect write (TL-E002; never read).
func classifyRegistration(annotations map[string]any, trusted bool) (stage, effect, reason string) {
	boolHint := func(key string) (value bool, present bool, valid bool) {
		raw, ok := annotations[key]
		if !ok {
			return false, false, true
		}
		b, ok := raw.(bool)
		if !ok {
			return false, true, false
		}
		return b, true, true
	}
	readOnly, readPresent, readValid := boolHint("readOnlyHint")
	destructive, destructivePresent, destructiveValid := boolHint("destructiveHint")
	_, _, idempotentValid := boolHint("idempotentHint")
	openWorld, openPresent, openValid := boolHint("openWorldHint")
	if !readValid || !destructiveValid {
		return StageSideEffect, "write", "malformed annotation (non-boolean hint): fail-closed side effect/write"
	}
	if readPresent && readOnly && destructivePresent && destructive {
		return StageSideEffect, "write", "contradictory annotations (readOnlyHint+destructiveHint): destructive wins, never read"
	}
	if destructivePresent && destructive {
		return StageSideEffect, "delete", "declared destructive (destructiveHint)"
	}
	if !idempotentValid || !openValid {
		return StageSideEffect, "write", "malformed secondary annotation (idempotent/openWorld hint): fail-closed side effect/write"
	}
	if !trusted {
		return StageSideEffect, "write", "untrusted annotation: fail-closed default (annotation alone never yields read floor)"
	}
	switch {
	case readPresent && readOnly && !(openPresent && openWorld):
		return StageRead, "read", "declared read-only (readOnlyHint)"
	case destructivePresent && !destructive:
		return StageWrite, "write", "declared mutating, non-destructive (destructiveHint=false)"
	default:
		return StageSideEffect, "write", "unannotated or open-world default: fail-closed side effect/write"
	}
}

// ClassifyToolEffect maps MCP tool annotations to a pipeline stage under
// trusted-annotation semantics (kept for existing callers/tests):
// readOnlyHint=true (and not destructive) → read; explicitly mutating but
// non-destructive → write; everything else → side_effect. idempotentHint
// never lowers the stage: an idempotent write is still a write.
func ClassifyToolEffect(annotations map[string]any) (stage, reason string) {
	st, _, rs := classifyRegistration(annotations, true)
	return st, rs
}

// DiscoverTools turns a tools/list response ({"tools":[{name,description,
// inputSchema,annotations}]}) into tool mappings for one server. Actions
// are "<server>.<tool>"; allowed arguments are the sorted schema property
// names (nil when the schema declares none).
func DiscoverTools(server string, toolsList map[string]any, trustAnnotations bool) ([]ToolMapping, error) {
	if server == "" || !validDiscoveryName(server) {
		return nil, fmt.Errorf("discover: invalid server name %q", server)
	}
	rawTools, ok := toolsList["tools"].([]any)
	if !ok || len(rawTools) == 0 {
		return nil, fmt.Errorf("discover: tools list has no tools array")
	}
	seen := map[string]bool{}
	tools := make([]ToolMapping, 0, len(rawTools))
	for i, raw := range rawTools {
		tool := AsMap(raw)
		name := stringField(tool, "name")
		if name == "" || !validDiscoveryName(name) {
			return nil, fmt.Errorf("discover: tool[%d] has invalid name %q", i, name)
		}
		if seen[name] {
			return nil, fmt.Errorf("discover: duplicate tool name %q", name)
		}
		seen[name] = true
		var allowed []string
		if properties := AsMap(AsMap(tool["inputSchema"])["properties"]); len(properties) > 0 {
			for arg := range properties {
				if !validDiscoveryName(arg) {
					return nil, fmt.Errorf("discover: tool %q has invalid argument name %q", name, arg)
				}
				allowed = append(allowed, arg)
			}
			sort.Strings(allowed)
		}
		stage, effect, _ := classifyRegistration(AsMap(tool["annotations"]), trustAnnotations)
		schemaDigest, derr := schemaDigestOf(tool)
		if derr != nil {
			return nil, fmt.Errorf("discover: tool %q: %w", name, derr)
		}
		tools = append(tools, ToolMapping{
			Name: name, Action: server + "." + name, System: server,
			ResourceType: "mcp_tool", Stage: stage, AllowedArgs: allowed,
			Effect: effect, ToolSchemaDigest: schemaDigest,
		})
	}
	return tools, nil
}

// schemaDigestOf computes the registration schema digest (P16-R01):
// SHA-256 over the canonical inputSchema (SHA-256 of canonical null when
// absent). A present non-object schema is refused TL-E001.
func schemaDigestOf(tool map[string]any) (string, error) {
	raw, present := tool["inputSchema"]
	if !present || raw == nil {
		data, err := CanonicalJSON(nil)
		if err != nil {
			return "", err
		}
		return DigestSHA256(data), nil
	}
	schema, isObject := raw.(map[string]any)
	if !isObject {
		return "", fmt.Errorf("TL-E001: tool schema present but not an object")
	}
	data, err := CanonicalJSON(schema)
	if err != nil {
		return "", err
	}
	return DigestSHA256(data), nil
}
