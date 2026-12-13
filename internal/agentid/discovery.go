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

// ClassifyToolEffect maps MCP tool annotations to a pipeline stage:
// readOnlyHint=true (and not destructive) → read; explicitly mutating but
// non-destructive → write; everything else → side_effect (the MCP default
// for an unannotated tool is destructive). idempotentHint never lowers the
// stage: an idempotent write is still a write.
func ClassifyToolEffect(annotations map[string]any) (stage, reason string) {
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
	if !readValid || !destructiveValid {
		return StageSideEffect, "malformed annotation (non-boolean hint): fail-closed side effect"
	}
	switch {
	case readPresent && readOnly && destructivePresent && destructive:
		return StageSideEffect, "contradictory annotations (readOnlyHint+destructiveHint): destructive wins"
	case readPresent && readOnly:
		return StageRead, "declared read-only (readOnlyHint)"
	case destructivePresent && !destructive:
		return StageWrite, "declared mutating, non-destructive (destructiveHint=false)"
	default:
		return StageSideEffect, "unannotated or destructive default: fail-closed side effect"
	}
}

// DiscoverTools turns a tools/list response ({"tools":[{name,description,
// inputSchema,annotations}]}) into tool mappings for one server. Actions
// are "<server>.<tool>"; allowed arguments are the sorted schema property
// names (nil when the schema declares none).
func DiscoverTools(server string, toolsList map[string]any) ([]ToolMapping, error) {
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
		stage, _ := ClassifyToolEffect(AsMap(tool["annotations"]))
		tools = append(tools, ToolMapping{
			Name: name, Action: server + "." + name, System: server,
			ResourceType: "mcp_tool", Stage: stage, AllowedArgs: allowed,
		})
	}
	return tools, nil
}
