package agentid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Per-harness import matrix (design target-completion-design.md §4.5):
// strict parsers for each harness config shape, one descriptor per harness,
// plus a cross-harness conflict report. Import is a dry run: it writes
// draft mandates and placeholder tool registries, never enables anything.

// importedServer is one MCP server (or hook) entry found in a config.
type importedServer struct {
	Name     string
	Endpoint string // command or URL; "" when the shape does not carry it
}

type harnessDescriptor struct {
	Name       string
	Paths      []string
	Parse      func([]byte) ([]importedServer, error)
	Projection string // wrap | mcp-serve | hook-serve | hook
}

// HarnessDescriptors is the supported matrix, in report order.
func HarnessDescriptors() []harnessDescriptor {
	return []harnessDescriptor{
		{Name: "claude-mcp", Paths: []string{".mcp.json", "claude_desktop_config.json"}, Parse: genericMCPJSON("mcpServers"), Projection: "wrap"},
		{Name: "vscode", Paths: []string{".vscode/mcp.json"}, Parse: genericMCPJSON("servers"), Projection: "wrap"},
		{Name: "codex", Paths: []string{".codex/config.toml", "config.toml"}, Parse: parseCodexServers, Projection: "wrap"},
		{Name: "cursor", Paths: []string{".cursor/mcp.json"}, Parse: genericMCPJSON("mcpServers"), Projection: "wrap"},
		{Name: "windsurf", Paths: []string{".codeium/windsurf/mcp_config.json"}, Parse: genericMCPJSON("mcpServers"), Projection: "wrap"},
		{Name: "gemini-cli", Paths: []string{".gemini/settings.json"}, Parse: genericMCPJSON("mcpServers"), Projection: "wrap"},
		{Name: "opencode", Paths: []string{".config/opencode/opencode.json"}, Parse: parseOpenCodeMCP, Projection: "wrap"},
		{Name: "continue", Paths: []string{".continue/config.json"}, Parse: genericMCPJSON("mcpServers"), Projection: "wrap"},
		{Name: "zed", Paths: []string{".config/zed/settings.json"}, Parse: parseZedContextServers, Projection: "generic-http"},
		{Name: "claude-code", Paths: []string{".claude/settings.json"}, Parse: parseClaudeCodeHooks, Projection: "hook"},
	}
}

func sortedServers(servers []importedServer) []importedServer {
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	return servers
}

// genericMCPJSON parses the common {"<key>": {name: {command|url, ...}}}
// shape (Claude, Cursor, Windsurf, Gemini CLI, Continue, VS Code).
func genericMCPJSON(key string) func([]byte) ([]importedServer, error) {
	return func(data []byte) ([]importedServer, error) {
		value, err := DecodeJSON(data)
		if err != nil {
			return nil, err
		}
		doc := AsMap(value)
		if doc == nil {
			return nil, errors.New("config: top level must be an object")
		}
		entries := AsMap(doc[key])
		if entries == nil {
			return nil, fmt.Errorf("config: no %q mapping", key)
		}
		var servers []importedServer
		for name, raw := range entries {
			entry := AsMap(raw)
			if entry == nil {
				return nil, fmt.Errorf("config: server %q is not an object", name)
			}
			endpoint := ""
			if raw, present := entry["command"]; present {
				command, ok := raw.(string)
				if !ok {
					return nil, fmt.Errorf("config: server %q command is not a string", name)
				}
				endpoint = command
			}
			if raw, present := entry["url"]; present && endpoint == "" {
				url, ok := raw.(string)
				if !ok {
					return nil, fmt.Errorf("config: server %q url is not a string", name)
				}
				endpoint = url
			}
			if endpoint == "" {
				return nil, fmt.Errorf("config: server %q has neither command nor url", name)
			}
			servers = append(servers, importedServer{Name: name, Endpoint: endpoint})
		}
		return sortedServers(servers), nil
	}
}

// parseCodexServers reuses the TOML subset parser; the shape carries names
// only, so endpoints stay unknown.
func parseCodexServers(data []byte) ([]importedServer, error) {
	names, err := parseCodexMCPServerNames(data)
	if err != nil {
		return nil, err
	}
	servers := make([]importedServer, 0, len(names))
	for _, name := range names {
		servers = append(servers, importedServer{Name: name})
	}
	return servers, nil
}

// parseOpenCodeMCP parses opencode's {"mcp": {name: {type: local|remote}}}.
func parseOpenCodeMCP(data []byte) ([]importedServer, error) {
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, err
	}
	entries := AsMap(AsMap(value)["mcp"])
	if entries == nil {
		return nil, errors.New("config: no \"mcp\" mapping")
	}
	var servers []importedServer
	for name, raw := range entries {
		entry := AsMap(raw)
		if entry == nil {
			return nil, fmt.Errorf("config: mcp %q is not an object", name)
		}
		switch entryType := stringField(entry, "type"); entryType {
		case "local":
			command := AsSlice(entry["command"])
			if len(command) == 0 {
				return nil, fmt.Errorf("config: mcp %q has no command", name)
			}
			parts := make([]string, 0, len(command))
			for _, part := range command {
				text, ok := part.(string)
				if !ok {
					return nil, fmt.Errorf("config: mcp %q command is not a string array", name)
				}
				parts = append(parts, text)
			}
			servers = append(servers, importedServer{Name: name, Endpoint: parts[0]})
		case "remote":
			url := stringField(entry, "url")
			if url == "" {
				return nil, fmt.Errorf("config: mcp %q remote entry has no url", name)
			}
			servers = append(servers, importedServer{Name: name, Endpoint: url})
		default:
			return nil, fmt.Errorf("config: mcp %q has unsupported type %q", name, entryType)
		}
	}
	return sortedServers(servers), nil
}

// parseZedContextServers parses zed's {"context_servers": {name: {command:
// {path, args}}}} shape.
func parseZedContextServers(data []byte) ([]importedServer, error) {
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, err
	}
	entries := AsMap(AsMap(value)["context_servers"])
	if entries == nil {
		return nil, errors.New("config: no \"context_servers\" mapping")
	}
	var servers []importedServer
	for name, raw := range entries {
		entry := AsMap(raw)
		if entry == nil {
			return nil, fmt.Errorf("config: context server %q is not an object", name)
		}
		command := AsMap(entry["command"])
		if command == nil {
			return nil, fmt.Errorf("config: context server %q command must be an object", name)
		}
		path := stringField(command, "path")
		if path == "" {
			return nil, fmt.Errorf("config: context server %q has no command path", name)
		}
		if args, present := command["args"]; present {
			list, ok := args.([]any)
			if !ok {
				return nil, fmt.Errorf("config: context server %q args is not an array", name)
			}
			for _, arg := range list {
				if _, ok := arg.(string); !ok {
					return nil, fmt.Errorf("config: context server %q args is not a string array", name)
				}
			}
		}
		servers = append(servers, importedServer{Name: name, Endpoint: path})
	}
	return sortedServers(servers), nil
}

// parseClaudeCodeHooks records each command hook as an imported entry
// (the full hook import lives in doctor --import).
func parseClaudeCodeHooks(data []byte) ([]importedServer, error) {
	value, err := DecodeJSON(data)
	if err != nil {
		return nil, err
	}
	hooks := AsMap(AsMap(value)["hooks"])
	if hooks == nil {
		return nil, errors.New("config: no \"hooks\" mapping")
	}
	var servers []importedServer
	for event, rawGroups := range hooks {
		groups, ok := rawGroups.([]any)
		if !ok {
			return nil, fmt.Errorf("config: hooks.%s is not an array", event)
		}
		for i, rawGroup := range groups {
			group := AsMap(rawGroup)
			rawHooks, ok := group["hooks"].([]any)
			if !ok {
				return nil, fmt.Errorf("config: hooks.%s[%d].hooks is not an array", event, i)
			}
			for j, rawHook := range rawHooks {
				hook := AsMap(rawHook)
				if stringField(hook, "type") != "command" || stringField(hook, "command") == "" {
					return nil, fmt.Errorf("config: hooks.%s[%d].hooks[%d] is not a command hook", event, i, j)
				}
				servers = append(servers, importedServer{
					Name:     fmt.Sprintf("%s[%d.%d]", event, i, j),
					Endpoint: stringField(hook, "command"),
				})
			}
		}
	}
	if len(servers) == 0 {
		return nil, errors.New("config: no command hooks found")
	}
	return sortedServers(servers), nil
}

// ImportHarnessMatrix scans root for known harness configs, strictly parses
// each detected one, and reports cross-harness conflicts (same server name,
// different endpoint). Drafts are the caller's job; this returns names.
func ImportHarnessMatrix(root string) (map[string][]string, []string, error) {
	found := map[string][]string{}
	endpoints := map[string]map[string]bool{}
	var conflictKeys []string
	for _, descriptor := range HarnessDescriptors() {
		var data []byte
		detected := false
		for _, rel := range descriptor.Paths {
			content, err := os.ReadFile(filepath.Join(root, rel))
			if err == nil {
				data, detected = content, true
				break
			}
			if !os.IsNotExist(err) {
				return nil, nil, err
			}
		}
		if !detected {
			continue
		}
		servers, err := descriptor.Parse(data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", descriptor.Name, err)
		}
		for _, server := range servers {
			found[descriptor.Name] = append(found[descriptor.Name], server.Name)
			if server.Endpoint == "" {
				continue
			}
			if endpoints[server.Name] == nil {
				endpoints[server.Name] = map[string]bool{}
			}
			endpoints[server.Name][server.Endpoint] = true
		}
	}
	for name, set := range endpoints {
		if len(set) > 1 {
			list := make([]string, 0, len(set))
			for endpoint := range set {
				list = append(list, endpoint)
			}
			sort.Strings(list)
			conflictKeys = append(conflictKeys, fmt.Sprintf("%s: %s", name, joinComma(list)))
		}
	}
	sort.Strings(conflictKeys)
	return found, conflictKeys, nil
}

func joinComma(items []string) string {
	out := ""
	for i, item := range items {
		if i > 0 {
			out += ", "
		}
		out += item
	}
	return out
}

// WriteHarnessDraft writes a dry-run draft for one harness: placeholder
// tools (side_effect, untrusted) and a draft mandate.
func WriteHarnessDraft(harness string, names []string, outDir string) error {
	tools := make([]ToolMapping, 0, len(names))
	for _, name := range names {
		tools = append(tools, ToolMapping{
			Name: name, Action: name + ".call", System: name,
			ResourceType: "mcp_server", Stage: StageSideEffect, Provenance: ProvenanceUntrusted,
		})
	}
	draft := Mandate{
		AgentID:    "imported-agent",
		Principal:  PrincipalRef{Kind: "human", Subject: "operator"},
		Allow:      MandateAllow{Systems: names},
		ExpiresAt:  dateTimeNow().Add(90 * 24 * time.Hour).Format(timeLayout),
		Provenance: MandateProvenanceGenerated,
	}
	dir := filepath.Join(outDir, harness)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(dir, "tools.json"), tools); err != nil {
		return err
	}
	return writeJSONFile(filepath.Join(dir, "mandate.draft.json"), draft)
}

func writeJSONFile(path string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}
