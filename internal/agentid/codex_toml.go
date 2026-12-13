package agentid

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// parseCodexMCPServerNames extracts MCP server names from a Codex
// config.toml ([mcp_servers.<name>] tables). This is a deliberately
// small TOML subset for the Codex config shape only: section headers,
// string/number/bool scalars, single- or multi-line string arrays, and
// [mcp_servers.<name>.env] subtables. Anything outside that subset
// (inline tables, dotted server names, malformed strings) is an error,
// never a silent partial import. Non-MCP sections are ignored.
func parseCodexMCPServerNames(data []byte) ([]string, error) {
	lines, err := codexLogicalLines(string(data))
	if err != nil {
		return nil, err
	}
	type server struct {
		hasEndpoint bool
		envSeen     bool
		seenKeys    map[string]bool
	}
	servers := map[string]*server{}
	section := ""
	serverKey := func(sec string) (name string, isEnv bool, ok bool) {
		if !strings.HasPrefix(sec, "mcp_servers.") {
			return "", false, false
		}
		rest := strings.TrimPrefix(sec, "mcp_servers.")
		if strings.HasSuffix(rest, ".env") {
			return strings.TrimSuffix(rest, ".env"), true, true
		}
		return rest, false, true
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("codex config: malformed section header %q", line)
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			name, isEnv, ok := serverKey(section)
			if !ok {
				continue
			}
			parsedName, err := parseCodexServerName(name)
			if err != nil {
				return nil, err
			}
			if isEnv {
				srv, exists := servers[parsedName]
				if !exists {
					return nil, fmt.Errorf("codex config: env table for undeclared server %q", parsedName)
				}
				if srv.envSeen {
					return nil, fmt.Errorf("codex config: duplicate mcp_servers.%s.env section", parsedName)
				}
				srv.envSeen = true
				continue
			}
			if _, exists := servers[parsedName]; exists {
				return nil, fmt.Errorf("codex config: duplicate mcp_servers.%s section", parsedName)
			}
			servers[parsedName] = &server{}
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			return nil, fmt.Errorf("codex config: malformed line %q (expected key = value)", line)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		name, isEnv, ok := serverKey(section)
		if !ok || isEnv {
			continue // other sections and env values: presence only
		}
		parsedName, err := parseCodexServerName(name)
		if err != nil {
			return nil, err
		}
		srv := servers[parsedName]
		if srv == nil {
			return nil, fmt.Errorf("codex config: keys before mcp_servers.%s section", parsedName)
		}
		if srv.seenKeys == nil {
			srv.seenKeys = map[string]bool{}
		}
		if srv.seenKeys[key] {
			return nil, fmt.Errorf("codex config: duplicate key %q in mcp_servers.%s", key, parsedName)
		}
		srv.seenKeys[key] = true
		switch key {
		case "command", "url":
			if _, err := parseTOMLStringToken(value); err != nil {
				return nil, fmt.Errorf("codex config: mcp_servers.%s.%s: %w", parsedName, key, err)
			}
			srv.hasEndpoint = true
		case "args":
			if _, err := parseTOMLStringArray(value); err != nil {
				return nil, fmt.Errorf("codex config: mcp_servers.%s.args: %w", parsedName, err)
			}
		default:
			if value == "" || strings.HasPrefix(value, "{") {
				return nil, fmt.Errorf("codex config: mcp_servers.%s.%s: unsupported value %q", parsedName, key, value)
			}
		}
	}
	names := make([]string, 0, len(servers))
	for name, srv := range servers {
		if !srv.hasEndpoint {
			return nil, fmt.Errorf("codex config: mcp_servers.%s has neither command nor url", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

var codexBareName = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func parseCodexServerName(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "\"") {
		unq, err := strconv.Unquote(raw)
		if err != nil || unq == "" || strings.Contains(unq, ".") {
			return "", fmt.Errorf("codex config: invalid quoted server name %q", raw)
		}
		return unq, nil
	}
	if !codexBareName.MatchString(raw) {
		return "", fmt.Errorf("codex config: unsupported server name %q (dotted/quoted names outside the subset)", raw)
	}
	return raw, nil
}

// parseTOMLStringToken parses one TOML basic ("...") or literal ('...')
// string token; trailing content after the closing quote is an error.
func parseTOMLStringToken(v string) (string, error) {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "\"") {
		// Find the closing quote respecting escapes, then require end.
		for i := 1; i < len(v); i++ {
			if v[i] == '\\' {
				i++
				continue
			}
			if v[i] == '"' {
				if strings.TrimSpace(v[i+1:]) != "" {
					return "", fmt.Errorf("trailing content after string %q", v)
				}
				unq, err := strconv.Unquote(v[:i+1])
				if err != nil {
					return "", fmt.Errorf("invalid basic string: %w", err)
				}
				return unq, nil
			}
		}
		return "", fmt.Errorf("unterminated basic string %q", v)
	}
	if strings.HasPrefix(v, "'") {
		end := strings.Index(v[1:], "'")
		if end < 0 {
			return "", fmt.Errorf("unterminated literal string %q", v)
		}
		if strings.TrimSpace(v[end+2:]) != "" {
			return "", fmt.Errorf("trailing content after string %q", v)
		}
		return v[1 : end+1], nil
	}
	return "", fmt.Errorf("expected string value, got %q", v)
}

func parseTOMLStringArray(v string) ([]string, error) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil, fmt.Errorf("expected array value, got %q", v)
	}
	inner := strings.TrimSpace(v[1 : len(v)-1])
	if inner == "" {
		return nil, nil
	}
	var out []string
	for _, part := range splitTOMLArrayElements(inner) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue // trailing comma
		}
		s, err := parseTOMLStringToken(part)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func splitTOMLArrayElements(inner string) []string {
	var parts []string
	var cur strings.Builder
	inBasic, inLiteral := false, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case inBasic:
			cur.WriteByte(c)
			if c == '\\' && i+1 < len(inner) {
				i++
				cur.WriteByte(inner[i])
			} else if c == '"' {
				inBasic = false
			}
		case inLiteral:
			cur.WriteByte(c)
			if c == '\'' {
				inLiteral = false
			}
		case c == '"':
			inBasic = true
			cur.WriteByte(c)
		case c == '\'':
			inLiteral = true
			cur.WriteByte(c)
		case c == ',':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	parts = append(parts, cur.String())
	return parts
}

// codexLogicalLines strips comments (outside strings) and joins
// multi-line arrays into single logical lines.
func codexLogicalLines(src string) ([]string, error) {
	var out []string
	var buf strings.Builder
	continuing := false
	for _, rawLine := range strings.Split(src, "\n") {
		line := stripTOMLComment(rawLine)
		if !continuing {
			buf.Reset()
			buf.WriteString(line)
		} else {
			buf.WriteString("\n")
			buf.WriteString(line)
		}
		joined := buf.String()
		if codexArrayOpen(joined) {
			continuing = true
			continue
		}
		continuing = false
		out = append(out, joined)
	}
	if continuing {
		return nil, fmt.Errorf("codex config: unterminated array value")
	}
	return out, nil
}

func codexArrayOpen(s string) bool {
	eq := strings.Index(s, "=")
	if eq < 0 {
		return false
	}
	rhs := strings.TrimSpace(s[eq+1:])
	if !strings.HasPrefix(rhs, "[") {
		return false
	}
	depth := 0
	inBasic, inLiteral := false, false
	for i := 0; i < len(rhs); i++ {
		c := rhs[i]
		switch {
		case inBasic:
			if c == '\\' {
				i++
			} else if c == '"' {
				inBasic = false
			}
		case inLiteral:
			if c == '\'' {
				inLiteral = false
			}
		case c == '"':
			inBasic = true
		case c == '\'':
			inLiteral = true
		case c == '[':
			depth++
		case c == ']':
			depth--
		}
	}
	return depth > 0
}

func stripTOMLComment(line string) string {
	inBasic, inLiteral := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case inBasic:
			if c == '\\' {
				i++
			} else if c == '"' {
				inBasic = false
			}
		case inLiteral:
			if c == '\'' {
				inLiteral = false
			}
		case c == '"':
			inBasic = true
		case c == '\'':
			inLiteral = true
		case c == '#':
			return line[:i]
		}
	}
	return line
}
