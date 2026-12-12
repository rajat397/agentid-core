package agentid

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// Minimal YAML subset parser for mandate documents (zero-dependency
// constraint: no external YAML package in this module). Supports the
// shapes mandates use: block mappings/sequences by indentation, flow
// sequences/mappings, quoted and bare scalars, comments. Scalars are
// always strings; typed conversion happens in normalizeMandateMap.
// Anything outside the subset errors rather than guessing.

type yamlLine struct {
	num    int
	indent int
	text   string
}

func parseMandateYAML(data []byte) (*Mandate, error) {
	lines, err := preprocessYAML(data)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, fmt.Errorf("mandate YAML: empty document")
	}
	idx := 0
	node, err := parseYAMLBlock(lines, &idx, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if idx < len(lines) {
		return nil, fmt.Errorf("mandate YAML: line %d: unexpected trailing content", lines[idx].num)
	}
	root, ok := node.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("mandate YAML: top level must be a mapping")
	}
	normalized, err := normalizeMandateMap(root)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	var mandate Mandate
	if err := json.Unmarshal(raw, &mandate); err != nil {
		return nil, fmt.Errorf("mandate YAML: %w", err)
	}
	return &mandate, nil
}

func preprocessYAML(data []byte) ([]yamlLine, error) {
	var out []yamlLine
	for i, raw := range strings.Split(string(data), "\n") {
		num := i + 1
		if strings.TrimSpace(raw) == "" {
			continue
		}
		indent := 0
		for indent < len(raw) && raw[indent] == ' ' {
			indent++
		}
		if indent < len(raw) && raw[indent] == '\t' {
			return nil, fmt.Errorf("mandate YAML: line %d: tab indentation is not allowed", num)
		}
		text := stripYAMLComment(strings.TrimSpace(raw))
		if text == "" {
			continue
		}
		out = append(out, yamlLine{num: num, indent: indent, text: text})
	}
	return out, nil
}

func stripYAMLComment(s string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || s[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func parseYAMLBlock(lines []yamlLine, idx *int, indent int) (any, error) {
	if *idx >= len(lines) {
		return nil, nil
	}
	if isYAMLSeqItem(lines[*idx].text) {
		return parseYAMLSeq(lines, idx, indent)
	}
	return parseYAMLMap(lines, idx, indent)
}

func isYAMLSeqItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func parseYAMLSeq(lines []yamlLine, idx *int, indent int) ([]any, error) {
	var out []any
	for *idx < len(lines) && lines[*idx].indent == indent && isYAMLSeqItem(lines[*idx].text) {
		line := lines[*idx]
		itemText := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
		if itemText == "" {
			*idx++
			if *idx < len(lines) && lines[*idx].indent > indent {
				node, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, node)
			} else {
				out = append(out, "")
			}
			continue
		}
		if key, _, isMap := splitYAMLKey(itemText); isMap {
			_ = key
			// Inline map start: reframe this line at virtual indent+2 so
			// following sibling keys at that indent join the same map.
			lines[*idx] = yamlLine{num: line.num, indent: indent + 2, text: itemText}
			node, err := parseYAMLBlock(lines, idx, indent+2)
			if err != nil {
				return nil, err
			}
			out = append(out, node)
			continue
		}
		value, err := parseYAMLFlow(itemText, line.num)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
		*idx++
	}
	return out, nil
}

func parseYAMLMap(lines []yamlLine, idx *int, indent int) (map[string]any, error) {
	out := map[string]any{}
	for *idx < len(lines) && lines[*idx].indent == indent && !isYAMLSeqItem(lines[*idx].text) {
		line := lines[*idx]
		key, rest, ok := splitYAMLKey(line.text)
		if !ok {
			return nil, fmt.Errorf("mandate YAML: line %d: expected \"key: value\", got %q", line.num, line.text)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("mandate YAML: line %d: duplicate key %q", line.num, key)
		}
		*idx++
		if rest != "" {
			value, err := parseYAMLFlow(rest, line.num)
			if err != nil {
				return nil, err
			}
			out[key] = value
			continue
		}
		// Nested block on following lines, or empty value.
		if *idx < len(lines) && lines[*idx].indent > indent {
			node, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
			if err != nil {
				return nil, err
			}
			out[key] = node
		} else {
			out[key] = ""
		}
	}
	return out, nil
}

// splitYAMLKey splits "key: rest" / "key:" at the first colon followed by
// space or end-of-line (outside flow/quotes at this nesting level).
func splitYAMLKey(text string) (key, rest string, ok bool) {
	depth := 0
	inSingle, inDouble := false, false
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || text[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '[', '{':
			if !inSingle && !inDouble {
				depth++
			}
		case ']', '}':
			if !inSingle && !inDouble {
				depth--
			}
		case ':':
			if !inSingle && !inDouble && depth == 0 && (i+1 == len(text) || text[i+1] == ' ') {
				return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true
			}
		}
	}
	return "", "", false
}

func parseYAMLFlow(s string, lineNum int) (any, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "[") {
		if !strings.HasSuffix(s, "]") {
			return nil, fmt.Errorf("mandate YAML: line %d: unclosed flow sequence", lineNum)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		if inner == "" {
			return []any{}, nil
		}
		parts, err := splitYAMLTopLevel(inner, lineNum)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(parts))
		for _, part := range parts {
			v, err := parseYAMLFlow(part, lineNum)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	}
	if strings.HasPrefix(s, "{") {
		if !strings.HasSuffix(s, "}") {
			return nil, fmt.Errorf("mandate YAML: line %d: unclosed flow mapping", lineNum)
		}
		inner := strings.TrimSpace(s[1 : len(s)-1])
		out := map[string]any{}
		if inner == "" {
			return out, nil
		}
		parts, err := splitYAMLTopLevel(inner, lineNum)
		if err != nil {
			return nil, err
		}
		for _, part := range parts {
			key, rest, ok := splitYAMLKey(strings.TrimSpace(part))
			if !ok {
				return nil, fmt.Errorf("mandate YAML: line %d: flow mapping entry %q has no ':'", lineNum, part)
			}
			v, err := parseYAMLFlow(rest, lineNum)
			if err != nil {
				return nil, err
			}
			out[key] = v
		}
		return out, nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq, nil
		}
		return s[1 : len(s)-1], nil
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	return s, nil
}

func splitYAMLTopLevel(s string, lineNum int) ([]string, error) {
	var parts []string
	depth := 0
	inSingle, inDouble := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle && (i == 0 || s[i-1] != '\\') {
				inDouble = !inDouble
			}
		case '[', '{':
			if !inSingle && !inDouble {
				depth++
			}
		case ']', '}':
			if !inSingle && !inDouble {
				depth--
			}
			if depth < 0 {
				return nil, fmt.Errorf("mandate YAML: line %d: unbalanced flow collection", lineNum)
			}
		case ',':
			if !inSingle && !inDouble && depth == 0 {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if inSingle || inDouble || depth != 0 {
		return nil, fmt.Errorf("mandate YAML: line %d: unbalanced flow collection", lineNum)
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, nil
}

// normalizeMandateMap translates the memo's authored YAML spellings to
// the Mandate struct fields (design §4.13): agent→agent_id,
// expires→expires_at (date-only ⇒ T00:00:00Z), evidence_retention
// "7 years"→retention_years, scalar principal→{type:human,id},
// allow.refund_usd→caps.max_amount, allow.monthly_spend_usd→caps.
func normalizeMandateMap(m map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	if v, ok := out["agent"]; ok {
		if _, has := out["agent_id"]; !has {
			out["agent_id"] = v
		}
		delete(out, "agent")
	}
	if v, ok := out["expires"]; ok {
		if _, has := out["expires_at"]; !has {
			s, _ := v.(string)
			if isDateOnly(s) {
				s += "T00:00:00Z"
			}
			out["expires_at"] = s
		}
		delete(out, "expires")
	}
	if v, ok := out["evidence_retention"]; ok {
		if _, has := out["retention_years"]; !has {
			if n, perr := leadingInt(fmt.Sprint(v)); perr == nil {
				out["retention_years"] = n
			}
		}
		delete(out, "evidence_retention")
	}
	if p, ok := out["principal"].(string); ok {
		out["principal"] = map[string]any{"type": "human", "id": p}
	}
	if allow, ok := out["allow"].(map[string]any); ok {
		caps, _ := allow["caps"].(map[string]any)
		if caps == nil {
			caps = map[string]any{}
		}
		if v, present := allow["refund_usd"]; present {
			if _, has := caps["max_amount"]; !has {
				caps["max_amount"] = map[string]any{"value": fmt.Sprint(v), "currency": "USD"}
			}
			delete(allow, "refund_usd")
		}
		if v, present := allow["monthly_spend_usd"]; present {
			if _, has := caps["monthly_spend_usd"]; !has {
				caps["monthly_spend_usd"] = fmt.Sprint(v)
			}
			delete(allow, "monthly_spend_usd")
		}
		if len(caps) > 0 {
			allow["caps"] = caps
		}
	}
	return out, nil
}

func isDateOnly(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i, c := range s {
		if i == 4 || i == 7 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func leadingInt(s string) (int, error) {
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0, fmt.Errorf("no leading integer in %q", s)
	}
	return strconv.Atoi(s[:end])
}
