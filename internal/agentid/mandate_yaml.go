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
	// blank marks a preserved empty line inside a block scalar: it is
	// content regardless of indentation.
	blank bool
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
	parser := &yamlParser{anchors: map[string]any{}}
	node, err := parser.parseBlock(lines, &idx, lines[0].indent)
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
	if err := rejectUnresolvedYAMLMerge(root); err != nil {
		return nil, err
	}
	normalized, err := normalizeMandateMap(root)
	if err != nil {
		return nil, err
	}
	if err := rejectUnknownV1MandateKeys(normalized); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return nil, err
	}
	var mandate Mandate
	if err := DecodeJSONInto(raw, &mandate); err != nil {
		return nil, fmt.Errorf("mandate YAML: %w", err)
	}
	return &mandate, nil
}

func preprocessYAML(data []byte) ([]yamlLine, error) {
	var out []yamlLine
	documentSeen, documentEnded := false, false
	// blockIndent is the parent indent of an open block scalar (-1 when
	// none): blank lines inside it are content and must be preserved.
	blockIndent := -1
	source := string(data)
	if strings.HasSuffix(source, "\n") {
		// The final newline is a terminator, not an extra empty line;
		// counting it would inflate keep-chomping content.
		source = source[:len(source)-1]
	}
	for i, raw := range strings.Split(source, "\n") {
		num := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			if blockIndent >= 0 {
				out = append(out, yamlLine{num: num, indent: blockIndent + 1, text: "", blank: true})
			}
			continue
		}
		leading := len(raw) - len(strings.TrimLeft(raw, " "))
		if blockIndent >= 0 {
			if leading > blockIndent {
				out = append(out, yamlLine{num: num, indent: leading, text: stripYAMLComment(strings.TrimSpace(raw))})
				continue
			}
			blockIndent = -1 // dedent closes the block scalar
		}
		// Document markers only at column 0 (indented --- inside block
		// scalar content is content, not a marker).
		if leading == 0 && trimmed == "---" {
			if documentSeen || documentEnded {
				return nil, fmt.Errorf("mandate YAML: line %d: multi-document YAML is not supported (one document per mandate)", num)
			}
			documentSeen = true
			continue
		}
		if leading == 0 && trimmed == "..." {
			documentEnded = true
			continue
		}
		if documentEnded {
			return nil, fmt.Errorf("mandate YAML: line %d: content after the document-end marker (one document per mandate)", num)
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
		if rest := yamlBlockHeaderRest(text); rest != "" {
			if _, isBlock, err := parseYAMLBlockHeader(rest); err == nil && isBlock {
				blockIndent = indent
			}
		}
	}
	return out, nil
}

// yamlBlockHeaderRest returns the block-scalar header at the end of a
// logical line ("key: |2-", "- >", "key: &a |"), or "" when the line does
// not open a block scalar.
func yamlBlockHeaderRest(text string) string {
	candidate := text
	if strings.HasPrefix(candidate, "- ") {
		candidate = strings.TrimSpace(candidate[2:])
		// "- key: |" opens a scalar in the item's map.
		if _, rest, ok := splitYAMLKey(candidate); ok {
			candidate = rest
		}
	} else if _, rest, ok := splitYAMLKey(candidate); ok {
		candidate = rest
	} else {
		return ""
	}
	if strings.HasPrefix(candidate, "&") {
		_, candidate = splitYAMLAnchor(candidate)
		candidate = strings.TrimSpace(candidate)
	}
	if strings.HasPrefix(candidate, "|") || strings.HasPrefix(candidate, ">") {
		return candidate
	}
	return ""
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

// yamlParser holds anchor definitions for alias resolution.
type yamlParser struct {
	anchors map[string]any
}

func (p *yamlParser) parseBlock(lines []yamlLine, idx *int, indent int) (any, error) {
	if *idx >= len(lines) {
		return nil, nil
	}
	if isYAMLSeqItem(lines[*idx].text) {
		return p.parseSeq(lines, idx, indent)
	}
	return p.parseMap(lines, idx, indent)
}

func deepCopyYAML(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[k] = deepCopyYAML(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = deepCopyYAML(val)
		}
		return out
	default:
		return v
	}
}

func isYAMLSeqItem(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *yamlParser) parseSeq(lines []yamlLine, idx *int, indent int) ([]any, error) {
	var out []any
	for *idx < len(lines) && lines[*idx].indent == indent && isYAMLSeqItem(lines[*idx].text) {
		line := lines[*idx]
		itemText := strings.TrimSpace(strings.TrimPrefix(line.text, "-"))
		if itemText == "" {
			*idx++
			if *idx < len(lines) && lines[*idx].indent > indent {
				node, err := p.parseBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, node)
			} else {
				out = append(out, "")
			}
			continue
		}
		// Anchored sequence item: "&name" alone, "&name scalar", or
		// "&name key: value" starting an inline map.
		if strings.HasPrefix(itemText, "&") {
			anchorName, remainder := splitYAMLAnchor(itemText)
			if remainder == "" {
				*idx++
				var node any
				var err error
				if *idx < len(lines) && lines[*idx].indent > indent {
					node, err = p.parseBlock(lines, idx, lines[*idx].indent)
				} else {
					node = ""
				}
				if err != nil {
					return nil, err
				}
				p.anchors[anchorName] = node
				out = append(out, node)
				continue
			}
			if _, _, isMap := splitYAMLKey(remainder); isMap {
				lines[*idx] = yamlLine{num: line.num, indent: indent + 2, text: remainder}
				node, err := p.parseBlock(lines, idx, indent+2)
				if err != nil {
					return nil, err
				}
				p.anchors[anchorName] = node
				out = append(out, node)
				continue
			}
			if hdr, isBlock, herr := parseYAMLBlockHeader(remainder); herr != nil {
				return nil, fmt.Errorf("mandate YAML: line %d: %w", line.num, herr)
			} else if isBlock {
				*idx++
				block, err := p.parseBlockScalar(lines, idx, indent, hdr)
				if err != nil {
					return nil, err
				}
				p.anchors[anchorName] = block
				out = append(out, block)
				continue
			}
			value, err := p.parseFlow(remainder, line.num)
			if err != nil {
				return nil, err
			}
			p.anchors[anchorName] = value
			out = append(out, value)
			*idx++
			continue
		}
		if hdr, isBlock, herr := parseYAMLBlockHeader(itemText); herr != nil {
			return nil, fmt.Errorf("mandate YAML: line %d: %w", line.num, herr)
		} else if isBlock {
			*idx++
			block, err := p.parseBlockScalar(lines, idx, indent, hdr)
			if err != nil {
				return nil, err
			}
			out = append(out, block)
			continue
		}
		if key, _, isMap := splitYAMLKey(itemText); isMap {
			_ = key
			// Inline map start: reframe this line at virtual indent+2 so
			// following sibling keys at that indent join the same map.
			lines[*idx] = yamlLine{num: line.num, indent: indent + 2, text: itemText}
			node, err := p.parseBlock(lines, idx, indent+2)
			if err != nil {
				return nil, err
			}
			out = append(out, node)
			continue
		}
		value, err := p.parseFlow(itemText, line.num)
		if err != nil {
			return nil, err
		}
		out = append(out, value)
		*idx++
	}
	return out, nil
}

func (p *yamlParser) parseMap(lines []yamlLine, idx *int, indent int) (map[string]any, error) {
	out := map[string]any{}
	// mergedKeys marks entries that came from a merge key: an explicit key
	// may override them without being a duplicate (YAML merge semantics).
	mergedKeys := map[string]bool{}
	mergeSeen := false
	for *idx < len(lines) && lines[*idx].indent == indent && !isYAMLSeqItem(lines[*idx].text) {
		line := lines[*idx]
		key, rest, ok := splitYAMLKey(line.text)
		if !ok {
			return nil, fmt.Errorf("mandate YAML: line %d: expected \"key: value\", got %q", line.num, line.text)
		}
		if _, dup := out[key]; dup && !mergedKeys[key] {
			return nil, fmt.Errorf("mandate YAML: line %d: duplicate key %q", line.num, key)
		}
		mergedKeys[key] = false
		*idx++
		if key == "<<" {
			if mergeSeen {
				return nil, fmt.Errorf("mandate YAML: line %d: duplicate merge key \"<<\"", line.num)
			}
			mergeSeen = true
			merged, err := p.resolveYAMLMerge(rest, line.num)
			if err != nil {
				return nil, err
			}
			for mergedKey, mergedValue := range merged {
				if _, exists := out[mergedKey]; !exists {
					out[mergedKey] = mergedValue
					mergedKeys[mergedKey] = true
				}
			}
			continue
		}
		anchorName := ""
		if strings.HasPrefix(rest, "&") {
			anchorName, rest = splitYAMLAnchor(rest)
		}
		if hdr, isBlock, herr := parseYAMLBlockHeader(rest); herr != nil {
			return nil, fmt.Errorf("mandate YAML: line %d: %w", line.num, herr)
		} else if isBlock {
			block, err := p.parseBlockScalar(lines, idx, indent, hdr)
			if err != nil {
				return nil, err
			}
			if anchorName != "" {
				p.anchors[anchorName] = block
			}
			out[key] = block
			continue
		}
		if rest != "" {
			value, err := p.parseFlow(rest, line.num)
			if err != nil {
				return nil, err
			}
			if anchorName != "" {
				p.anchors[anchorName] = value
			}
			out[key] = value
			continue
		}
		// Nested block on following lines, or empty value.
		if *idx < len(lines) && lines[*idx].indent > indent {
			node, err := p.parseBlock(lines, idx, lines[*idx].indent)
			if err != nil {
				return nil, err
			}
			if anchorName != "" {
				p.anchors[anchorName] = node
			}
			out[key] = node
		} else {
			if anchorName != "" {
				p.anchors[anchorName] = ""
			}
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

func (p *yamlParser) parseFlow(s string, lineNum int) (any, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "*") {
		name := strings.TrimSpace(s[1:])
		node, ok := p.anchors[name]
		if !ok {
			return nil, fmt.Errorf("mandate YAML: line %d: unknown alias *%s", lineNum, name)
		}
		return deepCopyYAML(node), nil
	}
	if strings.HasPrefix(s, "&") {
		name, rest := splitYAMLAnchor(s)
		value, err := p.parseFlow(strings.TrimSpace(rest), lineNum)
		if err != nil {
			return nil, err
		}
		p.anchors[name] = value
		return value, nil
	}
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
			v, err := p.parseFlow(part, lineNum)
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
			if _, duplicate := out[key]; duplicate {
				return nil, fmt.Errorf("mandate YAML: line %d: duplicate key %q", lineNum, key)
			}
			v, err := p.parseFlow(rest, lineNum)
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
	if _, isV1 := m["schema_version"]; isV1 {
		// v1 documents use the v1 field names; the legacy renames below
		// (agent, expires, evidence_retention -> retention_years) would
		// corrupt them.
		return normalizeV1YAMLScalars(m)
	}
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

// normalizeV1YAMLScalars types the numeric scalars of a v1 YAML document:
// the subset parser yields strings for every scalar, but v1 fields such as
// version, approver_registry.version and cap amounts are integers.
func normalizeV1YAMLScalars(m map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	toInt := func(where string, value any) (any, error) {
		s, ok := value.(string)
		if !ok {
			return value, nil
		}
		n, err := strconv.Atoi(s)
		if err != nil {
			return nil, fmt.Errorf("mandate YAML: %s must be an integer, got %q", where, s)
		}
		return n, nil
	}
	if v, ok := out["version"]; ok {
		n, err := toInt("version", v)
		if err != nil {
			return nil, err
		}
		out["version"] = n
	}
	if reg, ok := out["approver_registry"].(map[string]any); ok {
		if v, ok := reg["version"]; ok {
			n, err := toInt("approver_registry.version", v)
			if err != nil {
				return nil, err
			}
			reg["version"] = n
		}
	}
	if allow, ok := out["allow"].(map[string]any); ok {
		if caps, ok := allow["caps"].([]any); ok {
			for i, raw := range caps {
				entry, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				if v, ok := entry["amount"]; ok {
					n, err := toInt(fmt.Sprintf("allow.caps[%d].amount", i), v)
					if err != nil {
						return nil, err
					}
					entry["amount"] = n
				}
			}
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

// splitYAMLAnchor splits "&name rest" into name and remainder.
func splitYAMLAnchor(s string) (string, string) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "&") {
		return "", s
	}
	rest := s[1:]
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		return rest[:i], strings.TrimSpace(rest[i+1:])
	}
	return rest, ""
}

// yamlBlockHeader describes a block scalar indicator: literal (|) or
// folded (>), with clip (default) or strip (-) chomping. Keep (+)
// chomping and explicit indentation indicators are outside the subset
// and error rather than silently differing (blank lines are dropped in
// preprocessing, so keep semantics cannot be honored honestly).
type yamlBlockHeader struct {
	folded bool
	strip  bool
	keep   bool
	// indent is the explicit indentation indicator (1-9), or 0 when the
	// indentation is inferred from the first content line.
	indent int
}

func parseYAMLBlockHeader(s string) (yamlBlockHeader, bool, error) {
	if s == "" || (s[0] != '|' && s[0] != '>') {
		return yamlBlockHeader{}, false, nil
	}
	header := yamlBlockHeader{folded: s[0] == '>'}
	rest := s[1:]
	// Chomping and indentation indicators may appear in either order
	// (YAML 1.2 §8.1.1.1): |2-, |-2, >-2, >2- are all one header.
	for len(rest) > 0 {
		switch c := rest[0]; {
		case c == '+':
			if header.keep || header.strip {
				return yamlBlockHeader{}, false, fmt.Errorf("unsupported block scalar header %q (duplicate chomping indicator)", s)
			}
			header.keep = true
		case c == '-':
			if header.strip || header.keep {
				return yamlBlockHeader{}, false, fmt.Errorf("unsupported block scalar header %q (duplicate chomping indicator)", s)
			}
			header.strip = true
		case c >= '1' && c <= '9':
			if header.indent != 0 {
				return yamlBlockHeader{}, false, fmt.Errorf("unsupported block scalar header %q (duplicate indentation indicator)", s)
			}
			header.indent = int(c - '0')
		default:
			return yamlBlockHeader{}, false, fmt.Errorf("unsupported block scalar header %q (subset supports |, |-, >, >- with an optional 1-9 indentation indicator)", s)
		}
		rest = rest[1:]
	}
	return header, true, nil
}

type yamlBlockLine struct {
	text   string // content with relative extra indentation preserved
	indent int
}

// parseBlockScalar collects a literal (|) or folded (>) block scalar:
// following lines deeper than parentIndent. Literal joins lines with
// newlines verbatim. Folded joins consecutive lines at the base indent
// with a space; joins touching a more-indented line keep the newline
// (YAML folding rules, subset). Note the subset limitation: comments
// are stripped during preprocessing, so block content containing " #"
// is not preserved (documented subset).
func (p *yamlParser) parseBlockScalar(lines []yamlLine, idx *int, parentIndent int, hdr yamlBlockHeader) (string, error) {
	var parts []yamlBlockLine
	base := -1
	if hdr.indent > 0 {
		base = parentIndent + hdr.indent
	}
	for *idx < len(lines) && (lines[*idx].blank || lines[*idx].indent > parentIndent) {
		line := lines[*idx]
		if line.text == "" {
			// Blank content line: never padded, never defines the base.
			parts = append(parts, yamlBlockLine{text: "", indent: line.indent})
			*idx++
			continue
		}
		if hdr.indent > 0 && line.indent < base {
			return "", fmt.Errorf("mandate YAML: line %d: content is under-indented for the explicit indicator (%d < %d)", line.num, line.indent, base)
		}
		if base < 0 && line.text != "" {
			base = line.indent // blank lines never define the block indentation
		}
		pad := ""
		if line.indent > base {
			pad = strings.Repeat(" ", line.indent-base)
		}
		parts = append(parts, yamlBlockLine{text: pad + line.text, indent: line.indent})
		*idx++
	}
	if len(parts) == 0 {
		return "", nil
	}
	if base < 0 {
		base = parentIndent + 1 // only blank lines
	}
	trailingBlanks := 0
	for i := len(parts) - 1; i >= 0 && parts[i].text == ""; i-- {
		trailingBlanks++
	}
	var text string
	if !hdr.folded {
		texts := make([]string, len(parts))
		for i, part := range parts {
			texts[i] = part.text
		}
		text = strings.Join(texts, "\n")
	} else {
		// YAML folding: adjacent base-indent lines fold to a space; blank
		// lines become line breaks; more-indented lines keep their breaks.
		var b strings.Builder
		pendingBlanks := 0
		prevMoreIndented := false
		wrote := false
		for _, part := range parts {
			if part.text == "" {
				pendingBlanks++
				continue
			}
			moreIndented := part.indent > base
			switch {
			case !wrote:
				if pendingBlanks > 0 {
					b.WriteString(strings.Repeat("\n", pendingBlanks))
				}
				b.WriteString(part.text)
			case pendingBlanks > 0:
				b.WriteString(strings.Repeat("\n", pendingBlanks))
				b.WriteString(part.text)
			case moreIndented || prevMoreIndented:
				b.WriteString("\n" + part.text)
			default:
				b.WriteString(" " + part.text)
			}
			wrote = true
			prevMoreIndented = moreIndented
			pendingBlanks = 0
		}
		text = b.String()
	}
	text = strings.TrimRight(text, "\n")
	switch {
	case hdr.strip:
		return text, nil
	case hdr.keep:
		if text == "" {
			// Blank-only block: each blank line is one line break.
			return strings.Repeat("\n", trailingBlanks), nil
		}
		return text + strings.Repeat("\n", trailingBlanks+1), nil
	default:
		if text == "" {
			return "", nil
		}
		return text + "\n", nil
	}
}

// resolveYAMLMerge resolves a merge key value: an alias (*name) or a flow
// sequence of aliases ([*a, *b]). Only mappings merge; earlier entries in a
// sequence take precedence (YAML merge rules).
func (p *yamlParser) resolveYAMLMerge(rest string, lineNum int) (map[string]any, error) {
	rest = strings.TrimSpace(rest)
	var values []any
	switch {
	case strings.HasPrefix(rest, "*"):
		name := strings.TrimSpace(strings.TrimPrefix(rest, "*"))
		anchor, ok := p.anchors[name]
		if !ok {
			return nil, fmt.Errorf("mandate YAML: line %d: merge references unknown anchor %q", lineNum, name)
		}
		values = []any{anchor}
	case strings.HasPrefix(rest, "["):
		parsed, err := p.parseFlow(rest, lineNum)
		if err != nil {
			return nil, err
		}
		list, ok := parsed.([]any)
		if !ok {
			return nil, fmt.Errorf("mandate YAML: line %d: merge sequence is not a list", lineNum)
		}
		values = list
	default:
		return nil, fmt.Errorf("mandate YAML: line %d: merge key value must be an alias or a sequence of aliases, got %q", lineNum, rest)
	}
	merged := map[string]any{}
	for _, value := range values {
		mapping := AsMap(value)
		if mapping == nil {
			return nil, fmt.Errorf("mandate YAML: line %d: merge target is not a mapping (%T)", lineNum, value)
		}
		for key, mergedValue := range mapping {
			if _, exists := merged[key]; !exists {
				merged[key] = deepCopyYAML(mergedValue)
			}
		}
	}
	return merged, nil
}

// rejectUnresolvedYAMLMerge walks a parsed tree and fails on any remaining
// "<<" key: merge keys are handled in block mappings only, so a flow-style
// merge must error instead of being silently ignored downstream.
func rejectUnresolvedYAMLMerge(value any) error {
	switch typed := value.(type) {
	case map[string]any:
		if _, present := typed["<<"]; present {
			return fmt.Errorf("mandate YAML: merge key \"<<\" is only supported in block mappings (not flow style)")
		}
		for _, nested := range typed {
			if err := rejectUnresolvedYAMLMerge(nested); err != nil {
				return err
			}
		}
	case []any:
		for _, nested := range typed {
			if err := rejectUnresolvedYAMLMerge(nested); err != nil {
				return err
			}
		}
	}
	return nil
}
