package agentid

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// unknownKeysIn returns doc keys not present as JSON fields on sample's
// struct type (P17-R02/AC-E001 misspelled-key surfacing).
func unknownKeysIn(doc map[string]any, sample any) []string {
	known := knownJSONKeys(reflect.TypeOf(sample))
	var unknown []string
	for key := range doc {
		if !known[key] {
			unknown = append(unknown, key)
		}
	}
	sort.Strings(unknown)
	return unknown
}

func knownJSONKeys(t reflect.Type) map[string]bool {
	known := map[string]bool{}
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return known
	}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		tag := field.Tag.Get("json")
		name := strings.Split(tag, ",")[0]
		if name == "-" {
			continue
		}
		if name == "" {
			name = field.Name
		}
		known[name] = true
	}
	return known
}

// unknownConfigKeys lists misspelled/unknown keys in a wrapper config
// document (top level and per-tool), sorted for stable reporting.
func unknownConfigKeys(doc map[string]any) []string {
	var unknown []string
	for _, key := range unknownKeysIn(doc, MCPConfigFile{}) {
		unknown = append(unknown, key)
	}
	for i, raw := range AsSlice(doc["tools"]) {
		for _, key := range unknownKeysIn(AsMap(raw), ToolMapping{}) {
			unknown = append(unknown, fmt.Sprintf("tools[%d].%s", i, key))
		}
	}
	return unknown
}
