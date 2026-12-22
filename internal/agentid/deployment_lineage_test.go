package agentid

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestCompileRecordsDeploymentLineage: the deployed mcp.json carries the
// projection lineage (mandate version, digest and provenance index) that the
// signed bundle was compiled from (P1-R09).
func TestCompileRecordsDeploymentLineage(t *testing.T) {
	dir := compileBundleDir(t)
	cfg := readJSONDoc(t, filepath.Join(dir, "mcp.json"))
	bundle := readJSONDoc(t, filepath.Join(dir, "bundle.json"))
	if intValue(cfg["mandate_version"]) != intValue(bundle["mandate_version"]) {
		t.Fatalf("mcp.json mandate_version = %v, bundle = %v", cfg["mandate_version"], bundle["mandate_version"])
	}
	if stringField(cfg, "mandate_digest") != stringField(bundle, "mandate_sha256") {
		t.Fatalf("mcp.json mandate_digest = %q, bundle mandate_sha256 = %q", stringField(cfg, "mandate_digest"), stringField(bundle, "mandate_sha256"))
	}
	rawIndex := AsMap(cfg["provenance_index"])
	if len(rawIndex) == 0 {
		t.Fatal("mcp.json records no provenance_index; the deployed gate has no lineage to consume")
	}
	index := ProvenanceIndex{}
	for key, value := range rawIndex {
		index[key] = stringValue(value)
	}
	signed := AsMap(bundle["provenance_index"])
	if !equalProvenanceValues(index, signed) {
		t.Fatalf("mcp.json provenance_index = %v, signed bundle = %v", index, signed)
	}
}

// TestLoadRefusesMissingOrStaleDeploymentLineage wires P1-R09 into the gate: a
// deployment naming a signed bundle must record the lineage, and that lineage
// must be the signed one - a projection that lost or drifted from its mandate
// refuses to serve.
func TestLoadRefusesMissingOrStaleDeploymentLineage(t *testing.T) {
	cases := []struct {
		name  string
		patch func(map[string]any)
		want  string
	}{
		{"missing provenance index", func(cfg map[string]any) { delete(cfg, "provenance_index") }, "lineage"},
		{"missing mandate digest", func(cfg map[string]any) { delete(cfg, "mandate_digest") }, "lineage"},
		{"missing mandate version", func(cfg map[string]any) { delete(cfg, "mandate_version") }, "lineage"},
		{"stale mandate version", func(cfg map[string]any) {
			cfg["mandate_version"] = intValue(cfg["mandate_version"]) + 1
		}, "stale"},
		{"stale provenance index", func(cfg map[string]any) {
			for key := range AsMap(cfg["provenance_index"]) {
				AsMap(cfg["provenance_index"])[key] = "/purpose"
				break
			}
		}, "provenance_index"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := compileBundleDir(t)
			configPath := filepath.Join(dir, "mcp.json")
			cfg := readJSONDoc(t, configPath)
			c.patch(cfg)
			writeJSONDoc(t, configPath, cfg)
			_, err := LoadMCPWrapper(configPath)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("load error = %v, want an error containing %q", err, c.want)
			}
		})
	}
}

// TestCheckLineagePresent is the presence rule as a table.
func TestCheckLineagePresent(t *testing.T) {
	index := ProvenanceIndex{"delegations.jsonl#/0/constraints/permissions": "/allow/permissions"}
	cases := []struct {
		name    string
		version int
		digest  string
		index   ProvenanceIndex
		wantErr bool
	}{
		{"complete", 1, "md_a", index, false},
		{"missing version", 0, "md_a", index, true},
		{"missing digest", 1, "", index, true},
		{"missing index", 1, "md_a", nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkLineagePresent(c.version, c.digest, c.index)
			if (err != nil) != c.wantErr {
				t.Fatalf("checkLineagePresent(%d, %q, %v) = %v, wantErr %v", c.version, c.digest, c.index, err, c.wantErr)
			}
		})
	}
}

// TestCheckLineageAgainstBundle is the staleness and floor rule as a table:
// the deployed lineage must equal the signed one, and the signed mandate (not
// the unsigned copy) must satisfy the configured floor.
func TestCheckLineageAgainstBundle(t *testing.T) {
	index := ProvenanceIndex{"delegations.jsonl#/0/constraints/permissions": "/allow/permissions"}
	policy := BundlePolicy{
		MandateDigest:   "md_a",
		MandateVersion:  2,
		ProvenanceIndex: map[string]any{"delegations.jsonl#/0/constraints/permissions": "/allow/permissions"},
	}
	cases := []struct {
		name       string
		version    int
		digest     string
		index      ProvenanceIndex
		floorV     int
		floorD     string
		wantSubstr string
	}{
		{"matching, no floor", 2, "md_a", index, 0, "", ""},
		{"matching at floor", 2, "md_a", index, 2, "md_a", ""},
		{"above floor version", 2, "md_a", index, 1, "md_old", ""},
		{"below floor version", 2, "md_a", index, 3, "md_b", "MD-E005"},
		{"same version other floor digest", 2, "md_a", index, 2, "md_b", "MD-E005"},
		{"stale mandate digest", 2, "md_b", index, 0, "", "stale"},
		{"stale mandate version", 1, "md_a", index, 0, "", "stale"},
		{"stale provenance index", 2, "md_a", ProvenanceIndex{"x": "y"}, 0, "", "provenance_index"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkLineageAgainstBundle(c.version, c.digest, c.index, c.floorV, c.floorD, policy)
			if c.wantSubstr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantSubstr) {
				t.Fatalf("error = %v, want one containing %q", err, c.wantSubstr)
			}
		})
	}
}
