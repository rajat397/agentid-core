package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMandateAtOrAboveFloor(t *testing.T) {
	cases := []struct {
		name         string
		version      int
		digest       string
		floorVersion int
		floorDigest  string
		want         bool
	}{
		{"above version", 3, "b", 2, "a", true},
		{"same version same digest", 2, "a", 2, "a", true},
		{"same version other digest", 2, "b", 2, "a", false},
		{"below version", 1, "a", 2, "a", false},
		{"no floor", 1, "a", 0, "", true},
	}
	for _, c := range cases {
		if got := mandateAtOrAboveFloor(c.version, c.digest, c.floorVersion, c.floorDigest); got != c.want {
			t.Errorf("%s: mandateAtOrAboveFloor = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLoadMCPWrapperRejectsBelowFloor(t *testing.T) {
	mandatePath, toolsPath := compileFixtures(t, "http://127.0.0.1:19998/")
	out := t.TempDir()
	if _, errOut, code := runCLI(t, "compile", "--mandate", mandatePath, "--tools", toolsPath, "--out", out); code != 0 {
		t.Fatalf("compile exit %d stderr=%s", code, errOut)
	}
	path := filepath.Join(out, "mcp.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	version := cfg["mandate_version"]
	cfg["mandate_floor_version"] = version
	cfg["mandate_floor_digest"] = cfg["mandate_digest"]
	write := func() {
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if _, err := LoadMCPWrapper(path); err != nil {
		t.Fatalf("floor equal to the mandate rejected: %v", err)
	}
	cfg["mandate_floor_digest"] = "deadbeef"
	write()
	if _, err := LoadMCPWrapper(path); err == nil {
		t.Fatal("floor digest mismatch accepted, want refusal")
	}
}
