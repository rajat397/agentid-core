package integration

import (
	"os"
	"strings"
	"testing"
)

func TestS2SchemaVersionLimitationsMatchTypes(t *testing.T) {
	types, err := os.ReadFile("../internal/agentid/types.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(types)
	if !strings.Contains(s, "if r.SchemaVersion >= 2") {
		t.Fatal("schema inclusion changed; reconcile LIMITATIONS")
	}
	for _, assignment := range []string{"SchemaVersion: 2", "SchemaVersion = 2", ".SchemaVersion = 2"} {
		if strings.Contains(s, assignment) {
			t.Fatalf("schema v2 producer %q; reconcile LIMITATIONS", assignment)
		}
	}
	limitations, err := os.ReadFile("../docs/LIMITATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(limitations)
	if strings.Contains(doc, "no `schema_version=2` anywhere") || strings.Contains(doc, "`schema_version` passthrough only") {
		t.Fatal("stale schema wording")
	}
}

func TestClaudeHookMalformedVsUnrecognizedDocumentation(t *testing.T) {
	data, err := os.ReadFile("../docs/LIMITATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "Claude hook allows unrecognized tools; malformed input blocked") {
		t.Fatal("hook wording missing")
	}
	if strings.Contains(s, "Claude hook allows unrecognized/malformed") {
		t.Fatal("hook contradiction")
	}
}

func TestS2HardBlockersRecordedInLimitations(t *testing.T) {
	data, err := os.ReadFile("../docs/LIMITATIONS.md")
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, need := range []string{
		"Full S2 hard blockers",
		"KMS/HSM", "production trust root", "external trusted TSA",
		"schema_version=2", "no atomic cross-system", "no exactly-once",
		"Claude hook allows unrecognized tools; malformed input blocked", "Python v1 test_anchor",
		"shadow trial", "revocation", "PQ",
		"approval", "downstream",
	} {
		if !strings.Contains(s, need) {
			t.Fatalf("LIMITATIONS missing hard blocker %q", need)
		}
	}
	for _, forbidden := range []string{
		"Claude hook allows unrecognized/malformed",
		"no `schema_version=2` anywhere",
		"`schema_version` passthrough only",
		"`id + id==Hash` v1",
		"`id + id==Hash v1`",
		"`id==Hash v1`",
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("LIMITATIONS contradiction %q", forbidden)
		}
	}
}
