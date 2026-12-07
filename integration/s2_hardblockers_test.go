package integration

import (
	"os"
	"strings"
	"testing"
)

func TestS2HardBlockersRecordedInLimitations(t *testing.T) {
	data, err := os.ReadFile("../docs/LIMITATIONS.md")
	if err != nil { t.Fatal(err) }
	s := string(data)
	for _, need := range []string{
		"Full S2 hard blockers",
		"KMS/HSM", "production trust root", "external trusted TSA",
		"schema_version=2", "no atomic cross-system", "no exactly-once",
		"Claude hook allows unrecognized/malformed", "Python v1 test_anchor",
		"shadow trial", "revocation", "PQ", "approval", "downstream",
	} {
		if !strings.Contains(s, need) { t.Fatalf("LIMITATIONS missing hard blocker %q", need) }
	}
}
