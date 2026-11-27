package agentid

import (
	"strings"
	"testing"
)

func TestPseudonymousIDDoesNotLeakRawIdentifier(t *testing.T) {
	raw := "alice@example.com"
	got := PseudonymousID(raw)
	if strings.Contains(got, raw) || !strings.HasPrefix(got, "subj_") {
		t.Fatalf("unexpected pseudonym: %s", got)
	}
	if got != PseudonymousID(raw) {
		t.Fatal("pseudonym is not stable")
	}
}
