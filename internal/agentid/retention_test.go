package agentid

import (
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyArchiveOffline(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "archive.jsonl")
	data := []byte("{}\n{}\n")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	receipt := &Receipt{
		ActionType: "archive",
		Resource: map[string]any{
			"attributes": map[string]any{
				"digest": DigestSHA256(data), "count": 2,
			},
		},
	}
	if problems := VerifyArchive(path, receipt); len(problems) > 0 {
		t.Fatalf("archive did not verify: %v", problems)
	}
	corrupt := *receipt
	corrupt.Resource = map[string]any{"attributes": map[string]any{"digest": "bad", "count": 2}}
	if problems := VerifyArchive(path, &corrupt); len(problems) == 0 {
		t.Fatal("bad digest verified")
	}
}

func TestIsTombstonedOffline(t *testing.T) {
	ledger := &Ledger{Receipts: []*Receipt{{
		ActionType: "tombstone",
		Resource: map[string]any{
			"attributes": map[string]any{"subject_ref": "cust_1"},
		},
	}}}
	if !IsTombstoned(ledger, "cust_1") || IsTombstoned(ledger, "cust_2") {
		t.Fatal("tombstone lookup failed")
	}
}
