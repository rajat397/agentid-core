package agentid

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnchorCLIVerifiesAgainstSinkHead(t *testing.T) {
	downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":true}`))
	}))
	defer downstream.Close()
	sinkDir := t.TempDir()
	wrapper := sinkTestWrapper(t, downstream.URL, sinkDir)
	sinkCall(t, wrapper)

	keyDir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", keyDir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	out := filepath.Join(t.TempDir(), "anchors.jsonl")
	stdout, errOut, code := runCLI(t, "anchor", "--sink", sinkDir, "--signer", filepath.Join(keyDir, "signer.pem"), "--out", out)
	if code != 0 {
		t.Fatalf("anchor exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	stamp, err := LoadBucketStamp(out)
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := LoadLedgerFromSinkDir(sinkDir)
	if err != nil {
		t.Fatal(err)
	}
	head, err := ledger.Receipts[len(ledger.Receipts)-1].Hash()
	if err != nil {
		t.Fatal(err)
	}
	if stamp.HeadHash != head {
		t.Fatalf("stamp head %s != chain head %s", stamp.HeadHash, head)
	}
	pub, err := os.ReadFile(filepath.Join(keyDir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if problems := VerifyBucketStamp(stamp, map[string]string{stamp.SignerKid: string(pub)}, head); len(problems) > 0 {
		t.Fatalf("anchor stamp does not verify: %v", problems)
	}
	if !strings.Contains(stdout, "anchored") {
		t.Fatalf("anchor stdout missing summary: %s", stdout)
	}
}

func TestAnchorRejectsEmptySink(t *testing.T) {
	keyDir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", keyDir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	emptySink := t.TempDir()
	if _, _, code := runCLI(t, "anchor", "--sink", emptySink, "--signer", filepath.Join(keyDir, "signer.pem"), "--out", filepath.Join(t.TempDir(), "a.jsonl")); code == 0 {
		t.Fatal("anchor accepted sink without receipts.jsonl")
	}
}
