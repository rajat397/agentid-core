package agentid

import (
	"context"
	"crypto/x509"
	"errors"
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

func TestAnchorDedupesUnchangedHead(t *testing.T) {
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
	args := []string{"anchor", "--sink", sinkDir, "--signer", filepath.Join(keyDir, "signer.pem"), "--out", out}
	if _, _, code := runCLI(t, args...); code != 0 {
		t.Fatalf("first anchor exit %d", code)
	}
	stdout, _, code := runCLI(t, args...)
	if code != 0 {
		t.Fatalf("second anchor exit %d", code)
	}
	if !strings.Contains(stdout, "skipped") {
		t.Fatalf("second anchor at same head must skip, got: %s", stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; lines != 1 {
		t.Fatalf("anchor lines=%d want 1 after dedupe", lines)
	}
	// New receipt advances head → next anchor appends.
	sinkCall(t, wrapper)
	if _, _, code := runCLI(t, args...); code != 0 {
		t.Fatalf("third anchor exit %d", code)
	}
	data, _ = os.ReadFile(out)
	if lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1; lines != 2 {
		t.Fatalf("anchor lines=%d want 2 after head advance", lines)
	}
}

func TestAnchorLoopSurvivesTransientErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	var logs []string
	code := anchorLoop(ctx, 0, func() error {
		calls++
		if calls >= 3 {
			cancel()
		}
		return errors.New("transient sink failure")
	}, func(msg string) { logs = append(logs, msg) })
	if code != 0 {
		t.Fatalf("loop returned code %d, want 0 on cancel", code)
	}
	if calls < 3 {
		t.Fatalf("loop stopped after %d calls despite transient errors", calls)
	}
	if len(logs) == 0 {
		t.Fatal("loop did not log transient failures")
	}
}

func TestVerifyTimestampRespCMSInProcess(t *testing.T) {
	der, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "tsa-sectigo-resp.der"))
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "tsa-sectigo-root-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("root ca pem unusable")
	}
	const head = "601539add0fd7e1709e5bbbe0482047e58519f8e54131a28131e5ec8aea13cd4"
	if problems := VerifyTimestampRespCMS(der, roots, head); len(problems) > 0 {
		t.Fatalf("sectigo fixture does not verify in-process: %v", problems)
	}
	// Signature-only mode (no roots): still verifies signature + imprint.
	if problems := VerifyTimestampRespCMS(der, nil, head); len(problems) > 0 {
		t.Fatalf("signature-only verify failed: %v", problems)
	}
	// Wrong head binds nothing.
	if problems := VerifyTimestampRespCMS(der, roots, strings.Repeat("00", 32)); len(problems) == 0 {
		t.Fatal("wrong head verified")
	}
	// Tampered signature bytes (near DER tail).
	tampered := append([]byte{}, der...)
	tampered[len(tampered)-16] ^= 0xff
	if problems := VerifyTimestampRespCMS(tampered, roots, head); len(problems) == 0 {
		t.Fatal("tampered signature verified")
	}
	// Wrong roots: chain must fail.
	if problems := VerifyTimestampRespCMS(der, x509.NewCertPool(), head); len(problems) == 0 {
		t.Fatal("empty roots verified chain")
	}
}
