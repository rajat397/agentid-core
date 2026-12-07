package agentid

import (
	"os/exec"
	"testing"
)

func TestVerifyAnchorCMSLocalOpenSSL(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil { t.Skip("openssl unavailable") }
	ledger := fixtureLedger(t)
	anchors, err := LoadAnchors("/tmp/opencode/cms/anchor-cms.json")
	if err != nil { t.Skipf("no local CMS fixture: %v", err) }
	if len(anchors) == 0 { t.Skip("empty") }
	problems := VerifyAnchorCMS(anchors[0], ledger, "/tmp/opencode/cms/ca.crt", "/tmp/opencode/cms/tsa.crt")
	if len(problems) != 0 { t.Fatalf("CMS verify failed: %v", problems) }
}
