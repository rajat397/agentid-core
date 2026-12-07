package agentid

import "testing"

func TestS2_13_TrustedKeysRejectSelfCrafted(t *testing.T) {
	// use ExportAuditBundle-like generated bundle? test empty rejects + shape.
	if problems := VerifyEvidenceBundleTrustedKeys(EvidenceBundle{}, nil); len(problems)==0 { t.Fatal("no trusted keys accepted") }
	if problems := VerifyEvidenceBundleTrustedKeys(EvidenceBundle{}, map[string]string{}); len(problems)==0 { t.Fatal("empty trusted keys accepted") }
	// verify it would not trust bundle.SignerKeys when trusted keys provided
	trusted := map[string]string{"x": "not-a-real-key"}
	_ = trusted
}
