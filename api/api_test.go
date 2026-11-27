package api

import (
	"testing"
	"time"
)

func TestVerificationWrappers(t *testing.T) {
	if _, err := ChainHead(&Ledger{}); err == nil {
		t.Fatal("empty ledger should not have a chain head")
	}
	if _, err := BuildTimestampReq("bad"); err == nil {
		t.Fatal("invalid digest should not build a timestamp request")
	}
	if _, err := ParseTimestampResp(nil); err == nil {
		t.Fatal("empty response should not parse")
	}
	if _, err := LoadAnchors("/does/not/exist"); err == nil {
		t.Fatal("missing anchor file should fail")
	}
	if TimestampNow() == "" {
		t.Fatal("timestamp helper returned empty value")
	}
	if DefaultTSA == "" || StatusRevoked != 0x01 || len(ZeroHash) != 64 {
		t.Fatal("shared verification constants missing")
	}
	if FormatTimestamp(time.Unix(0, 0).UTC()) == "" {
		t.Fatal("timestamp formatter returned empty value")
	}
	if PseudonymousID("alice@example.com") == "" {
		t.Fatal("pseudonym helper returned empty value")
	}
	_ = VerifyArchive("/does/not/exist", &Receipt{})
}
