package agentid

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBucketStampVerifiesOfflineFromFixture(t *testing.T) {
	dir := filepath.Join("..", "..", "tests", "fixtures")
	stampData, err := os.ReadFile(filepath.Join(dir, "bucket-stamp.json"))
	if err != nil {
		t.Fatal(err)
	}
	publicPEM, err := os.ReadFile(filepath.Join(dir, "bucket-signer-public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeJSON(stampData)
	if err != nil {
		t.Fatal(err)
	}
	stamp := BucketStampFromMap(AsMap(value))
	keys := map[string]string{stamp.SignerKid: string(publicPEM)}

	if problems := VerifyBucketStamp(stamp, keys, stamp.HeadHash); len(problems) > 0 {
		t.Fatalf("fixture stamp did not verify: %v", problems)
	}
	tampered := stamp
	tampered.HeadHash = strings.Repeat("cd", 32)
	if problems := VerifyBucketStamp(tampered, keys, stamp.HeadHash); len(problems) == 0 {
		t.Fatal("tampered head hash verified")
	}
}
