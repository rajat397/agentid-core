package agentid

import (
	"os"
	"time"
)

// BucketStamp is a customer-key head-stamp written to customer-owned storage.
// It is an alternative to a TSA: the trust root is the customer's key, not us.
type BucketStamp struct {
	HeadSeq   int    `json:"head_seq"`
	HeadHash  string `json:"head_hash"`
	GenTime   string `json:"gen_time"`
	SignerKid string `json:"signer_kid"`
	Alg       string `json:"alg"`
	Signature string `json:"signature"`
}

// Body is the exact signed payload (the signature is excluded).
func (s BucketStamp) Body() map[string]any {
	return map[string]any{
		"head_seq": s.HeadSeq, "head_hash": s.HeadHash,
		"gen_time": s.GenTime, "signer_kid": s.SignerKid, "alg": s.Alg,
	}
}

// LoadBucketStamp reads a stamp from a file.
func LoadBucketStamp(path string) (BucketStamp, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return BucketStamp{}, err
	}
	value, err := DecodeJSON(data)
	if err != nil {
		return BucketStamp{}, err
	}
	raw := AsMap(value)
	return BucketStamp{
		HeadSeq: intValue(raw["head_seq"]), HeadHash: stringField(raw, "head_hash"),
		GenTime: stringField(raw, "gen_time"), SignerKid: stringField(raw, "signer_kid"),
		Alg: stringField(raw, "alg"), Signature: stringField(raw, "signature"),
	}, nil
}

// VerifyBucketStamp checks signature and head binding with only the stamp and
// the published key material — no issuer service or network is involved.
func VerifyBucketStamp(stamp BucketStamp, publicKeys map[string]string,
	expectedHead string) []string {
	problems := []string{}
	if stamp.HeadHash != expectedHead {
		problems = append(problems, "bucket stamp names a different chain head")
	}
	if _, err := time.Parse(timeLayout, stamp.GenTime); err != nil {
		problems = append(problems, "bucket stamp has an invalid gen_time")
	}
	material, ok := publicKeys[stamp.SignerKid]
	if !ok {
		return append(problems, "bucket stamp signer key is not published")
	}
	if stamp.Signature == "" || !VerifySignature(stamp.Alg, material,
		stamp.Body(), stamp.Signature) {
		problems = append(problems, "bucket stamp signature invalid")
	}
	return problems
}

// BucketStampFromMap reconstructs a stamp from stored JSON.
func BucketStampFromMap(raw map[string]any) BucketStamp {
	return BucketStamp{
		HeadSeq: intValue(raw["head_seq"]), HeadHash: stringField(raw, "head_hash"),
		GenTime: stringField(raw, "gen_time"), SignerKid: stringField(raw, "signer_kid"),
		Alg: stringField(raw, "alg"), Signature: stringField(raw, "signature"),
	}
}
