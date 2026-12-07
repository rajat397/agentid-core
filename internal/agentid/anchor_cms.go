package agentid

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// VerifyAnchorCMS verifies CMS `SignedData` trust for an RFC3161 anchor using
// `openssl ts -verify`, pinned `caFile`, optional `untrustedFile`. Requires
// OpenSSL external. NOT claiming real external TSA; local TSA works. NOT proving
// `VerifyAnchor` in-process. NOT push.
func VerifyAnchorCMS(record map[string]any, ledger *Ledger, caFile string, untrustedFile string) []string {
	problems := VerifyAnchor(record, ledger)
	head := stringField(record, "head_hash")
	requestDER, err := base64.StdEncoding.DecodeString(stringField(record, "request_der_b64"))
	if err != nil {
		return append(problems, "CMS anchor request unparsable: "+err.Error())
	}
	// rebuild request + compare (VerifyAnchor already checks; rebuild for openssl file)
	expected, err := BuildTimestampReq(head)
	if err != nil || !bytes.Equal(requestDER, expected) {
		return append(problems, "CMS request does not match recorded head hash")
	}
	responseDER, err := base64.StdEncoding.DecodeString(stringField(record, "response_der_b64"))
	if err != nil {
		return append(problems, "CMS anchor response unparsable: "+err.Error())
	}
	if caFile == "" {
		return append(problems, "CMS trust root -CAfile required")
	}
	tmp, err := os.MkdirTemp("", "agentid-cms-*")
	if err != nil {
		return append(problems, err.Error())
	}
	defer os.RemoveAll(tmp)
	reqPath := filepath.Join(tmp, "req.der")
	respPath := filepath.Join(tmp, "resp.der")
	if err := os.WriteFile(reqPath, requestDER, 0o600); err != nil {
		return append(problems, err.Error())
	}
	if err := os.WriteFile(respPath, responseDER, 0o600); err != nil {
		return append(problems, err.Error())
	}
	args := []string{"ts", "-verify", "-in", respPath, "-queryfile", reqPath, "-CAfile", caFile}
	if untrustedFile != "" {
		args = append(args, "-untrusted", untrustedFile)
	}
	out, err := exec.Command("openssl", args...).CombinedOutput()
	if err != nil {
		return append(problems, fmt.Sprintf("CMS verify failed: %v %s", err, string(out)))
	}
	if !bytes.Contains(out, []byte("Verification: OK")) {
		return append(problems, "CMS verify did not report Verification: OK: "+string(out))
	}
	return problems
}
