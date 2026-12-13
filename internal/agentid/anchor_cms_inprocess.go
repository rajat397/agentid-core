package agentid

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"hash"
	"math/big"
	"strings"
	"time"
)

// VerifyTimestampRespCMS verifies an RFC 3161 TimeStampResp in-process:
// status, TSTInfo message imprint vs expectedHead, messageDigest binding,
// CMS signature over signedAttrs, and (when roots != nil) the signer
// certificate chain to a pinned trust anchor. It replaces the external
// `openssl ts -verify` operation for this artifact class; it does not
// prove anything about head binding beyond the imprint.
//
// expectedHead may be "" to skip the imprint equality check (signature
// and structure still verified).
func VerifyTimestampRespCMS(der []byte, roots *x509.CertPool, expectedHead string) []string {
	var problems []string
	fail := func(format string, args ...any) {
		problems = append(problems, "cms: "+fmt.Sprintf(format, args...))
	}
	var resp asn1.RawValue
	rest, err := asn1.Unmarshal(der, &resp)
	if err != nil || len(rest) > 0 {
		return []string{"cms: response is not a single DER value"}
	}
	respChildren, err := derChildren(resp.Bytes)
	if err != nil || len(respChildren) < 2 {
		return []string{"cms: response structure invalid"}
	}
	// PKIStatusInfo: SEQUENCE { INTEGER status, ... }
	statusChildren, err := derChildren(respChildren[0].Bytes)
	if err != nil || len(statusChildren) == 0 {
		return []string{"cms: status structure invalid"}
	}
	var status int
	if _, err := asn1.Unmarshal(statusChildren[0].FullBytes, &status); err != nil || (status != 0 && status != 1) {
		return append(problems, fmt.Sprintf("cms: TSA status %d not granted", status))
	}
	// ContentInfo: SEQUENCE { OID, [0] EXPLICIT SignedData }
	tokenChildren, err := derChildren(respChildren[1].Bytes)
	if err != nil || len(tokenChildren) < 2 {
		return append(problems, "cms: token structure invalid")
	}
	var tokenOID asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(tokenChildren[0].FullBytes, &tokenOID); err != nil ||
		!tokenOID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}) {
		return append(problems, "cms: token is not signedData")
	}
	var signedData asn1.RawValue
	if _, err := asn1.Unmarshal(tokenChildren[1].Bytes, &signedData); err != nil {
		return append(problems, "cms: signedData unparsable")
	}
	sdChildren, err := derChildren(signedData.Bytes)
	if err != nil || len(sdChildren) < 4 {
		return append(problems, "cms: signedData structure invalid")
	}
	// EncapContentInfo at index 2.
	encapChildren, err := derChildren(sdChildren[2].Bytes)
	if err != nil || len(encapChildren) < 2 {
		return append(problems, "cms: encapContentInfo invalid")
	}
	var encapOID asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(encapChildren[0].FullBytes, &encapOID); err != nil ||
		!encapOID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}) {
		return append(problems, "cms: encap content is not TSTInfo")
	}
	var eContent []byte
	if _, err := asn1.Unmarshal(encapChildren[1].Bytes, &eContent); err != nil {
		return append(problems, "cms: eContent unparsable")
	}
	imprint, genTime, perr := parseTSTInfoHead(eContent)
	if perr != "" {
		return append(problems, perr)
	}
	if expectedHead != "" && !strings.EqualFold(imprint, expectedHead) {
		fail("message imprint %s != expected head %s", imprint, expectedHead)
	}
	// Certificates [0] IMPLICIT (optional) then SignerInfos SET (last child).
	var certRaws []asn1.RawValue
	signerInfosRaw := sdChildren[len(sdChildren)-1]
	for _, child := range sdChildren[3 : len(sdChildren)-1] {
		if child.Class == 2 && child.Tag == 0 {
			certRaws, _ = derChildren(child.Bytes)
		}
	}
	var certs []*x509.Certificate
	for _, raw := range certRaws {
		cert, err := x509.ParseCertificate(raw.FullBytes)
		if err == nil {
			certs = append(certs, cert)
		}
	}
	signers, err := derChildren(signerInfosRaw.Bytes)
	if err != nil || len(signers) == 0 {
		return append(problems, "cms: no signer infos")
	}
	leaf := verifySignerInfo(signers[0], eContent, certs, &problems)
	if leaf == nil {
		return problems
	}
	if roots != nil {
		intermediates := x509.NewCertPool()
		for _, c := range certs {
			if c != leaf {
				intermediates.AddCert(c)
			}
		}
		opts := x509.VerifyOptions{
			Roots: roots, Intermediates: intermediates,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
			CurrentTime: genTime,
		}
		if _, err := leaf.Verify(opts); err != nil {
			fail("signer chain does not verify to pinned roots: %v", err)
		}
	}
	return problems
}

// verifySignerInfo checks messageDigest binding and the CMS signature,
// returning the signer certificate (leaf) or nil on structural failure.
func verifySignerInfo(raw asn1.RawValue, eContent []byte, certs []*x509.Certificate, problems *[]string) *x509.Certificate {
	fail := func(format string, args ...any) {
		*problems = append(*problems, "cms: "+fmt.Sprintf(format, args...))
	}
	children, err := derChildren(raw.Bytes)
	if err != nil || len(children) < 5 {
		fail("signerInfo structure invalid")
		return nil
	}
	// Sid: SEQUENCE { issuer Name, serial INTEGER }
	sidChildren, err := derChildren(children[1].Bytes)
	if err != nil || len(sidChildren) < 2 {
		fail("signerInfo sid invalid")
		return nil
	}
	issuerRaw := sidChildren[0]
	var serial *big.Int
	if _, err := asn1.Unmarshal(sidChildren[1].FullBytes, &serial); err != nil {
		fail("signerInfo serial invalid")
		return nil
	}
	var leaf *x509.Certificate
	for _, c := range certs {
		if c.SerialNumber.Cmp(serial) == 0 && bytes.Equal(c.RawIssuer, issuerRaw.FullBytes) {
			leaf = c
			break
		}
	}
	if leaf == nil {
		fail("signer certificate not found in token")
		return nil
	}
	// Digest algorithm OID at children[2].
	digestOID, _ := algorithmOID(children[2])
	hashID, hashFn := digestAlgorithm(digestOID)
	if hashFn == nil {
		fail("unsupported digest algorithm %v", digestOID)
		return nil
	}
	// SignedAttrs [0] is children[3] for CMS (context-specific constructed).
	attrsChild := children[3]
	attrs, err := derChildren(attrsChild.Bytes)
	if err != nil {
		fail("signedAttrs invalid")
		return nil
	}
	var messageDigest []byte
	for _, attr := range attrs {
		parts, err := derChildren(attr.Bytes)
		if err != nil || len(parts) < 2 {
			continue
		}
		var oid asn1.ObjectIdentifier
		if _, err := asn1.Unmarshal(parts[0].FullBytes, &oid); err == nil &&
			oid.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}) {
			values, _ := derChildren(parts[1].Bytes)
			if len(values) > 0 {
				messageDigest = values[0].Bytes
			}
		}
	}
	contentHash := hashFn()
	contentHash.Write(eContent)
	if messageDigest == nil || !bytes.Equal(messageDigest, contentHash.Sum(nil)) {
		fail("messageDigest does not match eContent")
		return nil
	}
	// Signature input: DER SET OF encoding of SignedAttributes content.
	attrsDER := append([]byte{0x31}, cmsDERLength(len(attrsChild.Bytes))...)
	attrsDER = append(attrsDER, attrsChild.Bytes...)
	sigHash := hashFn()
	sigHash.Write(attrsDER)
	digest := sigHash.Sum(nil)
	sigBytes := children[5].Bytes
	sigAlgOID, _ := algorithmOID(children[4])
	switch pub := leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pub, digest, sigBytes) {
			fail("ECDSA signature invalid")
			return nil
		}
	case *rsa.PublicKey:
		if err := rsa.VerifyPKCS1v15(pub, hashID, digest, sigBytes); err != nil {
			fail("RSA signature invalid: %v", err)
			return nil
		}
	default:
		fail("unsupported signer key type %T", leaf.PublicKey)
		return nil
	}
	_ = sigAlgOID
	return leaf
}

func derChildren(content []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(content) > 0 {
		var v asn1.RawValue
		rest, err := asn1.Unmarshal(content, &v)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		content = rest
	}
	return out, nil
}

func cmsDERLength(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp [4]byte
	i := 4
	for n > 0 {
		i--
		tmp[i] = byte(n)
		n >>= 8
	}
	length := []byte{0x80 | byte(4-i)}
	return append(length, tmp[i:]...)
}

func algorithmOID(raw asn1.RawValue) (asn1.ObjectIdentifier, error) {
	children, err := derChildren(raw.Bytes)
	if err != nil || len(children) == 0 {
		return nil, fmt.Errorf("algorithm identifier invalid")
	}
	var oid asn1.ObjectIdentifier
	_, err = asn1.Unmarshal(children[0].FullBytes, &oid)
	return oid, err
}

func digestAlgorithm(oid asn1.ObjectIdentifier) (crypto.Hash, func() hash.Hash) {
	switch {
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}):
		return crypto.SHA256, sha256.New
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}):
		return crypto.SHA384, sha512.New384
	case oid.Equal(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}):
		return crypto.SHA512, sha512.New
	default:
		return 0, nil
	}
}

// parseTSTInfoHead extracts (messageImprint hex, genTime) from TSTInfo DER.
func parseTSTInfoHead(der []byte) (string, time.Time, string) {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		return "", time.Time{}, "cms: TSTInfo unparsable"
	}
	children, err := derChildren(seq.Bytes)
	if err != nil || len(children) < 5 {
		return "", time.Time{}, "cms: TSTInfo structure invalid"
	}
	// children: version, policy, messageImprint{alg, hashedMessage}, serial, genTime
	imprintChildren, err := derChildren(children[2].Bytes)
	if err != nil || len(imprintChildren) < 2 {
		return "", time.Time{}, "cms: messageImprint invalid"
	}
	var genTime time.Time
	if _, err := asn1.Unmarshal(children[4].FullBytes, &genTime); err != nil {
		return "", time.Time{}, "cms: genTime invalid"
	}
	return hex.EncodeToString(imprintChildren[1].Bytes), genTime, ""
}
