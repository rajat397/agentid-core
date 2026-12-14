package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/miekg/pkcs11"
)

func TestRawSignatureToDERRoundTrip(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("payload"))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	size := 32
	raw := make([]byte, size*2)
	r.FillBytes(raw[:size])
	s.FillBytes(raw[size:])
	der, err := rawSignatureToDER(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], der) {
		t.Fatal("converted DER signature does not verify")
	}
	if _, err := rawSignatureToDER([]byte{1, 2, 3}); err == nil {
		t.Fatal("odd-length raw signature accepted")
	}
}

func TestDecodeECPoint(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 65)
	raw[0] = 0x04
	key.X.FillBytes(raw[1:33])
	key.Y.FillBytes(raw[33:])
	wrapped, err := asn1.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"der-wrapped": wrapped, "raw": raw} {
		x, y, err := decodeECPoint(data)
		if err != nil || x.Cmp(key.X) != 0 || y.Cmp(key.Y) != 0 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, _, err := decodeECPoint([]byte{0x04, 1, 2}); err == nil {
		t.Fatal("short point accepted")
	}
	offCurve := make([]byte, 65)
	offCurve[0] = 0x04
	offCurve[1] = 1
	offCurve[33] = 1
	if _, _, err := decodeECPoint(offCurve); err == nil {
		t.Fatal("off-curve point accepted")
	}
}

// softHSM finds a SoftHSM module, or "" when unavailable.
func softHSM() string {
	if candidate := os.Getenv("AGENTID_SOFTHSM_MODULE"); candidate != "" {
		return candidate
	}
	for _, candidate := range []string{
		"/usr/lib/softhsm/libsofthsm2.so",
		"/usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so",
		"/usr/local/lib/softhsm/libsofthsm2.so",
	} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return ""
}

// TestSoftHSMSignAndPublicKey is the real token path: init a SoftHSM token,
// generate an EC P-256 key inside it, then sign and verify outside.
func TestSoftHSMSignAndPublicKey(t *testing.T) {
	module := softHSM()
	if module == "" {
		t.Skip("SoftHSM not installed (set AGENTID_SOFTHSM_MODULE or install softhsm2)")
	}
	if _, err := exec.LookPath("softhsm2-util"); err != nil {
		t.Skip("softhsm2-util not installed")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+filepath.Join(dir, "tokens")+"\nobjectstore.backend = file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tokens"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SOFTHSM2_CONF", conf)
	init := exec.Command("softhsm2-util", "--init-token", "--free", "--label", "agentid-test", "--pin", "1234", "--so-pin", "123456")
	if out, err := init.CombinedOutput(); err != nil {
		t.Fatalf("init token: %v: %s", err, out)
	}
	const pin = "1234"
	if _, _, _, err := openSession(module, "agentid-test", pin, "", ""); err == nil {
		t.Fatal("expected no keys before generation")
	}
	// Generate a P-256 key pair inside the token.
	seed := pkcs11.New(module)
	if err := seed.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer seed.Finalize()
	defer seed.Destroy()
	slots, err := seed.GetSlotList(true)
	if err != nil || len(slots) == 0 {
		t.Fatal("no slots")
	}
	var slot uint
	for _, candidate := range slots {
		if info, err := seed.GetTokenInfo(candidate); err == nil && info.Label == "agentid-test" {
			slot = candidate
		}
	}
	sess, err := seed.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		t.Fatal(err)
	}
	defer seed.CloseSession(sess)
	if err := seed.Login(sess, pkcs11.CKU_USER, pin); err != nil {
		t.Fatal(err)
	}
	defer seed.Logout(sess)
	ecParams := []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}
	pubTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_PARAMS, ecParams),
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "gate"),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte{0x01}),
	}
	privTemplate := []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, "gate"),
		pkcs11.NewAttribute(pkcs11.CKA_ID, []byte{0x01}),
		pkcs11.NewAttribute(pkcs11.CKA_SIGN, true),
	}
	if _, _, err := seed.GenerateKeyPair(sess, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_EC_KEY_PAIR_GEN, nil)}, pubTemplate, privTemplate); err != nil {
		t.Fatalf("generate key pair: %v", err)
	}
	// Sign through the real session path and verify with the printed key.
	ctx2, session2, object, err := openSession(module, "agentid-test", pin, "gate", "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx2.Logout(session2)
		ctx2.CloseSession(session2)
		ctx2.Finalize()
		ctx2.Destroy()
	}()
	pubPEM, err := publicKeyPEM(ctx2, session2, "gate", "")
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("canonical-payload")
	der, err := signDer(ctx2, session2, object, payload)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parsePublicPEM(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(parsed, digest[:], der) {
		t.Fatal("HSM signature does not verify against the HSM public key")
	}
}

func parsePublicPEM(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("not PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("not an EC key")
	}
	return ec, nil
}
