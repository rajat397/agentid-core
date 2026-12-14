// Command agentid-pkcs11-sign signs with an ECDSA P-256 key held in a
// PKCS#11 token (HSM) and speaks the core's signer_command contract:
// canonical payload on stdin, base64url DER signature on stdout.
// --print-public-key emits the pinned public key PEM instead, for
// signer_command_public. The PIN is read from an environment variable,
// never from argv, and the session is closed/logged out per invocation.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"

	"github.com/miekg/pkcs11"
)

func main() {
	module := flag.String("module", "", "PKCS#11 module path (required)")
	token := flag.String("token", "", "token label (default: first token)")
	pinEnv := flag.String("pin-env", "PKCS11_PIN", "env var holding the user PIN")
	keyLabel := flag.String("key-label", "", "key CKA_LABEL")
	keyIDHex := flag.String("key-id", "", "key CKA_ID hex")
	printPublic := flag.Bool("print-public-key", false, "print the key public key PEM and exit")
	flag.Parse()
	if *module == "" {
		fail(errors.New("--module is required"))
	}
	if *keyLabel == "" && *keyIDHex == "" {
		fail(errors.New("--key-label or --key-id is required"))
	}
	pin := os.Getenv(*pinEnv)
	if pin == "" {
		fail(fmt.Errorf("PIN env %s is not set", *pinEnv))
	}
	ctx, session, object, err := openSession(*module, *token, pin, *keyLabel, *keyIDHex)
	if err != nil {
		fail(err)
	}
	defer func() {
		_ = ctx.Logout(session)
		_ = ctx.CloseSession(session)
		_ = ctx.Finalize()
		ctx.Destroy()
	}()
	if *printPublic {
		publicPEM, err := publicKeyPEM(ctx, session, *keyLabel, *keyIDHex)
		if err != nil {
			fail(err)
		}
		fmt.Print(publicPEM)
		return
	}
	const maxPayload = 8 << 20
	payload, err := io.ReadAll(io.LimitReader(os.Stdin, maxPayload+1))
	if err != nil {
		fail(err)
	}
	if len(payload) > maxPayload {
		fail(errors.New("stdin payload exceeds 8 MiB (refusing to sign a truncated payload)"))
	}
	signature, err := signDer(ctx, session, object, payload)
	if err != nil {
		fail(err)
	}
	fmt.Print(base64.RawURLEncoding.EncodeToString(signature))
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "agentid-pkcs11-sign: "+err.Error())
	os.Exit(1)
}

// openSession initializes the module, selects the token (by label or the
// first present token), logs in, and finds exactly one private key.
func openSession(module, tokenLabel, pin, keyLabel, keyIDHex string) (*pkcs11.Ctx, pkcs11.SessionHandle, pkcs11.ObjectHandle, error) {
	ctx := pkcs11.New(module)
	if ctx == nil {
		return nil, 0, 0, fmt.Errorf("cannot load PKCS#11 module %q", module)
	}
	if err := ctx.Initialize(); err != nil && err != pkcs11.Error(pkcs11.CKR_CRYPTOKI_ALREADY_INITIALIZED) {
		ctx.Destroy()
		return nil, 0, 0, fmt.Errorf("initialize: %w", err)
	}
	slots, err := ctx.GetSlotList(true)
	if err != nil || len(slots) == 0 {
		ctx.Finalize()
		ctx.Destroy()
		return nil, 0, 0, errors.New("no tokens present")
	}
	slot := slots[0]
	if tokenLabel != "" {
		found := false
		for _, candidate := range slots {
			info, infoErr := ctx.GetTokenInfo(candidate)
			if infoErr == nil && info.Label == tokenLabel {
				slot, found = candidate, true
				break
			}
		}
		if !found {
			ctx.Finalize()
			ctx.Destroy()
			return nil, 0, 0, fmt.Errorf("no token labeled %q", tokenLabel)
		}
	}
	session, err := ctx.OpenSession(slot, pkcs11.CKF_SERIAL_SESSION|pkcs11.CKF_RW_SESSION)
	if err != nil {
		ctx.Finalize()
		ctx.Destroy()
		return nil, 0, 0, fmt.Errorf("open session: %w", err)
	}
	// SoftHSM and some HSMs keep login state per token, so a second session
	// (or a prior test session) may already be logged in: that is fine.
	if err := ctx.Login(session, pkcs11.CKU_USER, pin); err != nil && err != pkcs11.Error(pkcs11.CKR_USER_ALREADY_LOGGED_IN) {
		ctx.CloseSession(session)
		ctx.Finalize()
		ctx.Destroy()
		return nil, 0, 0, fmt.Errorf("login: %w", err)
	}
	cleanup := func() {
		_ = ctx.Logout(session)
		_ = ctx.CloseSession(session)
		_ = ctx.Finalize()
		ctx.Destroy()
	}
	object, err := findKey(ctx, session, pkcs11.CKO_PRIVATE_KEY, keyLabel, keyIDHex)
	if err != nil {
		cleanup()
		return nil, 0, 0, err
	}
	return ctx, session, object, nil
}

// findKey locates exactly one object of the given class by label/id.
func findKey(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, class uint, keyLabel, keyIDHex string) (pkcs11.ObjectHandle, error) {
	template := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_CLASS, class)}
	if keyLabel != "" {
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_LABEL, keyLabel))
	}
	if keyIDHex != "" {
		keyID, err := hex.DecodeString(keyIDHex)
		if err != nil {
			return 0, fmt.Errorf("--key-id is not hex: %w", err)
		}
		template = append(template, pkcs11.NewAttribute(pkcs11.CKA_ID, keyID))
	}
	if err := ctx.FindObjectsInit(session, template); err != nil {
		return 0, fmt.Errorf("find keys: %w", err)
	}
	objects, _, findErr := ctx.FindObjects(session, 2)
	_ = ctx.FindObjectsFinal(session)
	if findErr != nil {
		return 0, fmt.Errorf("find keys: %w", findErr)
	}
	if len(objects) != 1 {
		return 0, fmt.Errorf("expected exactly one key object, found %d", len(objects))
	}
	return objects[0], nil
}

// publicKeyPEM reads CKA_EC_POINT from the matching public key object and
// returns the PKIX PEM.
func publicKeyPEM(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, keyLabel, keyIDHex string) (string, error) {
	publicObject, err := findKey(ctx, session, pkcs11.CKO_PUBLIC_KEY, keyLabel, keyIDHex)
	if err != nil {
		return "", err
	}
	attrs, err := ctx.GetAttributeValue(session, publicObject, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_EC_POINT, nil),
	})
	if err != nil {
		return "", fmt.Errorf("read EC point: %w", err)
	}
	if len(attrs) != 1 {
		return "", errors.New("read EC point: unexpected attribute response")
	}
	x, y, err := decodeECPoint(attrs[0].Value)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y})
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// decodeECPoint accepts either the DER OCTET STRING-wrapped or the raw
// uncompressed P-256 point.
func decodeECPoint(data []byte) (*big.Int, *big.Int, error) {
	point := data
	if !(len(data) == 65 && data[0] == 0x04) {
		var inner []byte
		if _, err := asn1.Unmarshal(data, &inner); err != nil {
			return nil, nil, fmt.Errorf("EC point is not DER OCTET STRING: %w", err)
		}
		point = inner
	}
	if len(point) != 65 || point[0] != 0x04 {
		return nil, nil, fmt.Errorf("EC point must be an uncompressed P-256 point (got %d bytes)", len(point))
	}
	x := new(big.Int).SetBytes(point[1:33])
	y := new(big.Int).SetBytes(point[33:65])
	if !elliptic.P256().IsOnCurve(x, y) {
		return nil, nil, errors.New("EC point is not on P-256")
	}
	return x, y, nil
}

// signDer hashes the payload (SHA-256), signs the digest in the token, and
// converts the raw r||s output to ASN.1 DER (what ES256 verification wants).
func signDer(ctx *pkcs11.Ctx, session pkcs11.SessionHandle, object pkcs11.ObjectHandle, payload []byte) ([]byte, error) {
	digest := sha256.Sum256(payload)
	if err := ctx.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(pkcs11.CKM_ECDSA, nil)}, object); err != nil {
		return nil, fmt.Errorf("sign init: %w", err)
	}
	raw, err := ctx.Sign(session, digest[:])
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if len(raw) != 2*32 {
		return nil, fmt.Errorf("raw signature length %d, want 64 for P-256", len(raw))
	}
	return rawSignatureToDER(raw)
}

// rawSignatureToDER converts r||s (equal halves) into ASN.1 DER.
func rawSignatureToDER(raw []byte) ([]byte, error) {
	if len(raw) == 0 || len(raw)%2 != 0 {
		return nil, fmt.Errorf("raw signature has odd length %d", len(raw))
	}
	half := len(raw) / 2
	return asn1.Marshal(struct {
		R, S *big.Int
	}{
		R: new(big.Int).SetBytes(raw[:half]),
		S: new(big.Int).SetBytes(raw[half:]),
	})
}
