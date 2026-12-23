package agentid

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// KMS-backed signers (design §9 Keys/rotation): the gate's signing key
// never lives in this process. Both adapters implement the existing
// ExternalSigner seam over plain stdlib HTTPS (no cloud SDKs); the public
// key is fetched at construction so verification material is pinned.
// HSM custody uses the same seam with a PKCS#11-backed signFn.

func kmsHTTPClient() *http.Client { return &http.Client{Timeout: 10 * time.Second} }

func kmsKID(publicPEM string) string { return "kms_" + KeyFingerprint([]byte(publicPEM)) }

// NewAWSKMSSigner builds a Signer backed by AWS KMS (GetPublicKey + Sign,
// ECDSA_SHA_256, RAW message). Credentials/region come from the AWS env
// vars; endpoint overrides for tests and VPC endpoints.
func NewAWSKMSSigner(keyID, endpoint, region string) (Signer, error) {
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("aws kms: AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY not set")
	}
	if keyID == "" {
		return nil, errors.New("aws kms: key id is required")
	}
	if region == "" {
		region = os.Getenv("AWS_REGION")
		if region == "" {
			region = os.Getenv("AWS_DEFAULT_REGION")
		}
		if region == "" {
			region = "us-east-1"
		}
	}
	endpoint = strings.TrimSuffix(endpoint, "/")
	if endpoint == "" {
		endpoint = "https://kms." + region + ".amazonaws.com"
	}
	call := func(target string, payload map[string]any) (map[string]any, error) {
		body, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequest(http.MethodPost, endpoint+"/", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", target)
		now := dateTimeNow()
		amzDate := now.Format("20060102T150405Z")
		req.Header.Set("X-Amz-Date", amzDate)
		if token := os.Getenv("AWS_SESSION_TOKEN"); token != "" {
			req.Header.Set("X-Amz-Security-Token", token)
		}
		sum := sha256.Sum256(body)
		signSigV4Request(req, "kms", accessKey, secretKey, region, now.Format("20060102"), amzDate, hex.EncodeToString(sum[:]))
		resp, err := kmsHTTPClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("aws kms %s: %w", target, err)
		}
		defer resp.Body.Close()
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("aws kms %s: HTTP %d: %s", target, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		var out map[string]any
		if err := DecodeJSONInto(respBody, &out); err != nil {
			return nil, fmt.Errorf("aws kms %s: invalid response: %w", target, err)
		}
		return out, nil
	}
	pubResp, err := call("TrentService.GetPublicKey", map[string]any{"KeyId": keyID})
	if err != nil {
		return nil, err
	}
	derB64 := stringField(pubResp, "PublicKey")
	der, err := base64.StdEncoding.DecodeString(derB64)
	if err != nil || len(der) == 0 {
		return nil, errors.New("aws kms: GetPublicKey returned no public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("aws kms: public key: %w", err)
	}
	if ec, ok := parsed.(*ecdsa.PublicKey); !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("aws kms: public key must be ECDSA P-256 (ExternalSigner labels ES256)")
	}
	spki, err := x509.MarshalPKIXPublicKey(parsed)
	if err != nil {
		return nil, err
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))
	signFn := func(data []byte) ([]byte, error) {
		signResp, err := call("TrentService.Sign", map[string]any{
			"KeyId":            keyID,
			"Message":          base64.StdEncoding.EncodeToString(data),
			"MessageType":      "RAW",
			"SigningAlgorithm": "ECDSA_SHA_256",
		})
		if err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(stringField(signResp, "Signature"))
		if err != nil || len(sig) == 0 {
			return nil, errors.New("aws kms: Sign returned no signature")
		}
		return sig, nil
	}
	return NewExternalSigner(kmsKID(pubPEM), pubPEM, signFn), nil
}

// NewGCPKMSSigner builds a Signer backed by Google Cloud KMS
// (publicKey + asymmetricSign over a SHA-256 digest). The OAuth access
// token comes from GOOGLE_ACCESS_TOKEN at call time.
func NewGCPKMSSigner(keyVersion, endpoint string) (Signer, error) {
	if os.Getenv("GOOGLE_ACCESS_TOKEN") == "" {
		return nil, errors.New("gcp kms: GOOGLE_ACCESS_TOKEN is not set")
	}
	if keyVersion == "" {
		return nil, errors.New("gcp kms: key version path is required")
	}
	endpoint = strings.TrimSuffix(endpoint, "/")
	if endpoint == "" {
		endpoint = "https://cloudkms.googleapis.com"
	}
	call := func(method, path string, payload map[string]any) (map[string]any, error) {
		var body io.Reader
		if payload != nil {
			data, err := json.Marshal(payload)
			if err != nil {
				return nil, err
			}
			body = bytes.NewReader(data)
		}
		req, err := http.NewRequest(method, endpoint+"/v1/"+path, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+os.Getenv("GOOGLE_ACCESS_TOKEN"))
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := kmsHTTPClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("gcp kms %s: %w", path, err)
		}
		defer resp.Body.Close()
		respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("gcp kms %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
		var out map[string]any
		if err := DecodeJSONInto(respBody, &out); err != nil {
			return nil, fmt.Errorf("gcp kms %s: invalid response: %w", path, err)
		}
		return out, nil
	}
	pubResp, err := call(http.MethodGet, keyVersion+"/publicKey", nil)
	if err != nil {
		return nil, err
	}
	pubPEM := stringField(pubResp, "pem")
	if pubPEM == "" {
		return nil, errors.New("gcp kms: publicKey returned no pem")
	}
	if err := requireP256PublicKey(pubPEM); err != nil {
		return nil, fmt.Errorf("gcp kms: %w", err)
	}
	signFn := func(data []byte) ([]byte, error) {
		digest := sha256.Sum256(data)
		signResp, err := call(http.MethodPost, keyVersion+":asymmetricSign", map[string]any{
			"digest": map[string]any{"sha256": base64.StdEncoding.EncodeToString(digest[:])},
		})
		if err != nil {
			return nil, err
		}
		sig, err := base64.StdEncoding.DecodeString(stringField(signResp, "signature"))
		if err != nil || len(sig) == 0 {
			return nil, errors.New("gcp kms: asymmetricSign returned no signature")
		}
		return sig, nil
	}
	return NewExternalSigner(kmsKID(pubPEM), pubPEM, signFn), nil
}

// requireP256PublicKey enforces the only algorithm ExternalSigner can
// honestly label (ES256): a P-256 ECDSA key.
func requireP256PublicKey(pubPEM string) error {
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return errors.New("public key is not PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("public key: %w", err)
	}
	if ec, ok := parsed.(*ecdsa.PublicKey); !ok || ec.Curve != elliptic.P256() {
		return errors.New("public key must be ECDSA P-256 (ES256)")
	}
	return nil
}
