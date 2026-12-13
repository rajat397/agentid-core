package agentid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func testP256Key(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return key, pubPEM
}

func fakeAWSKMS(t *testing.T, key *ecdsa.PrivateKey) *httptest.Server {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := r.Header.Get("X-Amz-Target")
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var req map[string]any
		body, _ := io.ReadAll(r.Body)
		json.Unmarshal(body, &req)
		switch target {
		case "TrentService.GetPublicKey":
			json.NewEncoder(w).Encode(map[string]any{"PublicKey": base64.StdEncoding.EncodeToString(der)})
		case "TrentService.Sign":
			message, err := base64.StdEncoding.DecodeString(fmt.Sprint(req["Message"]))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			digest := sha256.Sum256(message)
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"Signature": base64.StdEncoding.EncodeToString(sig)})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func TestAWSKMSSignerSignsAndVerifies(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	key, pubPEM := testP256Key(t)
	server := fakeAWSKMS(t, key)
	defer server.Close()
	signer, err := NewAWSKMSSigner("alias/agentid", server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	gotPub, err := signer.PublicKey(signer.Kid())
	if err != nil || gotPub != pubPEM {
		t.Fatalf("public key mismatch: %v", err)
	}
	payload := map[string]any{"receipt": "rcp_x", "n": 1}
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if sig.Alg != "ES256" || sig.Kid != signer.Kid() {
		t.Fatalf("signature = %+v", sig)
	}
	if !VerifySignature(sig.Alg, pubPEM, payload, sig.Value) {
		t.Fatal("KMS signature does not verify against the KMS public key")
	}
}

func TestAWSKMSSignerErrors(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if _, err := NewAWSKMSSigner("alias/x", "http://127.0.0.1:1", ""); err == nil {
		t.Fatal("missing AWS credentials accepted")
	}
}

func TestGCPKMSSignerSignsAndVerifies(t *testing.T) {
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	key, pubPEM := testP256Key(t)
	var gotPaths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer ya29.test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		gotPaths = append(gotPaths, r.URL.Path)
		if strings.HasSuffix(r.URL.Path, "/publicKey") {
			json.NewEncoder(w).Encode(map[string]any{"pem": pubPEM})
			return
		}
		if strings.HasSuffix(r.URL.Path, ":asymmetricSign") {
			var req struct {
				Digest struct {
					SHA256 string `json:"sha256"`
				} `json:"digest"`
			}
			body, _ := io.ReadAll(r.Body)
			json.Unmarshal(body, &req)
			digest, err := base64.StdEncoding.DecodeString(req.Digest.SHA256)
			if err != nil || len(digest) != sha256.Size {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"signature": base64.StdEncoding.EncodeToString(sig)})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	const keyVersion = "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	signer, err := NewGCPKMSSigner(keyVersion, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{"receipt": "rcp_y"}
	sig, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifySignature(sig.Alg, pubPEM, payload, sig.Value) {
		t.Fatal("GCP KMS signature does not verify against the KMS public key")
	}
	joined := strings.Join(gotPaths, ",")
	if !strings.Contains(joined, keyVersion+"/publicKey") || !strings.Contains(joined, keyVersion+":asymmetricSign") {
		t.Fatalf("GCP KMS paths = %v", gotPaths)
	}
}

func TestGCPKMSSignerErrors(t *testing.T) {
	t.Setenv("GOOGLE_ACCESS_TOKEN", "")
	if _, err := NewGCPKMSSigner("projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", "http://127.0.0.1:1"); err == nil {
		t.Fatal("missing GCP access token accepted")
	}
}

func TestKMSConfigLoadsAsWrapperSigner(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	key, pubPEM := testP256Key(t)
	server := fakeAWSKMS(t, key)
	defer server.Close()
	dir := t.TempDir()
	if _, _, code := runCLI(t, "mint-dev", "--out", dir); code != 0 {
		t.Fatalf("mint-dev exit %d", code)
	}
	configPath := dir + "/mcp.json"
	data, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "signer_key")
	doc["signer_kms_provider"] = "awskms"
	doc["signer_kms_key_id"] = "alias/agentid"
	doc["signer_kms_endpoint"] = server.URL
	patched, _ := json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if wrapper.config.Signer == nil {
		t.Fatal("KMS signer not installed")
	}
	gotPub, err := wrapper.config.Signer.PublicKey(wrapper.config.Signer.Kid())
	if err != nil || gotPub != pubPEM {
		t.Fatalf("wrapper KMS public key mismatch: %v", err)
	}
	// signer_key plus KMS is ambiguous: refuse.
	doc["signer_key"] = dir + "/signer.pem"
	patched, _ = json.Marshal(doc)
	if err := os.WriteFile(configPath, patched, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadMCPWrapper(configPath); err == nil {
		t.Fatal("signer_key + KMS provider loaded")
	}
}

func TestKMSRejectsNonP256Keys(t *testing.T) {
	t.Setenv("GOOGLE_ACCESS_TOKEN", "ya29.test-token")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	rsaPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	gcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"pem": rsaPEM, "algorithm": "RSA_SIGN_PKCS1_2048_SHA256"})
	}))
	defer gcp.Close()
	if _, err := NewGCPKMSSigner("projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", gcp.URL); err == nil {
		t.Fatal("GCP KMS accepted a non-P256 key (would mint ES256-labeled unverifiable evidence)")
	}
	aws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"PublicKey": base64.StdEncoding.EncodeToString(der)})
	}))
	defer aws.Close()
	if _, err := NewAWSKMSSigner("alias/x", aws.URL, "eu-west-1"); err == nil {
		t.Fatal("AWS KMS accepted a non-P256 key")
	}
}
