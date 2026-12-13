package agentid

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

// AWSSecretsManagerProvider resolves secrets via the AWS Secrets Manager
// GetSecretValue API, signed with stdlib SigV4 (no AWS SDK dependency).
// SecretId is the credential env name verbatim. Credentials/region come
// from the environment at resolve time (AWS_ACCESS_KEY_ID,
// AWS_SECRET_ACCESS_KEY, AWS_REGION/AWS_DEFAULT_REGION); Endpoint
// overrides the regional endpoint (tests, LocalStack, VPC endpoints).
type AWSSecretsManagerProvider struct {
	Endpoint string
}

// Provider exposes the struct as a SecretProvider func.
func (p AWSSecretsManagerProvider) Provider() SecretProvider { return p.Resolve }

// Resolve fetches the secret named by credentialEnv.
func (p AWSSecretsManagerProvider) Resolve(credentialEnv string) (string, error) {
	if err := validateSecretEnvName(credentialEnv); err != nil {
		return "", err
	}
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if accessKey == "" || secretKey == "" {
		return "", fmt.Errorf("AWS credentials not set (AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY)")
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = os.Getenv("AWS_DEFAULT_REGION")
	}
	if region == "" {
		region = "us-east-1"
	}
	endpoint := strings.TrimSuffix(p.Endpoint, "/")
	if endpoint == "" {
		endpoint = "https://secretsmanager." + region + ".amazonaws.com"
	}
	body, err := json.Marshal(map[string]any{"SecretId": credentialEnv})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "secretsmanager.GetSecretValue")
	// STS temporary credentials (ECS/EKS/IRSA): signed when present.
	if token := os.Getenv("AWS_SESSION_TOKEN"); token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	} else if token := os.Getenv("AWS_SECURITY_TOKEN"); token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}
	now := dateTimeNow()
	amzDate := now.Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", amzDate)
	payloadHash := sha256.Sum256(body)
	signSigV4Request(req, "secretsmanager", accessKey, secretKey, region, now.Format("20060102"), amzDate, hex.EncodeToString(payloadHash[:]))
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("secretsmanager get %s: %w", credentialEnv, err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("secretsmanager get %s: HTTP %d: %s", credentialEnv, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	var doc struct {
		SecretString string `json:"SecretString"`
		SecretBinary string `json:"SecretBinary"`
	}
	if err := json.Unmarshal(respBody, &doc); err != nil {
		return "", fmt.Errorf("secretsmanager get %s: invalid response: %w", credentialEnv, err)
	}
	if doc.SecretString != "" {
		return doc.SecretString, nil
	}
	if doc.SecretBinary != "" {
		raw, err := base64.StdEncoding.DecodeString(doc.SecretBinary)
		if err != nil {
			return "", fmt.Errorf("secretsmanager get %s: invalid SecretBinary: %w", credentialEnv, err)
		}
		if len(raw) == 0 {
			return "", fmt.Errorf("secretsmanager get %s: empty SecretBinary", credentialEnv)
		}
		return string(raw), nil
	}
	return "", fmt.Errorf("secretsmanager get %s: empty SecretString and SecretBinary", credentialEnv)
}

// signSigV4Request signs req with AWS Signature V4 for the given service.
// Signed headers are whichever of host / x-amz-content-sha256 / x-amz-date /
// x-amz-target are present on the request, in lexicographic order.
func signSigV4Request(req *http.Request, service, accessKey, secretKey, region, dateStamp, amzDate, payloadHashHex string) {
	type headerKV struct{ k, v string }
	var present []headerKV
	present = append(present, headerKV{"host", req.URL.Host})
	if v := req.Header.Get("X-Amz-Content-Sha256"); v != "" {
		present = append(present, headerKV{"x-amz-content-sha256", v})
	}
	if v := req.Header.Get("X-Amz-Date"); v != "" {
		present = append(present, headerKV{"x-amz-date", v})
	}
	if v := req.Header.Get("X-Amz-Target"); v != "" {
		present = append(present, headerKV{"x-amz-target", v})
	}
	if v := req.Header.Get("X-Amz-Object-Lock-Mode"); v != "" {
		present = append(present, headerKV{"x-amz-object-lock-mode", v})
	}
	if v := req.Header.Get("X-Amz-Object-Lock-Retain-Until-Date"); v != "" {
		present = append(present, headerKV{"x-amz-object-lock-retain-until-date", v})
	}
	if v := req.Header.Get("X-Amz-Security-Token"); v != "" {
		present = append(present, headerKV{"x-amz-security-token", v})
	}
	if v := req.Header.Get("X-Amz-Bucket-Object-Lock-Enabled"); v != "" {
		present = append(present, headerKV{"x-amz-bucket-object-lock-enabled", v})
	}
	sort.Slice(present, func(i, j int) bool { return present[i].k < present[j].k })
	var canonicalHeaders strings.Builder
	signedNames := make([]string, 0, len(present))
	for _, h := range present {
		canonicalHeaders.WriteString(h.k + ":" + strings.TrimSpace(h.v) + "\n")
		signedNames = append(signedNames, h.k)
	}
	signedHeaders := strings.Join(signedNames, ";")
	scope := dateStamp + "/" + region + "/" + service + "/aws4_request"
	canonicalRequest := req.Method + "\n" + req.URL.EscapedPath() + "\n\n" +
		canonicalHeaders.String() + "\n" + signedHeaders + "\n" + payloadHashHex
	canonHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(canonHash[:])
	hmacSHA256 := func(key, data []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write(data)
		return m.Sum(nil)
	}
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	signature := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}
