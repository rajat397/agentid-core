package agentid

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ProvisionObjectLockBucket creates an S3 bucket, optionally with
// Object Lock enabled at creation time (the only moment S3 accepts it).
// This is the bucket-side WORM provisioning the design lists as target:
// once enabled, the gate's signed Object Lock headers on receipt PUTs are
// enforced by the bucket. Credentials/region come from the AWS env vars
// (same as the object sink); endpoint overrides for S3-compatible stores
// and tests. It never deletes or modifies an existing bucket: S3 returns
// an error (surfaced verbatim) if the bucket already exists.
func ProvisionObjectLockBucket(endpoint, bucket, region string, objectLock bool) error {
	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if accessKey == "" || secretKey == "" {
		return fmt.Errorf("provision bucket: AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY not set")
	}
	if bucket == "" || strings.ContainsAny(bucket, "/ ") {
		return fmt.Errorf("provision bucket: invalid bucket name %q", bucket)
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
		endpoint = "https://s3." + region + ".amazonaws.com"
	}
	body := []byte{}
	if region != "us-east-1" {
		body = []byte(`<CreateBucketConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><LocationConstraint>` +
			region + `</LocationConstraint></CreateBucketConfiguration>`)
	}
	req, err := http.NewRequest(http.MethodPut, endpoint+"/"+bucket, bytes.NewReader(body))
	if err != nil {
		return err
	}
	now := dateTimeNow()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	if objectLock {
		req.Header.Set("X-Amz-Bucket-Object-Lock-Enabled", "true")
	}
	// S3 requires the payload hash header on every request, including the
	// empty-body us-east-1 CreateBucket form.
	sum := sha256.Sum256(body)
	req.Header.Set("X-Amz-Content-Sha256", hex.EncodeToString(sum[:]))
	req.Header.Set("X-Amz-Date", amzDate)
	if token := os.Getenv("AWS_SESSION_TOKEN"); token != "" {
		req.Header.Set("X-Amz-Security-Token", token)
	}
	payloadHash := sha256.Sum256(body)
	signSigV4Request(req, "s3", accessKey, secretKey, region, dateStamp, amzDate, hex.EncodeToString(payloadHash[:]))
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// S3 error bodies are the actionable part (code + message).
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if text := strings.TrimSpace(string(detail)); text != "" {
			return fmt.Errorf("provision bucket %s: HTTP %d: %s", bucket, resp.StatusCode, text)
		}
		return fmt.Errorf("provision bucket %s: HTTP %d", bucket, resp.StatusCode)
	}
	return nil
}
