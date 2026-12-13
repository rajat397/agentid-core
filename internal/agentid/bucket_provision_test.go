package agentid

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProvisionObjectLockBucket(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("AWS_REGION", "eu-west-1")
	var gotMethod, gotPath, gotLock, gotAuth, gotBody, gotSha string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotLock = r.Header.Get("X-Amz-Bucket-Object-Lock-Enabled")
		gotAuth = r.Header.Get("Authorization")
		gotSha = r.Header.Get("X-Amz-Content-Sha256")
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	if err := ProvisionObjectLockBucket(server.URL, "agentid-evidence", "eu-west-1", true); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut || gotPath != "/agentid-evidence" {
		t.Fatalf("bucket request = %s %s", gotMethod, gotPath)
	}
	if gotLock != "true" {
		t.Fatalf("object-lock header = %q", gotLock)
	}
	if !strings.Contains(gotAuth, "x-amz-bucket-object-lock-enabled") {
		t.Fatalf("object-lock header not signed: %q", gotAuth)
	}
	if !strings.Contains(gotAuth, "Credential=AKIDEXAMPLE/") {
		t.Fatalf("authorization missing credential scope: %q", gotAuth)
	}
	if gotSha != sha256Hex([]byte(gotBody)) {
		t.Fatalf("x-amz-content-sha256 = %q, want hash of the body", gotSha)
	}
	if !strings.Contains(gotAuth, "x-amz-content-sha256") {
		t.Fatalf("payload hash header not signed: %q", gotAuth)
	}
	if !strings.Contains(gotBody, "eu-west-1") {
		t.Fatalf("non-us-east-1 create-bucket must carry LocationConstraint, body = %q", gotBody)
	}
}

func TestProvisionBucketErrors(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if err := ProvisionObjectLockBucket("http://127.0.0.1:1", "b", "us-east-1", true); err == nil {
		t.Fatal("missing credentials accepted")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	conflict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		io.WriteString(w, "<Error><Code>BucketAlreadyOwnedByYou</Code></Error>")
	}))
	defer conflict.Close()
	if err := ProvisionObjectLockBucket(conflict.URL, "b", "us-east-1", true); err == nil || !strings.Contains(err.Error(), "BucketAlreadyOwnedByYou") {
		t.Fatalf("409 error must carry the S3 error body verbatim, got %v", err)
	}
	// us-east-1 sends no LocationConstraint body, but the payload hash
	// header is still required and signed.
	var gotBody, gotEmptySha string
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		gotEmptySha = r.Header.Get("X-Amz-Content-Sha256")
		w.WriteHeader(http.StatusOK)
	}))
	defer ok.Close()
	if err := ProvisionObjectLockBucket(ok.URL, "b", "us-east-1", false); err != nil {
		t.Fatal(err)
	}
	if gotBody != "" {
		t.Fatalf("us-east-1 body = %q, want empty", gotBody)
	}
	if gotEmptySha != sha256Hex(nil) {
		t.Fatalf("us-east-1 x-amz-content-sha256 = %q, want empty-body hash", gotEmptySha)
	}
}

func TestEvidenceProvisionBucketCLI(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-key")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	t.Setenv("AGENTID_S3_ENDPOINT", server.URL)
	stdout, errOut, code := runCLI(t, "evidence", "provision-bucket", "--bucket", "agentid-evidence", "--object-lock")
	if code != 0 {
		t.Fatalf("provision exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout+errOut, "agentid-evidence") {
		t.Fatalf("provision output must name the bucket:\n%s\n%s", stdout, errOut)
	}
	if _, _, code := runCLI(t, "evidence", "provision-bucket"); code != 2 {
		t.Fatalf("missing --bucket exit=%d want 2", code)
	}
}
