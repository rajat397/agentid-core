package agentid

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signedTemplateJSON(t *testing.T, signer Signer) ([]byte, []byte) {
	t.Helper()
	template := templateFixture(t)
	if err := SignTemplate(&template, signer); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(template)
	if err != nil {
		t.Fatal(err)
	}
	return data, []byte(template.Signature.Value)
}

func TestFetchTemplateVerifiesAndUses(t *testing.T) {
	signer, pub := newSigner(t, "template_signer")
	data, _ := signedTemplateJSON(t, signer)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(data)
	}))
	defer server.Close()
	dir := t.TempDir()
	pubPath := filepath.Join(dir, "signer.pem")
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "used")
	stdout, errOut, code := runCLI(t, "template", "fetch", "--url", server.URL+"/template.json", "--trusted-signer", pubPath, "--out", outDir)
	if code != 0 {
		t.Fatalf("template fetch exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "refund-agent") {
		t.Fatalf("fetch output must name the template:\n%s", stdout)
	}
	compileAndLoad(t, filepath.Join(outDir, "mandate.json"), filepath.Join(outDir, "tools.json"), filepath.Join(dir, "compiled"))
}

func TestFetchTemplateRejects(t *testing.T) {
	signer, pub := newSigner(t, "template_signer")
	data, _ := signedTemplateJSON(t, signer)
	_, otherPub := newSigner(t, "other_signer")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oversized":
			w.Write([]byte(strings.Repeat("x", (1<<20)+10)))
		case "/redirect":
			http.Redirect(w, r, "/template.json", http.StatusFound)
		default:
			w.Write(data)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	writePub := func(name string, material []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, material, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	trusted := writePub("trusted.pem", pub)
	untrusted := writePub("untrusted.pem", otherPub)
	cases := map[string][]string{
		"untrusted key":    {"template", "fetch", "--url", server.URL + "/template.json", "--trusted-signer", untrusted, "--out", filepath.Join(dir, "a")},
		"oversized":        {"template", "fetch", "--url", server.URL + "/oversized", "--trusted-signer", trusted, "--out", filepath.Join(dir, "b")},
		"redirect":         {"template", "fetch", "--url", server.URL + "/redirect", "--trusted-signer", trusted, "--out", filepath.Join(dir, "c")},
		"cleartext remote": {"template", "fetch", "--url", "http://idp.example.com/template.json", "--trusted-signer", trusted, "--out", filepath.Join(dir, "d")},
		"missing url":      {"template", "fetch", "--trusted-signer", trusted, "--out", filepath.Join(dir, "e")},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, code := runCLI(t, args...); code == 0 {
				t.Fatalf("%s accepted", name)
			}
		})
	}
}
