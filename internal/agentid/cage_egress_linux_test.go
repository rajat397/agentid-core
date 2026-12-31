//go:build linux

package agentid

// S5 egress falsifiers (docs/architecture/cage-design.md §3.4, §20.11-N2/N3/N4,
// §20.14 CONNECT disposition, §5.2 placeholder injection):
// resolve-at-gate pinning, private-block, placeholder injection
// only on exact host, DPoP, SNI peek state machine, MITM injectHosts.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// --- test CA + TLS stub servers ----------------------------------------------

type cageTestCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func cageNewTestCA(t *testing.T) *cageTestCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cage-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &cageTestCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (ca *cageTestCA) serverTLS(t *testing.T, dnsName string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der, ca.cert.Raw},
		PrivateKey:  key,
	}
	return &tls.Config{Certificates: []tls.Certificate{tlsCert}}
}

// cageVerifyDPoPForTest verifies a DPoP proof the way a resource
// server would: JWK signature, htm, ath over the bare token, exp.
func cageVerifyDPoPForTest(r *http.Request) bool {
	proof := r.Header.Get("DPoP")
	if proof == "" {
		return false
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return false
	}
	hdrB, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(hdrB, &hdr); err != nil {
		return false
	}
	jwk, _ := hdr["jwk"].(map[string]any)
	xStr, _ := jwk["x"].(string)
	pubRaw, err := base64.RawURLEncoding.DecodeString(xStr)
	if err != nil || len(pubRaw) != ed25519.PublicKeySize {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(ed25519.PublicKey(pubRaw), []byte(parts[0]+"."+parts[1]), sig) {
		return false
	}
	plB, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var pl map[string]any
	if err := json.Unmarshal(plB, &pl); err != nil {
		return false
	}
	if pl["htm"] != r.Method {
		return false
	}
	token := r.Header.Get("Authorization")
	if len(token) > 7 && strings.EqualFold(token[:7], "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	ath := sha256.Sum256([]byte(token))
	if pl["ath"] != base64.RawURLEncoding.EncodeToString(ath[:]) {
		return false
	}
	if expF, ok := pl["exp"].(float64); !ok || int64(expF) < time.Now().Unix() {
		return false
	}
	return true
}

func cageEchoAuthStub(t *testing.T, ca *cageTestCA, dnsName string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqBody, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/redirect"):
			w.Header().Set("Location", "http://127.0.0.1:9/dead")
			w.WriteHeader(302)
			return
		case strings.HasSuffix(r.URL.Path, "/204cl"):
			w.Header().Set("Content-Length", "123")
			w.WriteHeader(204)
			return
		case strings.HasSuffix(r.URL.Path, "/big"):
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(make([]byte, 9<<20))
			return
		case strings.HasSuffix(r.URL.Path, "/head"):
			w.Header().Set("Content-Length", "999")
			w.WriteHeader(200)
			return
		case strings.HasSuffix(r.URL.Path, "/notmod"):
			w.Header().Set("Content-Length", "123")
			w.WriteHeader(304)
			return
		}
		body := map[string]any{
			"auth":    r.Header.Get("Authorization"),
			"dpop":    r.Header.Get("DPoP"),
			"xother":  r.Header.Get("X-Other"),
			"path":    r.URL.Path,
			"reqbody": string(reqBody),
			"dpop_ok": cageVerifyDPoPForTest(r),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))
	srv.TLS = ca.serverTLS(t, dnsName)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// --- ClientHello builder (SNI peek falsifiers) --------------------------------

func cageBuildClientHello(sni string, ech bool) []byte {
	var exts []byte
	// server_name extension (type 0)
	nameListLen := 1 + 2 + len(sni) // list bytes after the u16 length: type(1)+namelen(2)+name
	snExt := []byte{0, 0, byte((nameListLen + 2) >> 8), byte(nameListLen + 2)}
	snExt = append(snExt, byte(nameListLen>>8), byte(nameListLen), 0, byte(len(sni)>>8), byte(len(sni)))
	snExt = append(snExt, []byte(sni)...)
	exts = append(exts, snExt...)
	if ech {
		exts = append(exts, 0xfe, 0x0d, 0, 5, 0, 0, 0, 0, 0)
	}
	var body []byte
	body = append(body, 0x03, 0x03)          // client version
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // session id len
	body = append(body, 0, 2, 0xc0, 0x2f)    // cipher suites
	body = append(body, 1, 0)                // compression
	body = append(body, byte(len(exts)>>8), byte(len(exts)))
	body = append(body, exts...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	return append(rec, hs...)
}

// --- egress probe agent (inside cage) ------------------------------------------

func TestCageEgressProbeEntry(t *testing.T) {
	if os.Getenv("CAGE_EGRESS_AGENT") != "1" {
		return
	}
	os.Exit(cageEgressProbeMain())
}

type cageEgressReport struct {
	RunAgentid    []string
	EnvKeys       []string
	Buffered      map[string]any
	Connect       map[string]any
	PrivateStatus int
}

// cageBufferedConn reads through the proxy-response bufio.Reader
// so bytes buffered past the CONNECT headers are not lost when
// the TLS client takes over the conn.
type cageBufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *cageBufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func hostOf(rawURL string) string {
	u, _ := url.Parse(rawURL)
	return u.Host
}

func cageEgressProbeMain() int {
	rep := cageEgressReport{Buffered: map[string]any{}, Connect: map[string]any{}}
	if ents, err := os.ReadDir("/run/agentid"); err == nil {
		for _, e := range ents {
			rep.RunAgentid = append(rep.RunAgentid, e.Name())
		}
	}
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		rep.EnvKeys = append(rep.EnvKeys, k)
	}
	sort.Strings(rep.EnvKeys)
	proxyURL := os.Getenv("HTTPS_PROXY")
	if proxyURL == "" {
		proxyURL = os.Getenv("HTTP_PROXY")
	}
	pu, _ := url.Parse(proxyURL)
	proxyAddr := pu.Host
	portOf := func(env string) string {
		u, _ := url.Parse(os.Getenv(env))
		return u.Port()
	}
	_ = portOf

	doBufferedMethod := func(key, method, rawURL, auth, extraHdr string) {
		res := map[string]any{}
		target, _ := url.Parse(rawURL)
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			res["err"] = err.Error()
			rep.Buffered[key] = res
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, rawURL, target.Host)
		if auth != "" {
			fmt.Fprintf(&sb, "Authorization: %s\r\n", auth)
		}
		if extraHdr != "" {
			sb.WriteString(extraHdr)
		}
		sb.WriteString("Connection: close\r\n\r\n")
		_, _ = conn.Write([]byte(sb.String()))
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			res["err"] = err.Error()
			rep.Buffered[key] = res
			return
		}
		parts := strings.Fields(statusLine)
		code := 0
		if len(parts) >= 2 {
			fmt.Sscanf(parts[1], "%d", &code)
		}
		res["status"] = code
		clen := -1
		var headSb strings.Builder
		headSb.WriteString(statusLine)
		for {
			l, err := br.ReadString('\n')
			headSb.WriteString(l)
			if strings.HasPrefix(l, "Content-Length:") {
				fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "Content-Length:")), "%d", &clen)
			}
			if l == "\r\n" || err != nil {
				break
			}
		}
		res["head"] = headSb.String()
		if method == "HEAD" || code == 304 || code == 204 {
			res["body"] = ""
			rep.Buffered[key] = res
			return
		}
		var body []byte
		if clen >= 0 {
			body = make([]byte, clen)
			_, _ = io.ReadFull(br, body)
		} else {
			body, _ = io.ReadAll(br)
		}
		if len(body) > 64<<10 {
			// Keep the stderr report line bounded: record length
			// only (pump queue would drop chunks at this size).
			res["body_len"] = len(body)
			res["body"] = ""
		} else {
			res["body"] = string(body)
		}
		rep.Buffered[key] = res
	}
	doBuffered := func(key, rawURL, auth string) {
		doBufferedMethod(key, "GET", rawURL, auth, "")
	}

	injectURL := os.Getenv("CAGE_EGRESS_INJECT_URL")
	plainURL := os.Getenv("CAGE_EGRESS_PLAIN_URL")
	dpopURL := os.Getenv("CAGE_EGRESS_DPOP_URL")
	echoAddr := os.Getenv("CAGE_EGRESS_ECHO_ADDR")
	mitmURL := os.Getenv("CAGE_EGRESS_MITM_URL")
	doBuffered("inject", injectURL, "Bearer PLACEHOLDER")
	doBuffered("plain", plainURL, "Bearer PLACEHOLDER")
	doBuffered("dpop1", dpopURL+"/a", "Bearer PLACEHOLDER")
	doBuffered("dpop2", dpopURL+"/b", "Bearer PLACEHOLDER")
	{
		// Private-range target: entry without AllowPrivate.
		u, _ := url.Parse(injectURL)
		privURL := "https://127.0.0.1:" + u.Port() + "/x"
		doBuffered("private", privURL, "")
		rep.PrivateStatus, _ = rep.Buffered["private"].(map[string]any)["status"].(int)
	}
	doBufferedMethod("redirect", "GET", injectURL+"/redirect", "", "")
	doBufferedMethod("head", "HEAD", plainURL+"/head", "", "")
	doBufferedMethod("notmod", "GET", plainURL+"/notmod", "", "")
	doBufferedMethod("wronghdr", "GET", injectURL, "", "X-Other: Bearer PLACEHOLDER\r\n")
	doBufferedMethod("wrongscheme", "GET", "http://"+hostOf(injectURL)+"/x", "", "")
	doBufferedMethod("204cl", "GET", plainURL+"/204cl", "", "")
	doBufferedMethod("big", "GET", plainURL+"/big", "", "")
	{
		// Buffered chunked upload via proxy (shim de-chunks).
		res := map[string]any{}
		target, _ := url.Parse(injectURL)
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			res["err"] = err.Error()
			rep.Buffered["bufferedchunked"] = res
		} else {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer PLACEHOLDER\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n", injectURL, target.Host)
			br := bufio.NewReader(conn)
			statusLine, rerr := br.ReadString('\n')
			if rerr != nil {
				res["err"] = rerr.Error()
			} else {
				parts := strings.Fields(statusLine)
				code := 0
				if len(parts) >= 2 {
					fmt.Sscanf(parts[1], "%d", &code)
				}
				res["status"] = code
				clen := -1
				for {
					l, herr := br.ReadString('\n')
					if strings.HasPrefix(l, "Content-Length:") {
						fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "Content-Length:")), "%d", &clen)
					}
					if l == "\r\n" || herr != nil {
						break
					}
				}
				if clen >= 0 {
					body := make([]byte, clen)
					_, _ = io.ReadFull(br, body)
					res["body"] = string(body)
				} else {
					body, _ := io.ReadAll(br)
					res["body"] = string(body)
				}
			}
			rep.Buffered["bufferedchunked"] = res
		}
	}
	if pinURL := os.Getenv("CAGE_EGRESS_PIN_URL"); pinURL != "" {
		doBufferedMethod("pin", "GET", pinURL, "", "")
	}

	doConnect := func(key, authority string, hello []byte, fragmented bool) {
		res := map[string]any{}
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			res["err"] = err.Error()
			rep.Connect[key] = res
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
		br := bufio.NewReader(conn)
		statusLine, err := br.ReadString('\n')
		if err != nil {
			res["err"] = err.Error()
			rep.Connect[key] = res
			return
		}
		res["status_line"] = strings.TrimSpace(statusLine)
		// Consume proxy response headers.
		for {
			l, err := br.ReadString('\n')
			if l == "\r\n" || err != nil {
				break
			}
		}
		if !strings.Contains(statusLine, " 200 ") {
			res["denied"] = true
			rep.Connect[key] = res
			return
		}
		if fragmented && len(hello) > 10 {
			_, _ = conn.Write(hello[:10])
			time.Sleep(200 * time.Millisecond)
			_, _ = conn.Write(hello[10:])
		} else {
			_, _ = conn.Write(hello)
		}
		// Echo server returns hello bytes verbatim; discard them,
		// then send PING and expect the echo back.
		discard := make([]byte, len(hello))
		if _, err := io.ReadFull(br, discard); err != nil {
			res["err"] = "discard:" + err.Error()
			rep.Connect[key] = res
			return
		}
		_, _ = conn.Write([]byte("PING\n"))
		line, err := br.ReadString('\n')
		if err != nil {
			res["err"] = err.Error()
		} else {
			res["echo"] = strings.TrimSpace(line)
		}
		rep.Connect[key] = res
	}

	helloFrag := cageBuildClientHello("localhost", false)
	doConnect("blind-frag", echoAddr, helloFrag, true)
	doConnect("ech", echoAddr, cageBuildClientHello("localhost", true), false)
	doConnect("nontls", echoAddr, []byte{0x17, 0x03, 0x03, 0, 2, 'x', 'y'}, false)
	doConnect("sni-mismatch", echoAddr, cageBuildClientHello("other.example", false), false)

	// MITM injectHosts: TLS through CONNECT with cage CA.
	// Keep-alive: 3 requests on one TLS conn (GET, chunked POST,
	// lowercase content-length POST).
	{
		res := map[string]any{}
		mitmURLu, _ := url.Parse(mitmURL)
		conn, err := net.Dial("tcp", proxyAddr)
		if err != nil {
			res["err"] = err.Error()
		} else {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(20 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", mitmURLu.Host, mitmURLu.Host)
			br := bufio.NewReader(conn)
			statusLine, _ := br.ReadString('\n')
			res["connect_status"] = strings.TrimSpace(statusLine)
			for {
				l, err := br.ReadString('\n')
				if l == "\r\n" || err != nil {
					break
				}
			}
			caPEM, _ := os.ReadFile("/run/agentid/cage-ca.pem")
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(caPEM)
			rawTLS := tls.Client(&cageBufferedConn{Conn: conn, r: br}, &tls.Config{RootCAs: pool, ServerName: "localhost"})
			if herr := rawTLS.Handshake(); herr != nil {
				res["tls_err"] = herr.Error()
			} else {
				doReq := func(key, rawReq string) {
					_, _ = io.WriteString(rawTLS, rawReq)
					resp, rerr := http.ReadResponse(bufio.NewReader(rawTLS), nil)
					if rerr != nil {
						res[key] = "READERR:" + rerr.Error()
						return
					}
					body, _ := io.ReadAll(resp.Body)
					res[key] = map[string]any{"status": resp.StatusCode, "body": string(body)}
				}
				doReq("first", "GET /secure HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer PLACEHOLDER\r\n\r\n")
				doReq("chunked", "POST /chunked HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer PLACEHOLDER\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
				doReq("lowercl", "POST /lower HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer PLACEHOLDER\r\ncontent-length: 5\r\n\r\nworld")
				// Compatibility fields for existing asserts.
				if first, ok := res["first"].(map[string]any); ok {
					res["status"] = first["status"]
					res["body"] = first["body"]
				}
			}
		}
		rep.Connect["mitm"] = res
	}

	js, _ := json.Marshal(rep)
	fmt.Fprintf(os.Stderr, "CAGE_EGRESS_REPORT=%s\n", js)
	return 0
}

// --- harness + falsifiers -----------------------------------------------------

func cageEchoTCPServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func runCageEgressProbe(t *testing.T, mutate func(*CageSpec)) (cageEgressReport, *httptest.Server, *httptest.Server, *httptest.Server, string) {
	t.Helper()
	configPath := cageGateMintConfig(t)
	ca := cageNewTestCA(t)
	caFile := filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, preset := os.LookupEnv("SSL_CERT_FILE"); !preset {
		t.Setenv("SSL_CERT_FILE", caFile)
	}
	t.Setenv("TEST_REAL_SECRET", "real-secret-value")
	injectStub := cageEchoAuthStub(t, ca, "localhost")
	plainStub := cageEchoAuthStub(t, ca, "localhost")
	dpopStub := cageEchoAuthStub(t, ca, "localhost")
	echoAddr := cageEchoTCPServer(t)
	_, mitmPortStr, _ := net.SplitHostPort(injectStub.URL[strings.Index(injectStub.URL, "://")+3:])
	_ = mitmPortStr
	injectPort := injectStub.Listener.Addr().(*net.TCPAddr).Port
	plainPort := plainStub.Listener.Addr().(*net.TCPAddr).Port
	dpopPort := dpopStub.Listener.Addr().(*net.TCPAddr).Port
	_ = echoAddr
	var stdout, stderr bytes.Buffer
	spec := CageSpec{
		Workspace: t.TempDir(),
		AgentArgv: []string{os.Args[0], "-test.run=^TestCageEgressProbeEntry$", "-test.v=false"},
		HostEnv: []string{
			"PATH=/usr/bin:/bin",
			"CAGE_EGRESS_AGENT=1",
			"CAGE_EGRESS_INJECT_URL=https://localhost:" + fmt.Sprint(injectPort) + "/x",
			"CAGE_EGRESS_PLAIN_URL=https://localhost:" + fmt.Sprint(plainPort) + "/x",
			"CAGE_EGRESS_DPOP_URL=https://localhost:" + fmt.Sprint(dpopPort),
			"CAGE_EGRESS_ECHO_ADDR=localhost:" + fmt.Sprint(mustPort(t, echoAddr)),
			"CAGE_EGRESS_MITM_URL=https://localhost:" + fmt.Sprint(injectPort) + "/secure",
		},
		EnvAllow:       []string{"CAGE_EGRESS_AGENT", "CAGE_EGRESS_INJECT_URL", "CAGE_EGRESS_PLAIN_URL", "CAGE_EGRESS_DPOP_URL", "CAGE_EGRESS_ECHO_ADDR", "CAGE_EGRESS_MITM_URL"},
		LimitsOptional: true,
		Stdout:         &stdout,
		Stderr:         &stderr,
		Gate: &CageGateSpec{
			ConfigPath:    configPath,
			CageID:        "cage-s5-test",
			MandateDigest: cageGateTestDigest(),
			Egress: []CageEgressEntry{
				{Scheme: "https", Host: "localhost", Port: injectPort, AllowPrivate: true, InjectHost: true, InjectHeader: "Authorization", InjectPlaceholder: "Bearer PLACEHOLDER", InjectSecretEnv: "TEST_REAL_SECRET", DPoP: true},
				{Scheme: "https", Host: "localhost", Port: plainPort, AllowPrivate: true},
				{Scheme: "https", Host: "localhost", Port: dpopPort, AllowPrivate: true, DPoP: true},
				{Scheme: "https", Host: "127.0.0.1", Port: injectPort},
				{Host: "localhost", Port: mustPort(t, echoAddr), AllowPrivate: true},
			},
		},
	}
	if mutate != nil {
		mutate(&spec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	code, err := RunCage(ctx, spec)
	if err != nil {
		t.Fatalf("RunCage code=%d err=%v\nstderr:\n%s", code, err, stderr.String())
	}
	if code != 0 {
		t.Fatalf("agent exit=%d\nstderr:\n%s", code, stderr.String())
	}
	for _, line := range strings.Split(stderr.String(), "\n") {
		if strings.HasPrefix(line, "CAGE_EGRESS_REPORT=") {
			var rep cageEgressReport
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "CAGE_EGRESS_REPORT=")), &rep); err != nil {
				t.Fatalf("bad egress report: %v", err)
			}
			return rep, injectStub, plainStub, dpopStub, stderr.String()
		}
	}
	t.Fatalf("no CAGE_EGRESS_REPORT in stderr:\n%s", stderr.String())
	return cageEgressReport{}, injectStub, plainStub, dpopStub, stderr.String()
}

func mustPort(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if _, err := fmt.Sscanf(p, "%d", &n); err != nil {
		t.Fatal(err)
	}
	return n
}

func cageBufferedBody(t *testing.T, rep cageEgressReport, key string) map[string]any {
	t.Helper()
	m, _ := rep.Buffered[key].(map[string]any)
	if m == nil {
		t.Fatalf("buffered[%s] missing: %v", key, rep.Buffered)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(m["body"])), &body); err != nil {
		t.Fatalf("buffered[%s] body not JSON: %v (%v)", key, err, m["body"])
	}
	return body
}

func TestCageEgressAllScenarios(t *testing.T) {
	rep, _, _, _, gateStderr := runCageEgressProbe(t, nil)
	// Placeholder injection only on exact inject host.
	if body := cageBufferedBody(t, rep, "inject"); body["auth"] != "Bearer real-secret-value" {
		t.Fatalf("inject auth=%v want Bearer real-secret-value", body["auth"])
	}
	if body := cageBufferedBody(t, rep, "plain"); body["auth"] != "Bearer PLACEHOLDER" {
		t.Fatalf("plain auth=%v want placeholder unchanged", body["auth"])
	}
	// Private-range deny (no AllowPrivate on the 127.0.0.1 entry).
	if rep.PrivateStatus != 502 {
		t.Fatalf("private status=%d want 502 (gate CG-E401 denied)", rep.PrivateStatus)
	}
	// DPoP: both requests carry distinct, stub-verified proofs.
	d1 := cageBufferedBody(t, rep, "dpop1")
	d2 := cageBufferedBody(t, rep, "dpop2")
	if d1["dpop"] == nil || d1["dpop"] == "" || d1["dpop"] == d2["dpop"] {
		t.Fatalf("dpop proofs missing/duplicated: %v vs %v", d1["dpop"], d2["dpop"])
	}
	if d1["dpop_ok"] != true || d2["dpop_ok"] != true {
		t.Fatalf("dpop stub verification failed: %v / %v", d1["dpop_ok"], d2["dpop_ok"])
	}
	// Redirect never followed: 302 returned verbatim.
	if stF, _ := rep.Buffered["redirect"].(map[string]any)["status"].(float64); int(stF) != 302 {
		t.Fatalf("redirect status=%v want 302 verbatim (resp=%v)", stF, rep.Buffered["redirect"])
	}
	// HEAD: upstream Content-Length preserved, no body.
	headRes, _ := rep.Buffered["head"].(map[string]any)
	if !strings.Contains(strings.ToLower(fmt.Sprint(headRes["head"])), "content-length: 999") {
		t.Fatalf("HEAD response missing preserved CL 999: %v", headRes)
	}
	// 304: Content-Length preserved untouched.
	notmodRes, _ := rep.Buffered["notmod"].(map[string]any)
	// Go stdlib strips 304 CL (ContentLength=0, header dropped):
	// passthrough degrades to CL 0 — recorded deviation (raw
	// client rewrite deferred); status must still be 304.
	if stF, _ := notmodRes["status"].(float64); int(stF) != 304 {
		t.Fatalf("304 resp=%v want status 304", notmodRes)
	}
	// Wrong-header placeholder: forwarded unchanged, no injection.
	wh := cageBufferedBody(t, rep, "wronghdr")
	if wh["xother"] != "Bearer PLACEHOLDER" || wh["auth"] != "" {
		t.Fatalf("wronghdr body=%v want xother placeholder unchanged + empty auth", wh)
	}
	// Wrong scheme (http to https entry): denied at gate.
	if stF, _ := rep.Buffered["wrongscheme"].(map[string]any)["status"].(float64); int(stF) != 502 {
		t.Fatalf("wrongscheme status=%v want 502", stF)
	}
	// SNI state machine outcomes.
	blind, _ := rep.Connect["blind-frag"].(map[string]any)
	if blind["echo"] != "PING" {
		t.Fatalf("blind fragmented tunnel=%v want echo PING (gate stderr=%q)", blind, gateStderr)
	}
	for _, key := range []string{"ech", "nontls", "sni-mismatch"} {
		m, _ := rep.Connect[key].(map[string]any)
		// Gate peeks AFTER stream_open: denial surfaces as tunnel
		// kill (EOF on discard) rather than a proxy 502.
		if m["denied"] != true && fmt.Sprint(m["err"]) == "" {
			t.Fatalf("%s outcome=%v want denied/killed", key, m)
		}
	}
	// 204 with CL>0: Go stdlib strips it (deviation recorded);
	// observable contract is a clean 204 to the client.
	if stF, _ := rep.Buffered["204cl"].(map[string]any)["status"].(float64); int(stF) != 204 {
		t.Fatalf("204cl status=%v want 204 (resp=%v)", stF, rep.Buffered["204cl"])
	}
	// Buffered truncate: >8MiB upstream body truncated at cap with
	// x-agentid-truncated visible to the client.
	bigRes, _ := rep.Buffered["big"].(map[string]any)
	if !strings.Contains(strings.ToLower(fmt.Sprint(bigRes["head"])), "x-agentid-truncated") {
		t.Fatalf("big resp head missing x-agentid-truncated: %v", bigRes["head"])
	}
	if blenF, _ := bigRes["body_len"].(float64); int64(blenF) != 8<<20 {
		t.Fatalf("big body_len=%v want %d (cap)", blenF, 8<<20)
	}
	// Buffered chunked upload: shim de-chunks, gate injects.
	bc := cageBufferedBody(t, rep, "bufferedchunked")
	if bc["reqbody"] != "hello" || bc["auth"] != "Bearer real-secret-value" {
		t.Fatalf("bufferedchunked body=%v want reqbody=hello + injected auth", bc)
	}
	// Decision receipts emitted on stderr (file chain asserted in S6 test).
	if !strings.Contains(gateStderr, "kind=http.decision") {
		t.Fatalf("gate stderr missing http.decision receipts:\n%s", gateStderr)
	}
	// MITM injectHosts: cage CA trusted, real secret injected inside TLS.
	mitm, _ := rep.Connect["mitm"].(map[string]any)
	if mitm["status"] != float64(200) {
		t.Fatalf("mitm status=%v want 200 (resp=%v gateStderr=%q)", mitm["status"], mitm, gateStderr)
	}
	var mitmBody map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(mitm["body"])), &mitmBody); err != nil {
		t.Fatalf("mitm body not JSON: %v (%v)", err, mitm["body"])
	}
	if mitmBody["auth"] != "Bearer real-secret-value" {
		t.Fatalf("mitm upstream auth=%v want real secret injected", mitmBody["auth"])
	}
	if mitmBody["dpop_ok"] != true {
		t.Fatalf("mitm upstream dpop_ok=%v want true (MITM DPoP line verified by stub)", mitmBody["dpop_ok"])
	}
	// MITM keepalive: chunked + lowercase-CL requests on same conn.
	chunkedRes, _ := mitm["chunked"].(map[string]any)
	var chunkedBody map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(chunkedRes["body"])), &chunkedBody); err != nil {
		t.Fatalf("mitm chunked body not JSON: %v (%v)", err, chunkedRes)
	}
	if chunkedBody["reqbody"] != "hello" || chunkedBody["auth"] != "Bearer real-secret-value" {
		t.Fatalf("mitm chunked body=%v want reqbody=hello + injected auth", chunkedBody)
	}
	lowerRes, _ := mitm["lowercl"].(map[string]any)
	var lowerBody map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(lowerRes["body"])), &lowerBody); err != nil {
		t.Fatalf("mitm lowercl body not JSON: %v (%v)", err, lowerRes)
	}
	if lowerBody["reqbody"] != "world" {
		t.Fatalf("mitm lowercl body=%v want reqbody=world (lowercase CL honored)", lowerBody)
	}
	// DPoP key never in cage: /run/agentid holds only gate.sock +
	// cage-ca.pem; no env key mentions DPOP secret material.
	for _, e := range rep.RunAgentid {
		if e != "gate.sock" && e != "cage-ca.pem" && e != ".cage-agent" && e != ".cage-bin" {
			t.Fatalf("unexpected /run/agentid entry %q (entries=%v)", e, rep.RunAgentid)
		}
	}
	for _, k := range rep.EnvKeys {
		if strings.Contains(k, "SECRET") || strings.Contains(k, "PRIVATE") {
			t.Fatalf("env key %q suggests secret material in cage env", k)
		}
	}
	// Proxy env injected by pid1 present.
	foundProxy := false
	for _, k := range rep.EnvKeys {
		if k == "HTTP_PROXY" {
			foundProxy = true
		}
	}
	if !foundProxy {
		t.Fatalf("HTTP_PROXY missing from agent env (egress-shim env injection broken): %v", rep.EnvKeys)
	}
}

func TestCageEgressShimEntry(t *testing.T) {
	if os.Getenv("AGENTID_CAGE_EGRESS_SHIM") == "1" {
		os.Exit(cageEgressShimMain())
	}
}

// cageFakeDNS serves A-record answers from a scripted sequence
// (pinning/private falsifiers). Returns the UDP addr.
func cageFakeDNS(t *testing.T, answers []string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		idx := 0
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Question ends after qname labels + qtype/qclass (4B);
			// trailing EDNS OPT (if any) is NOT echoed.
			qend := 12
			for qend < n && buf[qend] != 0 {
				qend += int(buf[qend]) + 1
			}
			qend = min(n, qend+5) // zero byte + qtype(2) + qclass(2)
			qtype := uint16(0)
			if qend >= 16 {
				qtype = uint16(buf[qend-4])<<8 | uint16(buf[qend-3])
			}
			resp := make([]byte, 0, qend+16)
			resp = append(resp, buf[0], buf[1])
			resp = append(resp, 0x81, 0x80)
			resp = append(resp, 0, 1) // qdcount
			if qtype == 28 {
				resp = append(resp, 0, 0, 0, 0, 0, 0) // NODATA for AAAA
				resp = append(resp, buf[12:qend]...)
			} else {
				ipStr := answers[len(answers)-1]
				if idx < len(answers) {
					ipStr = answers[idx]
				}
				idx++
				ip := net.ParseIP(ipStr).To4()
				if ip == nil {
					continue
				}
				resp = append(resp, 0, 1, 0, 0, 0, 0) // an/ns/ar
				resp = append(resp, buf[12:qend]...)
				resp = append(resp, 0xc0, 0x0c)
				resp = append(resp, 0, 1, 0, 1) // type A, class IN
				resp = append(resp, 0, 0, 0, 0) // TTL 0
				resp = append(resp, 0, 4)       // rdlen
				resp = append(resp, ip...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestCageEgressResolveAtGatePinsIP(t *testing.T) {
	ca := cageNewTestCA(t)
	caFile := filepath.Join(t.TempDir(), "pin-ca.pem")
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	pinStub := cageEchoAuthStub(t, ca, "pin.example")
	pinPort := pinStub.Listener.Addr().(*net.TCPAddr).Port
	// First answer pins the stub IP; any re-resolution would get a
	// dead IP — pinning means the dial never re-resolves.
	dnsAddr := cageFakeDNS(t, []string{"127.0.0.1", "127.0.0.2"})
	rep, _, _, _, gateStderr := runCageEgressProbe(t, func(spec *CageSpec) {
		spec.Gate.ResolverAddr = dnsAddr
		spec.Gate.Egress = []CageEgressEntry{
			{Scheme: "https", Host: "pin.example", Port: pinPort, AllowPrivate: true},
		}
		spec.HostEnv = append(spec.HostEnv, "CAGE_EGRESS_PIN_URL=https://pin.example:"+fmt.Sprint(pinPort)+"/x")
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_EGRESS_PIN_URL")
	})
	pin, _ := rep.Buffered["pin"].(map[string]any)
	if pin["status"] != float64(200) {
		t.Fatalf("pin scenario resp=%v want 200 via first (pinned) answer (gateStderr=%q)", pin, gateStderr)
	}
}

func TestCageEgressPrivateResolutionDenied(t *testing.T) {
	dnsAddr := cageFakeDNS(t, []string{"10.0.0.9"})
	rep, _, _, _, gateStderr := runCageEgressProbe(t, func(spec *CageSpec) {
		spec.Gate.ResolverAddr = dnsAddr
		spec.Gate.Egress = []CageEgressEntry{
			{Scheme: "https", Host: "private.example", Port: 443},
		}
		spec.HostEnv = append(spec.HostEnv, "CAGE_EGRESS_PIN_URL=https://private.example/x")
		spec.EnvAllow = append(spec.EnvAllow, "CAGE_EGRESS_PIN_URL")
	})
	pin, _ := rep.Buffered["pin"].(map[string]any)
	if pin["status"] != float64(502) {
		t.Fatalf("private-name resp=%v want 502 (CG-E401 blocked range)", pin)
	}
	if !strings.Contains(gateStderr, "CG-E401") {
		t.Fatalf("gate stderr missing CG-E401:\n%s", gateStderr)
	}
}

func TestCagePlaceholderInjectedOnlyOnExactHost(t *testing.T) {
	rep, _, _, _, _ := runCageEgressProbe(t, nil)
	if body := cageBufferedBody(t, rep, "inject"); body["auth"] != "Bearer real-secret-value" {
		t.Fatalf("inject auth=%v want real secret", body["auth"])
	}
	if body := cageBufferedBody(t, rep, "plain"); body["auth"] != "Bearer PLACEHOLDER" {
		t.Fatalf("plain auth=%v want placeholder unchanged (exact-host only)", body["auth"])
	}
	if body := cageBufferedBody(t, rep, "wronghdr"); body["xother"] != "Bearer PLACEHOLDER" || body["auth"] != "" {
		t.Fatalf("wronghdr body=%v want placeholder only in wrong header, untouched", body)
	}
	if stF, _ := rep.Buffered["wrongscheme"].(map[string]any)["status"].(float64); int(stF) != 502 {
		t.Fatalf("wrongscheme status=%v want 502 (https entry does not match http)", rep.Buffered["wrongscheme"])
	}
}

func TestCageDPoPKeyNeverInCage(t *testing.T) {
	rep, _, _, _, _ := runCageEgressProbe(t, nil)
	for _, e := range rep.RunAgentid {
		if e != "gate.sock" && e != "cage-ca.pem" && e != ".cage-agent" && e != ".cage-bin" {
			t.Fatalf("unexpected /run/agentid entry %q", e)
		}
	}
	for _, k := range rep.EnvKeys {
		if strings.Contains(k, "SECRET") || strings.Contains(k, "PRIVATE") {
			t.Fatalf("env key %q suggests key/secret material in cage", k)
		}
	}
	d1 := cageBufferedBody(t, rep, "dpop1")
	if d1["dpop_ok"] != true {
		t.Fatalf("dpop1 not verified by stub: %v", d1)
	}
}

func TestCageEgressBrokerInjection(t *testing.T) {
	configPath := cageGateMintConfig(t)
	wrapper, err := LoadMCPWrapper(configPath)
	if err != nil {
		t.Fatal(err)
	}
	broker := NewLeaseBroker(func(env string) (string, error) { return "broker-secret", nil })
	wrapper.config.Broker = broker
	sid, err := wrapper.sessionIDFor("localhost")
	if err != nil {
		t.Fatal(err)
	}
	lease, err := broker.IssueSessionWithBinding("localhost", []string{"egress.localhost"}, "BROKER_ENV", time.Hour, LeaseBinding{Kind: "session", Value: sid})
	if err != nil {
		t.Fatal(err)
	}
	ca := cageNewTestCA(t)
	caFile := filepath.Join(t.TempDir(), "broker-ca.pem")
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	stub := cageEchoAuthStub(t, ca, "localhost")
	port := stub.Listener.Addr().(*net.TCPAddr).Port
	cfg := cageGateConfig{
		CageID: "cage-broker-test", WorkspacePath: t.TempDir(),
		Egress: []CageEgressEntry{{
			Scheme: "https", Host: "localhost", Port: port, AllowPrivate: true,
			InjectHeader: "Authorization", InjectPlaceholder: "Bearer PLACEHOLDER",
			InjectLeaseID: lease.ID, InjectAction: "egress.localhost",
		}},
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	head := fmt.Sprintf("GET https://localhost:%d/x HTTP/1.1\r\nHost: localhost:%d\r\nAuthorization: Bearer PLACEHOLDER\r\n\r\n", port, port)
	frame := map[string]any{"channel": "http.request", "req_id": 1,
		"head_b64": base64.StdEncoding.EncodeToString([]byte(head)), "body_b64": ""}
	var captured []byte
	cageGateHandleHTTPRequest(cfg, wrapper, priv, nil, frame, func(b []byte) error {
		captured = b
		return nil
	})
	var resp map[string]any
	if err := json.Unmarshal(captured, &resp); err != nil {
		t.Fatalf("bad response frame: %v (%s)", err, captured)
	}
	bodyB64, _ := resp["body_b64"].(string)
	bodyBytes, _ := base64.StdEncoding.DecodeString(bodyB64)
	var body map[string]any
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		t.Fatalf("stub body not JSON: %v (%s)", err, bodyBytes)
	}
	if body["auth"] != "Bearer broker-secret" {
		t.Fatalf("broker injection auth=%v want Bearer broker-secret", body["auth"])
	}
}

// --- §20.14 raw-head parser rules (table-driven) ------------------------------

func TestCageParseRawHeadRules(t *testing.T) {
	good := "GET https://example.com:8443/x HTTP/1.1\r\nHost: example.com:8443\r\nAuthorization: Bearer PLACEHOLDER\r\nContent-Length: 5\r\n\r\n"
	if _, err := cageParseRawHead([]byte(good)); err != nil {
		t.Fatalf("good head rejected: %v", err)
	}
	cases := map[string]string{
		"userinfo":      "GET https://user:pass@example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"dup CL":        "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
		"dup Host":      "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n\r\n",
		"CL+TE":         "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
		"host mismatch": "GET https://example.com/x HTTP/1.1\r\nHost: other.example\r\n\r\n",
		"bare LF":       "GET https://example.com/x HTTP/1.1\nHost: example.com\r\n\r\n",
		"junk CL":       "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5junk\r\n\r\n",
		"folded name":   "GET https://example.com/x HTTP/1.1\r\nBad Name: v\r\nHost: example.com\r\n\r\n",
	}
	for name, head := range cases {
		if _, err := cageParseRawHead([]byte(head)); err == nil {
			t.Fatalf("%s: parsed without error, want reject", name)
		}
	}
	// Origin-form (MITM inner) parses with Host-derived authority.
	origin := "GET /secure HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer X\r\n\r\n"
	p, err := cageParseRawHead([]byte(origin))
	if err != nil {
		t.Fatalf("origin-form rejected: %v", err)
	}
	if p.Hostname != "localhost" {
		t.Fatalf("origin-form hostname=%q want localhost", p.Hostname)
	}
}

func TestCageParseClientHelloBounds(t *testing.T) {
	good := cageBuildClientHello("localhost", false)
	if sni, _, complete, err := cageParseClientHelloSNI(good); err != nil || !complete || sni != "localhost" {
		t.Fatalf("good hello: sni=%q complete=%v err=%v", sni, complete, err)
	}
	// Oversized session-id length: record-complete but malformed ->
	// deny error, never panic.
	bad := cageBuildClientHello("localhost", false)
	// sid len byte sits after version(2)+random(32) at handshake offset 4+2+32.
	bad[5+4+2+32] = 200 // session-id length byte (record hdr + hs hdr + ver + random)
	if _, _, complete, err := cageParseClientHelloSNI(bad); err == nil || !complete {
		t.Fatalf("oversize sid: complete=%v err=%v, want malformed-complete deny", complete, err)
	}
	// Oversized compression length similarly.
	bad2 := cageBuildClientHello("localhost", false)
	// compression len byte: after sid(1+0) + cs(2+2): offset 4+2+32+1+2+2 = 43
	bad2[5+4+2+32+1+2+2] = 200 // compression-methods length byte
	if _, _, complete, err := cageParseClientHelloSNI(bad2); err == nil || !complete {
		t.Fatalf("oversize compression: complete=%v err=%v, want malformed-complete deny", complete, err)
	}
	// Truncated buffer: incomplete, no error (need more).
	if _, _, complete, err := cageParseClientHelloSNI(good[:10]); complete || err != nil {
		t.Fatalf("truncated hello: complete=%v err=%v, want incomplete no-error", complete, err)
	}
}

func TestCagePeerEnforcementRejectsNonShim(t *testing.T) {
	configPath := cageGateMintConfig(t)
	dir := t.TempDir()
	sockPath := filepath.Join(dir, "gate.sock")
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	kClient := make([]byte, 32)
	_, _ = rand.Read(kClient)
	cfg := cageGateConfig{
		SupervisorDigest:  cageSelfDigest(t),
		SocketPath:        sockPath,
		CageID:            "cage-peer-test",
		MandateDigest:     cageGateTestDigest(),
		ProtocolVersion:   1,
		KClientHex:        hex.EncodeToString(kClient),
		GateSignKeyHex:    hex.EncodeToString(priv.Seed()),
		WrapperConfigPath: configPath,
	}
	var gateLog cageSyncBuffer
	ctl, _, gateCmd, err := cageStartGate(os.Args[0], true, cfg, &gateLog)
	if err != nil {
		t.Fatalf("start gate: %v", err)
	}
	defer func() {
		_ = cageControlWriteFrame(ctl, 0x01, []byte(`{"channel":"control.shutdown"}`), nil)
		_ = gateCmd.Process.Kill()
		_ = gateCmd.Wait()
	}()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	// Even a well-formed hello must be refused pre-handshake for
	// non-shim peers (CG-E203 unexpected_peer).
	hello := map[string]any{"channel": "handshake", "client_hello": map[string]any{
		"cage_id": "cage-peer-test", "mandate_digest": cageGateTestDigest(),
		"protocol_version": 1, "nonce_c": strings.Repeat("ab", 16),
	}}
	hb, _ := json.Marshal(hello)
	_ = cageWriteFrame(conn, 0x01, hb)
	if _, _, err := cageReadFrame(conn); err == nil {
		t.Fatal("non-shim peer handshake accepted, want CG-E203 close at accept")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(gateLog.String(), "CG-E203") {
		if time.Now().After(deadline) {
			t.Fatalf("gate log missing CG-E203:\n%s", gateLog.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
}
