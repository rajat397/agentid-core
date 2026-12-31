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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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

func cageEchoAuthStub(t *testing.T, ca *cageTestCA, dnsName string) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{
			"auth": r.Header.Get("Authorization"),
			"dpop": r.Header.Get("DPoP"),
			"path": r.URL.Path,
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

	doBuffered := func(key, rawURL, auth string) {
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
		fmt.Fprintf(&sb, "GET %s HTTP/1.1\r\nHost: %s\r\n", rawURL, target.Host)
		if auth != "" {
			fmt.Fprintf(&sb, "Authorization: %s\r\n", auth)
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
		for {
			l, err := br.ReadString('\n')
			if strings.HasPrefix(l, "Content-Length:") {
				fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(l, "Content-Length:")), "%d", &clen)
			}
			if l == "\r\n" || err != nil {
				break
			}
		}
		var body []byte
		if clen >= 0 {
			body = make([]byte, clen)
			_, _ = io.ReadFull(br, body)
		} else {
			body, _ = io.ReadAll(br)
		}
		res["body"] = string(body)
		rep.Buffered[key] = res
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
				_, _ = fmt.Fprintf(rawTLS, "GET /secure HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer PLACEHOLDER\r\nConnection: close\r\n\r\n")
				resp, rerr := http.ReadResponse(bufio.NewReader(rawTLS), nil)
				if rerr != nil {
					res["read_err"] = rerr.Error()
				} else {
					body, _ := io.ReadAll(resp.Body)
					res["status"] = resp.StatusCode
					res["body"] = string(body)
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

func runCageEgressProbe(t *testing.T) (cageEgressReport, *httptest.Server, *httptest.Server, *httptest.Server, string) {
	t.Helper()
	configPath := cageGateMintConfig(t)
	ca := cageNewTestCA(t)
	caFile := filepath.Join(t.TempDir(), "test-ca.pem")
	if err := os.WriteFile(caFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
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
				{Scheme: "https", Host: "localhost", Port: injectPort, AllowPrivate: true, InjectHost: true, InjectHeader: "Authorization", InjectPlaceholder: "Bearer PLACEHOLDER", InjectSecretEnv: "TEST_REAL_SECRET"},
				{Scheme: "https", Host: "localhost", Port: plainPort, AllowPrivate: true},
				{Scheme: "https", Host: "localhost", Port: dpopPort, AllowPrivate: true, DPoP: true},
				{Scheme: "https", Host: "127.0.0.1", Port: injectPort},
				{Host: "localhost", Port: mustPort(t, echoAddr), AllowPrivate: true},
			},
		},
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
	rep, _, _, _, gateStderr := runCageEgressProbe(t)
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
	// DPoP: both requests carry distinct proofs.
	d1 := cageBufferedBody(t, rep, "dpop1")
	d2 := cageBufferedBody(t, rep, "dpop2")
	if d1["dpop"] == nil || d1["dpop"] == "" || d1["dpop"] == d2["dpop"] {
		t.Fatalf("dpop proofs missing/duplicated: %v vs %v", d1["dpop"], d2["dpop"])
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
