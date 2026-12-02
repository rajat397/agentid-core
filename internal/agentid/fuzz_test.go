package agentid

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzCanonicalJSONDeterminism(f *testing.F) {
	f.Add([]byte(`{"b":1,"a":"x"}`))
	f.Add([]byte(`[1,2,{"c":null}]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := DecodeJSON(data)
		if err != nil {
			return
		}
		first, err := CanonicalJSON(value)
		if err != nil {
			return
		}
		reparsed, err := DecodeJSON(first)
		if err != nil {
			t.Fatalf("canonical output is not valid JSON: %v", err)
		}
		second, err := CanonicalJSON(reparsed)
		if err != nil {
			t.Fatalf("canonical output cannot be re-canonicalized: %v", err)
		}
		if string(first) != string(second) {
			t.Fatalf("canonical JSON is not idempotent: %s != %s", first, second)
		}
	})
}

func FuzzParseTraceparent(f *testing.F) {
	f.Add("00-0123456789abcdef0123456789abcdef-0123456789abcdef-01")
	f.Add("bad")
	f.Fuzz(func(t *testing.T, header string) {
		parsed, err := ParseTraceparent(header)
		if err != nil {
			return
		}
		if parsed.Traceparent() != header ||
			len(parsed.TraceID) != 32 || len(parsed.SpanID) != 16 {
			t.Fatalf("traceparent did not round-trip: %+v", parsed)
		}
	})
}

func FuzzParseTimestampResp(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseTimestampResp(data)
	})
}

func FuzzNormalizeConstraints(f *testing.F) {
	f.Add([]byte(`{"permissions":[]}`))
	f.Add([]byte(`{"predicates":[{"type":"max","path":"/attributes/amount","value":"1"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		value, err := DecodeJSON(data)
		if err != nil {
			return
		}
		_, _, _ = Normalize(AsMap(value))
	})
}

func FuzzBuildEvidenceSpans(f *testing.F) {
	f.Add("support.ticket.resolve", "dlg_1", "rcp_1")
	f.Fuzz(func(t *testing.T, action, delegationID, receiptID string) {
		hash := AuthorityHash(action, delegationID, receiptID)
		if len(hash) != 16 {
			t.Fatalf("authority hash has wrong size: %s", hash)
		}
	})
}

// Exercise the real connector through a local broker with fuzzed action
// fields and secret values. The secret may appear only in the token request
// form and the Authorization header; the downstream body, URL and returned
// error text must never contain it.
func FuzzConnectorCredentialHygiene(f *testing.F) {
	f.Add("broker-secret", "100.00", "acct_1")
	f.Add("s3cr3t-token", "0.01", "acct/../root")
	f.Fuzz(func(t *testing.T, secret, amount, account string) {
		// If the fuzzed data already contains the secret, the connector
		// cannot have introduced it; those inputs only produce harness
		// false positives.
		skeleton, err := CanonicalJSON(map[string]any{"amount": "", "account": ""})
		if err != nil {
			t.Fatal(err)
		}
		if secret == "" || strings.ContainsAny(secret, "\r\n\x00") || !utf8.ValidString(secret) ||
			strings.Contains(amount, secret) || strings.Contains(account, secret) ||
			strings.Contains(string(skeleton), secret) {
			return
		}
		var body string
		mux := http.NewServeMux()
		mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"broker-token","expires_in":3600}`))
		})
		mux.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			body = string(data)
			_, _ = w.Write([]byte(`{"status":"accepted"}`))
		})
		server := httptest.NewServer(mux)
		defer server.Close()
		const tokenEnv = "AGENTID_FUZZ_SECRET"
		t.Setenv(tokenEnv, secret)
		connector, err := NewOAuthConnector(OAuthConnectorConfig{
			TokenURL: server.URL + "/token", ClientID: "agentid", SecretEnv: tokenEnv,
			Downstream: server.URL + "/call", HTTPClient: server.Client(),
		})
		if err != nil {
			t.Fatal(err)
		}
		action := map[string]any{"amount": amount, "account": account}
		if _, err := connector.Call(context.Background(), action); err != nil {
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("credential leaked into error: %v", err)
			}
			return
		}
		canonical, err := CanonicalJSON(action)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(canonical), secret) && secret != amount && secret != account {
			t.Fatalf("credential leaked into action body: secret=%q body=%s", secret, canonical)
		}
		if strings.Contains(body, secret) && secret != amount && secret != account {
			t.Fatalf("connector sent credential in downstream body: %s", body)
		}
		// Short fuzzed secrets (e.g. "127") can occur in the loopback URL
		// itself; that is harness coincidence, not a connector leak.
		if !strings.Contains(server.URL, secret) &&
			strings.Contains(connector.config.Downstream, secret) {
			t.Fatal("credential leaked into downstream URL")
		}
	})
}
