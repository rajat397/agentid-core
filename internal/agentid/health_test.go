package agentid

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func healthHandlers(t *testing.T) map[string]http.Handler {
	t.Helper()
	return map[string]http.Handler{
		"mcp":    NewMCPHandler(&MCPWrapper{}),
		"verify": NewVerificationHandler(nil),
		"hook":   HTTPHookHandler(nil),
	}
}

func TestHealthEndpointIsLive(t *testing.T) {
	for name, handler := range healthHandlers(t) {
		request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		result := recorder.Result()
		defer result.Body.Close()
		if result.StatusCode != http.StatusOK {
			t.Fatalf("%s: GET /healthz status = %d", name, result.StatusCode)
		}
		if contentType := result.Header.Get("Content-Type"); !strings.Contains(contentType, "application/json") {
			t.Fatalf("%s: GET /healthz content-type = %q", name, contentType)
		}
		body := recorder.Body.String()
		if !strings.Contains(body, `"status"`) || !strings.Contains(body, `"ok"`) {
			t.Fatalf("%s: GET /healthz body = %q", name, body)
		}
	}
}

func TestHealthEndpointRejectsNonGet(t *testing.T) {
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions, http.MethodPatch, http.MethodTrace} {
		for name, handler := range healthHandlers(t) {
			request := httptest.NewRequest(method, "/healthz", nil)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if code := recorder.Result().StatusCode; code != http.StatusMethodNotAllowed {
				t.Fatalf("%s: %s /healthz status = %d", name, method, code)
			}
		}
	}
}

func TestHealthEndpointRequiresExactPath(t *testing.T) {
	for name, handler := range healthHandlers(t) {
		for _, target := range []string{"/healthz/", "/health", "/healthzfoo"} {
			request := httptest.NewRequest(http.MethodGet, target, nil)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			code := recorder.Result().StatusCode
			body := recorder.Body.String()
			if code == http.StatusOK || strings.Contains(body, `"status":"ok"`) {
				t.Fatalf("%s: %s must not answer as healthy: %d %q", name, target, code, body)
			}
		}
	}
}

func TestHealthEndpointIgnoresQueryString(t *testing.T) {
	for name, handler := range healthHandlers(t) {
		request := httptest.NewRequest(http.MethodGet, "/healthz?probe=1", nil)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if code := recorder.Result().StatusCode; code != http.StatusOK {
			t.Fatalf("%s: query string must not break the health endpoint: %d", name, code)
		}
	}
}

func TestHealthEndpointLeavesAuthGateIntact(t *testing.T) {
	handler := NewMCPHandler(&MCPWrapper{})
	request := httptest.NewRequest(http.MethodPost, "/tools/list", nil)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if code := recorder.Result().StatusCode; code != http.StatusServiceUnavailable {
		t.Fatalf("non-health MCP path must still hit the auth gate with 503, got %d", code)
	}
}
