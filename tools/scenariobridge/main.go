// Command scenariobridge serves a demo page and proxies its API calls to a
// running agentid gate on the same origin (browsers block cross-origin
// calls to the gate, which sends no CORS headers). The proxy forwards the
// request body unchanged and adds the gate bearer token; it never logs the
// token. It exists for scenario recordings, not production.
package main

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	page := flag.String("page", "", "HTML page to serve at /")
	gate := flag.String("gate", "", "gate base URL, e.g. http://127.0.0.1:8090")
	token := flag.String("token", "", "gate bearer token (defaults to env MCP_TOKEN)")
	addr := flag.String("addr", "127.0.0.1:8095", "listen address")
	flag.Parse()
	if *page == "" || *gate == "" {
		fmt.Fprintln(os.Stderr, "usage: scenariobridge -page FILE -gate URL [-token T] [-addr ADDR]")
		os.Exit(2)
	}
	auth := *token
	if auth == "" {
		auth = os.Getenv("MCP_TOKEN")
	}
	if auth == "" {
		fmt.Fprintln(os.Stderr, "scenariobridge: a gate token is required (-token or MCP_TOKEN)")
		os.Exit(2)
	}
	gateURL := strings.TrimSuffix(*gate, "/")
	client := &http.Client{
		Timeout: 30 * time.Second,
		// The page and the gate are both local; do not follow redirects.
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := os.ReadFile(*page)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})
	mux.HandleFunc("/gate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		upstream, err := http.NewRequest(http.MethodPost, gateURL+"/", strings.NewReader(string(body)))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		upstream.Header.Set("Content-Type", "application/json")
		upstream.Header.Set("Authorization", "Bearer "+auth)
		resp, err := client.Do(upstream)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, io.LimitReader(resp.Body, 1<<20))
	})
	fmt.Printf("scenariobridge on http://%s (page %s, gate %s)\n", *addr, *page, gateURL)
	if err := http.ListenAndServe(*addr, mux); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
