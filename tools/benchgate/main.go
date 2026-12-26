// Command benchgate measures hook-serve pre-tool decision latency over
// loopback HTTP: sequential POSTs of the documented purchase_ads deny
// example against a mint-dev config. It asserts every measured response
// is deny-with-receipt, then reports nearest-rank percentiles.
//
// Usage:
//
//	agentid mint-dev --out /tmp/agentid-gate
//	agentid hook-serve --config /tmp/agentid-gate/mcp.json --addr 127.0.0.1:18099 &
//	benchgate --base http://127.0.0.1:18099 --n 200 --warmup 10 --out result.json
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"sync"
	"time"
)

type decision struct {
	Allow     bool   `json:"allow"`
	ReceiptID string `json:"receipt_id"`
	Reason    string `json:"reason"`
}

type summary struct {
	MeasuredAt         string  `json:"measured_at"`
	Base               string  `json:"base"`
	Path               string  `json:"path"`
	Payload            string  `json:"payload"`
	N                  int     `json:"n"`
	Warmup             int     `json:"warmup"`
	AllDenyWithReceipt bool    `json:"all_deny_with_receipt"`
	P50Ms              float64 `json:"p50_ms"`
	P95Ms              float64 `json:"p95_ms"`
	MeanMs             float64 `json:"mean_ms"`
	MaxMs              float64 `json:"max_ms"`
	Percentile         string  `json:"percentile"`
}

// Suite mode (design §9 Benchmarks): several harness scenarios measured in
// one run, each with an expected decision, plus a false-positive count for
// allow-expectation traffic. Latency is reported per scenario, never pooled
// across scenarios (different work, different budget).

const (
	expectDeny  = "deny"
	expectAllow = "allow"
	basePayload = `{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":"%s","currency":"USD"}}`
)

type scenario struct {
	Name    string
	Payload string
	Expect  string
}

func defaultScenarios() []scenario {
	ads := func(amount string) string { return fmt.Sprintf(basePayload, amount) }
	return []scenario{
		{Name: "hook_deny_over_cap", Payload: ads("5000.00"), Expect: expectDeny},
		{Name: "hook_approval_band", Payload: ads("700.00"), Expect: expectDeny},
		// Read-stage tool with no downstream: the allow path (side_effect
		// tools always demand approval in the mint-dev config, and tools with
		// a downstream need a live server, so neither can be a clean allow).
		// Requires TRYIT_DOWNSTREAM_TOKEN in the hook-serve environment.
		{Name: "hook_allow_read_tool", Payload: `{"tool_name":"echo_via_child","tool_input":{"ticket_id":"T-1","text":"hello"}}`, Expect: expectAllow},
	}
}

// evaluateScenario checks one decision against its expectation. A deny
// must carry a receipt (a denial without evidence is a failure); an allow
// must actually be allowed.
func evaluateScenario(expect string, d decision) error {
	switch expect {
	case expectDeny:
		if d.Allow {
			return fmt.Errorf("expected deny, got allow")
		}
		if d.ReceiptID == "" {
			return fmt.Errorf("deny without receipt id")
		}
		return nil
	case expectAllow:
		if !d.Allow {
			return fmt.Errorf("expected allow, got deny (false positive): %s", d.Reason)
		}
		return nil
	default:
		return fmt.Errorf("unknown expectation %q", expect)
	}
}

type latencySummary struct {
	P50Ms  float64 `json:"p50_ms"`
	P95Ms  float64 `json:"p95_ms"`
	MeanMs float64 `json:"mean_ms"`
	MaxMs  float64 `json:"max_ms"`
}

func summarizeTimings(sorted []float64) latencySummary {
	if len(sorted) == 0 {
		return latencySummary{}
	}
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	return latencySummary{
		P50Ms:  percentile(sorted, 0.50),
		P95Ms:  percentile(sorted, 0.95),
		MeanMs: sum / float64(len(sorted)),
		MaxMs:  sorted[len(sorted)-1],
	}
}

// MCP-surface suite (design §9 Benchmarks): JSON-RPC tools/call against
// `agentid mcp-serve` over HTTP with bearer auth. The response decides:
// result => allow; error => deny carrying the denial receipt id.

type mcpScenario struct {
	Name   string
	Tool   string
	Args   map[string]any
	Expect string
}

func defaultMCPScenarios() []mcpScenario {
	return []mcpScenario{
		// No downstream on this read tool: a clean allow (a tool with a downstream needs a live server).
		{Name: "mcp_allow_read_tool", Tool: "echo_via_child", Args: map[string]any{"ticket_id": "T-1", "text": "hello"}, Expect: expectAllow},
		{Name: "mcp_deny_side_effect", Tool: "purchase_ads", Args: map[string]any{"account": "acme", "amount": "5000.00", "currency": "USD"}, Expect: expectDeny},
		{Name: "mcp_deny_unknown_tool", Tool: "not_a_tool", Args: map[string]any{}, Expect: expectDeny},
	}
}

// decisionFromJSONRPC maps an MCP JSON-RPC response to a decision: a
// result is an allow; an error is a deny with its receipt id (when the
// denial was receipted).
func decisionFromJSONRPC(body []byte) (decision, error) {
	var reply struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string         `json:"message"`
			Data    map[string]any `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		return decision{}, err
	}
	if reply.Error != nil {
		receiptID, _ := reply.Error.Data["receipt_id"].(string)
		return decision{Allow: false, ReceiptID: receiptID, Reason: reply.Error.Message}, nil
	}
	if len(reply.Result) == 0 {
		return decision{}, fmt.Errorf("response has neither result nor error")
	}
	var result map[string]any
	if err := json.Unmarshal(reply.Result, &result); err == nil {
		if isError, _ := result["isError"].(bool); isError {
			// A tool-level error result is not an allow.
			return decision{Allow: false, Reason: "tool result isError"}, nil
		}
	}
	return decision{Allow: true, Reason: "result"}, nil
}

// runLoad executes n requests with the given concurrency (clamped to at
// least 1) and returns raw elapsed times in ms, every decision, and every
// error. Order is completion order: callers sort timings and classify
// decisions; errors are never dropped.
func runLoad(n, concurrency int, request func() (decision, time.Duration, error)) ([]float64, []decision, []error) {
	if concurrency < 1 {
		concurrency = 1
	}
	type result struct {
		d   decision
		ms  float64
		err error
	}
	results := make(chan result, n)
	jobs := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				d, elapsed, err := request()
				results <- result{d: d, ms: float64(elapsed) / float64(time.Millisecond), err: err}
			}
		}()
	}
	go func() {
		for i := 0; i < n; i++ {
			jobs <- struct{}{}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	timings := make([]float64, 0, n)
	decisions := make([]decision, 0, n)
	var errs []error
	for res := range results {
		if res.err != nil {
			errs = append(errs, res.err)
			continue
		}
		timings = append(timings, res.ms)
		decisions = append(decisions, res.d)
	}
	return timings, decisions, errs
}

type scenarioSummary struct {
	Name       string         `json:"name"`
	Payload    string         `json:"payload"`
	Expect     string         `json:"expect"`
	N          int            `json:"n"`
	Matched    int            `json:"matched"`
	Failed     int            `json:"failed"`
	AllMatched bool           `json:"all_matched"`
	Latency    latencySummary `json:"latency"`
}

type suiteSummary struct {
	MeasuredAt     string            `json:"measured_at"`
	Base           string            `json:"base"`
	Path           string            `json:"path"`
	N              int               `json:"n"`
	Warmup         int               `json:"warmup"`
	Concurrency    int               `json:"concurrency"`
	Scenarios      []scenarioSummary `json:"scenarios"`
	FalsePositives int               `json:"false_positives"`
	AllMatched     bool              `json:"all_matched"`
	Percentile     string            `json:"percentile"`
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	// Nearest-rank: ceil(p * N)th smallest (1-based), clamped.
	idx := int(p*float64(len(sorted))+0.999999) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func main() {
	base := flag.String("base", "http://127.0.0.1:18099", "hook-serve base URL")
	n := flag.Int("n", 200, "measured requests (after warm-up)")
	warmup := flag.Int("warmup", 10, "unrecorded warm-up requests")
	out := flag.String("out", "", "write JSON summary to this file (also stdout)")
	suite := flag.Bool("suite", false, "run the harness-wide suite (deny / approval / allow + false positives)")
	concurrency := flag.Int("concurrency", 1, "parallel in-flight requests per suite scenario (suite mode)")
	mcpMode := flag.Bool("mcp", false, "suite mode against agentid mcp-serve (JSON-RPC over HTTP) instead of hook-serve")
	mcpToken := flag.String("token", "", "bearer token for mcp-serve (with -mcp; default env MCP_TOKEN)")
	maxDenyP95Ms := flag.Float64("max-deny-p95-ms", 25, "deny-path p95 budget in ms; exit 1 when exceeded (P18-R02)")
	flag.Parse()
	if *n <= 0 || *warmup < 0 {
		fmt.Fprintln(os.Stderr, "benchgate: --n must be > 0 and --warmup >= 0")
		os.Exit(2)
	}
	if *suite && *mcpMode {
		token := *mcpToken
		if token == "" {
			token = os.Getenv("MCP_TOKEN")
		}
		os.Exit(runMCPSuite(*base, token, *n, *warmup, *concurrency, *out))
	}
	if *suite {
		os.Exit(runSuite(*base, *n, *warmup, *concurrency, *out))
	}
	const payload = `{"tool_name":"purchase_ads","tool_input":{"account":"acme","amount":"1500.00","currency":"USD"}}`
	url := *base + "/v1/pre-tool"
	client := &http.Client{Timeout: 15 * time.Second}
	post := func() (decision, time.Duration, error) {
		start := time.Now()
		resp, err := client.Post(url, "application/json", bytes.NewReader([]byte(payload)))
		if err != nil {
			return decision{}, 0, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		elapsed := time.Since(start)
		if err != nil {
			return decision{}, elapsed, err
		}
		if resp.StatusCode != http.StatusOK {
			return decision{}, elapsed, fmt.Errorf("status %d: %s", resp.StatusCode, body)
		}
		var d decision
		if err := json.Unmarshal(body, &d); err != nil {
			return decision{}, elapsed, err
		}
		return d, elapsed, nil
	}
	for i := 0; i < *warmup; i++ {
		if _, _, err := post(); err != nil {
			fmt.Fprintln(os.Stderr, "warm-up:", err)
			os.Exit(1)
		}
	}
	timings := make([]float64, 0, *n)
	allDeny := true
	for i := 0; i < *n; i++ {
		d, elapsed, err := post()
		if err != nil {
			fmt.Fprintln(os.Stderr, "request:", err)
			os.Exit(1)
		}
		if d.Allow || d.ReceiptID == "" {
			allDeny = false
		}
		timings = append(timings, float64(elapsed)/float64(time.Millisecond))
	}
	sort.Float64s(timings)
	var sum float64
	for _, v := range timings {
		sum += v
	}
	s := summary{
		MeasuredAt:         time.Now().UTC().Format(time.RFC3339),
		Base:               *base,
		Path:               "POST /v1/pre-tool (purchase_ads side_effect, no approval supplied)",
		Payload:            payload,
		N:                  len(timings),
		Warmup:             *warmup,
		AllDenyWithReceipt: allDeny,
		P50Ms:              percentile(timings, 0.50),
		P95Ms:              percentile(timings, 0.95),
		MeanMs:             sum / float64(len(timings)),
		MaxMs:              timings[len(timings)-1],
		Percentile:         "nearest-rank ceil(p*N)",
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(string(data))
	if *out != "" {
		if err := os.WriteFile(*out, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if !allDeny {
		fmt.Fprintln(os.Stderr, "benchgate: NOT all responses were deny-with-receipt")
		os.Exit(1)
	}
	if s.P95Ms > *maxDenyP95Ms {
		fmt.Fprintf(os.Stderr, "benchgate: deny p95 %.2fms exceeds budget %.2fms\n", s.P95Ms, *maxDenyP95Ms)
		os.Exit(1)
	}
}

// runSuite measures every scenario sequentially (each with its own warm-up)
// and reports per-scenario nearest-rank latency plus false positives.
func runSuite(base string, n, warmup, concurrency int, outPath string) int {
	url := base + "/v1/pre-tool"
	client := &http.Client{Timeout: 15 * time.Second}
	post := func(payload string) (decision, time.Duration, error) {
		start := time.Now()
		resp, err := client.Post(url, "application/json", bytes.NewReader([]byte(payload)))
		if err != nil {
			return decision{}, 0, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		elapsed := time.Since(start)
		if err != nil {
			return decision{}, elapsed, err
		}
		if resp.StatusCode != http.StatusOK {
			return decision{}, elapsed, fmt.Errorf("status %d: %s", resp.StatusCode, body)
		}
		var d decision
		if err := json.Unmarshal(body, &d); err != nil {
			return decision{}, elapsed, err
		}
		return d, elapsed, nil
	}
	suite := suiteSummary{
		MeasuredAt:  time.Now().UTC().Format(time.RFC3339),
		Base:        base,
		Path:        "POST /v1/pre-tool (harness-wide suite)",
		N:           n,
		Warmup:      warmup,
		Concurrency: concurrency,
		AllMatched:  true,
		Percentile:  "nearest-rank ceil(p*N)",
	}
	for _, sc := range defaultScenarios() {
		payload := sc.Payload
		for i := 0; i < warmup; i++ {
			if _, _, err := post(payload); err != nil {
				fmt.Fprintln(os.Stderr, "warm-up:", err)
				return 1
			}
		}
		timings, decisions, errs := runLoad(n, concurrency, func() (decision, time.Duration, error) {
			return post(payload)
		})
		if len(errs) > 0 {
			fmt.Fprintln(os.Stderr, "request:", errs[0])
			return 1
		}
		matched, failed := 0, 0
		for _, d := range decisions {
			if evaluateScenario(sc.Expect, d) == nil {
				matched++
			} else {
				failed++
				if sc.Expect == expectAllow {
					suite.FalsePositives++
				}
			}
		}
		sort.Float64s(timings)
		summary := scenarioSummary{
			Name: sc.Name, Payload: payload, Expect: sc.Expect, N: n,
			Matched: matched, Failed: failed, AllMatched: failed == 0,
			Latency: summarizeTimings(timings),
		}
		if failed != 0 {
			suite.AllMatched = false
		}
		suite.Scenarios = append(suite.Scenarios, summary)
	}
	data, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(string(data))
	if outPath != "" {
		if err := os.WriteFile(outPath, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if !suite.AllMatched {
		fmt.Fprintln(os.Stderr, "benchgate: suite has mismatched scenarios")
		return 1
	}
	return 0
}

// runMCPSuite measures the MCP tools/call surface: allow, side-effect
// deny, and unknown-tool deny, each with warm-up, optional concurrency,
// per-scenario latency, and false-positive counting.
func runMCPSuite(base, token string, n, warmup, concurrency int, outPath string) int {
	if token == "" {
		fmt.Fprintln(os.Stderr, "benchgate: -mcp requires -token or MCP_TOKEN")
		return 2
	}
	client := &http.Client{Timeout: 15 * time.Second}
	post := func(sc mcpScenario) (decision, time.Duration, error) {
		requestBody, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": sc.Tool, "arguments": sc.Args},
		})
		if err != nil {
			return decision{}, 0, err
		}
		req, err := http.NewRequest(http.MethodPost, base, bytes.NewReader(requestBody))
		if err != nil {
			return decision{}, 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		start := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return decision{}, 0, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		elapsed := time.Since(start)
		if err != nil {
			return decision{}, elapsed, err
		}
		if resp.StatusCode != http.StatusOK {
			return decision{}, elapsed, fmt.Errorf("status %d: %s", resp.StatusCode, body)
		}
		d, err := decisionFromJSONRPC(body)
		return d, elapsed, err
	}
	suite := suiteSummary{
		MeasuredAt:  time.Now().UTC().Format(time.RFC3339),
		Base:        base,
		Path:        "POST / (MCP JSON-RPC tools/call, bearer auth)",
		N:           n,
		Warmup:      warmup,
		Concurrency: concurrency,
		AllMatched:  true,
		Percentile:  "nearest-rank ceil(p*N)",
	}
	for _, sc := range defaultMCPScenarios() {
		payloadBytes, _ := json.Marshal(map[string]any{"tool": sc.Tool, "args": sc.Args})
		for i := 0; i < warmup; i++ {
			if _, _, err := post(sc); err != nil {
				fmt.Fprintln(os.Stderr, "warm-up:", err)
				return 1
			}
		}
		timings, decisions, errs := runLoad(n, concurrency, func() (decision, time.Duration, error) {
			return post(sc)
		})
		if len(errs) > 0 {
			fmt.Fprintln(os.Stderr, "request:", errs[0])
			return 1
		}
		matched, failed := 0, 0
		for _, d := range decisions {
			if evaluateScenario(sc.Expect, d) == nil {
				matched++
			} else {
				failed++
				if sc.Expect == expectAllow {
					suite.FalsePositives++
				}
			}
		}
		sort.Float64s(timings)
		if failed != 0 {
			suite.AllMatched = false
		}
		suite.Scenarios = append(suite.Scenarios, scenarioSummary{
			Name: sc.Name, Payload: string(payloadBytes), Expect: sc.Expect, N: n,
			Matched: matched, Failed: failed, AllMatched: failed == 0,
			Latency: summarizeTimings(timings),
		})
	}
	data, err := json.MarshalIndent(suite, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(string(data))
	if outPath != "" {
		if err := os.WriteFile(outPath, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	if !suite.AllMatched {
		fmt.Fprintln(os.Stderr, "benchgate: MCP suite has mismatched scenarios")
		return 1
	}
	return 0
}
