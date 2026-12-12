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
	flag.Parse()
	if *n <= 0 || *warmup < 0 {
		fmt.Fprintln(os.Stderr, "benchgate: --n must be > 0 and --warmup >= 0")
		os.Exit(2)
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
}
