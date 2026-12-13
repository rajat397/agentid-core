package main

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPercentileNearestRank(t *testing.T) {
	values := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	if got := percentile(values, 0.50); got != 5 {
		t.Fatalf("p50 = %v want 5", got)
	}
	if got := percentile(values, 0.95); got != 10 {
		t.Fatalf("p95 = %v want 10", got)
	}
	if got := percentile(nil, 0.95); got != 0 {
		t.Fatalf("empty percentile = %v", got)
	}
}

func TestEvaluateScenario(t *testing.T) {
	cases := []struct {
		name   string
		expect string
		d      decision
		ok     bool
	}{
		{"deny matched", expectDeny, decision{Allow: false, ReceiptID: "rcp_x"}, true},
		{"deny without receipt", expectDeny, decision{Allow: false}, false},
		{"deny but allowed", expectDeny, decision{Allow: true, ReceiptID: "rcp_x"}, false},
		{"allow matched", expectAllow, decision{Allow: true}, true},
		{"allow falsely denied", expectAllow, decision{Allow: false, ReceiptID: "rcp_x"}, false},
		{"unknown expectation", "magic", decision{Allow: true}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := evaluateScenario(tc.expect, tc.d) == nil; got != tc.ok {
				t.Fatalf("evaluateScenario(%q) ok = %v want %v", tc.expect, got, tc.ok)
			}
		})
	}
}

func TestSummarizeTimings(t *testing.T) {
	timings := []float64{1, 2, 3, 4}
	s := summarizeTimings(timings)
	if s.P50Ms != 2 || s.P95Ms != 4 || s.MaxMs != 4 || s.MeanMs != 2.5 {
		t.Fatalf("summary = %+v", s)
	}
}

func TestRunLoadConcurrent(t *testing.T) {
	var calls atomic.Int64
	request := func() (decision, time.Duration, error) {
		calls.Add(1)
		return decision{Allow: true}, time.Millisecond, nil
	}
	timings, decisions, errs := runLoad(20, 4, request)
	if len(timings) != 20 || len(decisions) != 20 || len(errs) != 0 {
		t.Fatalf("results = %d timings, %d decisions, %d errs", len(timings), len(decisions), len(errs))
	}
	if calls.Load() != 20 {
		t.Fatalf("request calls = %d want 20", calls.Load())
	}
	for _, d := range decisions {
		if !d.Allow {
			t.Fatalf("decision = %+v", d)
		}
	}
	// Errors are collected, never dropped.
	failing := func() (decision, time.Duration, error) { return decision{}, time.Millisecond, errAlways }
	_, _, gotErrs := runLoad(3, 2, failing)
	if len(gotErrs) != 3 {
		t.Fatalf("errs = %d want 3", len(gotErrs))
	}
	// Concurrency below 1 clamps to sequential.
	_, decisions, _ = runLoad(2, 0, request)
	if len(decisions) != 2 {
		t.Fatalf("clamped run decisions = %d", len(decisions))
	}
}

var errAlways = errors.New("always fails")
