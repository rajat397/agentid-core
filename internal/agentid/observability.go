package agentid

import (
	"bytes"
	"fmt"
	"sort"
	"sync"
	"time"
)

// Metrics is a small, dependency-free observability surface for a self-hosted PEP.
type Metrics struct {
	mu                   sync.Mutex
	decisions            map[string]int64
	verificationFailures int64
	statusAgeSeconds     float64
	bundleAgeSeconds     float64
	reloadSuccesses      int64
	reloadFailures       int64
	anchorGaps           int64
	budgetUnresolved     int64
	adapterHealth        map[string]bool
	latencySumSeconds    float64
	latencyCount         int64
	latencyByOutcome     map[string]*latencyAgg
	downstreamLatency    latencyAgg
	approvalCreated      int64
	approvalDeduplicated int64
}

func (w *MCPWrapper) recordVerificationFailure() {
	if w != nil && w.metrics != nil {
		w.metrics.RecordVerificationFailure()
	}
}

func NewMetrics() *Metrics {
	return &Metrics{
		decisions:     map[string]int64{},
		adapterHealth: map[string]bool{},
	}
}

func (m *Metrics) RecordDecision(outcome string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.decisions[outcome]++
}

func (m *Metrics) RecordVerificationFailure() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verificationFailures++
}

func (m *Metrics) SetStatusAge(seconds float64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.statusAgeSeconds = seconds
}

func (m *Metrics) SetBundleAge(seconds float64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bundleAgeSeconds = seconds
}

// RecordReload accounts one configuration reload attempt: success means the
// new configuration passed every gate and is serving; failure means it was
// refused and the previous one still serves.
func (m *Metrics) RecordReload(success bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if success {
		m.reloadSuccesses++
	} else {
		m.reloadFailures++
	}
}

func (m *Metrics) SetAnchorGaps(count int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.anchorGaps = count
}

// SetBudgetUnresolved records holds kept charged without a decision: they are
// neither committed nor released, so an operator must resolve them.
func (m *Metrics) SetBudgetUnresolved(count int64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.budgetUnresolved = count
}

func (m *Metrics) SetAdapterHealth(name string, healthy bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.adapterHealth[name] = healthy
}

// RecordApprovalRequest accounts one approval request outcome (created vs
// deduplicated against an existing open request, P7-R10).
func (m *Metrics) RecordApprovalRequest(created bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if created {
		m.approvalCreated++
	} else {
		m.approvalDeduplicated++
	}
}

func (m *Metrics) RecordLatency(duration time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.latencySumSeconds += duration.Seconds()
	m.latencyCount++
}

type latencyAgg struct {
	sumSeconds float64
	count      int64
}

// RecordDecisionLatency records total decision-path latency by outcome
// (P18-R02: deny path measured separately from allow/downstream time).
func (m *Metrics) RecordDecisionLatency(outcome string, duration time.Duration) {
	m.RecordLatency(duration)
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.latencyByOutcome == nil {
		m.latencyByOutcome = map[string]*latencyAgg{}
	}
	agg := m.latencyByOutcome[outcome]
	if agg == nil {
		agg = &latencyAgg{}
		m.latencyByOutcome[outcome] = agg
	}
	agg.sumSeconds += duration.Seconds()
	agg.count++
}

// RecordDownstreamLatency records downstream execution time separately
// from decision latency (P18-R02: never merged into the deny number).
func (m *Metrics) RecordDownstreamLatency(duration time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.downstreamLatency.sumSeconds += duration.Seconds()
	m.downstreamLatency.count++
}

func (m *Metrics) Render() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()

	var out bytes.Buffer
	outcomes := make([]string, 0, len(m.decisions))
	for outcome := range m.decisions {
		outcomes = append(outcomes, outcome)
	}
	sort.Strings(outcomes)
	for _, outcome := range outcomes {
		fmt.Fprintf(&out, "agentid_decisions_total{outcome=%q} %d\n", outcome, m.decisions[outcome])
	}
	fmt.Fprintf(&out, "agentid_verification_failures_total %d\n", m.verificationFailures)
	fmt.Fprintf(&out, "agentid_status_age_seconds %g\n", m.statusAgeSeconds)
	fmt.Fprintf(&out, "agentid_bundle_age_seconds %g\n", m.bundleAgeSeconds)
	fmt.Fprintf(&out, "agentid_config_reloads_total{result=\"success\"} %d\n", m.reloadSuccesses)
	fmt.Fprintf(&out, "agentid_config_reloads_total{result=\"failure\"} %d\n", m.reloadFailures)
	fmt.Fprintf(&out, "agentid_anchor_gaps %d\n", m.anchorGaps)
	fmt.Fprintf(&out, "agentid_budget_unresolved %d\n", m.budgetUnresolved)

	adapters := make([]string, 0, len(m.adapterHealth))
	for adapter := range m.adapterHealth {
		adapters = append(adapters, adapter)
	}
	sort.Strings(adapters)
	for _, adapter := range adapters {
		value := 0
		if m.adapterHealth[adapter] {
			value = 1
		}
		fmt.Fprintf(&out, "agentid_adapter_healthy{adapter=%q} %d\n", adapter, value)
	}
	fmt.Fprintf(&out, "agentid_approval_requests_total{result=\"created\"} %d\n", m.approvalCreated)
	fmt.Fprintf(&out, "agentid_approval_requests_total{result=\"deduplicated\"} %d\n", m.approvalDeduplicated)
	fmt.Fprintf(&out, "agentid_pep_latency_seconds_sum %g\n", m.latencySumSeconds)
	fmt.Fprintf(&out, "agentid_pep_latency_seconds_count %d\n", m.latencyCount)
	outcomeNames := make([]string, 0, len(m.latencyByOutcome))
	for outcome := range m.latencyByOutcome {
		outcomeNames = append(outcomeNames, outcome)
	}
	sort.Strings(outcomeNames)
	for _, outcome := range outcomeNames {
		agg := m.latencyByOutcome[outcome]
		fmt.Fprintf(&out, "agentid_decision_latency_seconds_sum{outcome=%q} %g\n", outcome, agg.sumSeconds)
		fmt.Fprintf(&out, "agentid_decision_latency_seconds_count{outcome=%q} %d\n", outcome, agg.count)
	}
	fmt.Fprintf(&out, "agentid_downstream_latency_seconds_sum %g\n", m.downstreamLatency.sumSeconds)
	fmt.Fprintf(&out, "agentid_downstream_latency_seconds_count %d\n", m.downstreamLatency.count)
	return out.Bytes()
}
