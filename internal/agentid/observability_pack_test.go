package agentid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestObservabilityPackRendersAgainstRealRun(t *testing.T) {
	repoRoot := repoRoot(t)
	dashboardPath := filepath.Join(repoRoot, "observability", "grafana-dashboard.json")
	data, err := os.ReadFile(dashboardPath)
	if err != nil {
		t.Fatalf("dashboard missing: %v", err)
	}
	var dashboard map[string]any
	if err := json.Unmarshal(data, &dashboard); err != nil {
		t.Fatalf("dashboard not valid JSON: %v", err)
	}
	raw := string(data)
	if strings.Contains(raw, "_bucket") {
		t.Fatalf("dashboard references invented histogram bucket metric")
	}
	for _, metric := range []string{
		"agentid_decisions_total",
		"agentid_verification_failures_total",
		"agentid_status_age_seconds",
		"agentid_anchor_gaps",
		"agentid_adapter_healthy",
		"agentid_pep_latency_seconds",
	} {
		if !strings.Contains(raw, metric) {
			t.Fatalf("dashboard does not reference %s", metric)
		}
	}
	// Real run: wrapper records decisions and failures, then renders.
	m := NewMetrics()
	m.RecordDecision("allow")
	m.RecordDecision("deny")
	m.RecordVerificationFailure()
	m.SetStatusAge(42)
	m.SetAnchorGaps(1)
	m.SetAdapterHealth("mcp", true)
	m.RecordLatency(0)
	rendered := string(m.Render())
	for _, metric := range []string{
		"agentid_decisions_total",
		"agentid_verification_failures_total",
		"agentid_status_age_seconds",
		"agentid_anchor_gaps",
		"agentid_adapter_healthy",
		"agentid_pep_latency_seconds",
	} {
		if !strings.Contains(rendered, metric) {
			t.Fatalf("real render missing %s", metric)
		}
	}
	alertsPath := filepath.Join(repoRoot, "observability", "alerts.yaml")
	alertsData, err := os.ReadFile(alertsPath)
	if err != nil {
		t.Fatalf("alerts missing: %v", err)
	}
	if strings.Contains(string(alertsData), "_bucket") {
		t.Fatalf("alerts reference invented bucket metric")
	}
}
