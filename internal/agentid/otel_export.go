package agentid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"
)

// OTLPExporter POSTs decision spans in OTLP/JSON to a collector endpoint
// (design §4.12). Emission is best-effort: export failures never affect
// gate decisions. Attribute projection reuses SpanAttributes (OTel
// DEVELOPMENT schema) plus agentid.receipt_id when a receipt exists.
type OTLPExporter struct {
	Endpoint string
	Client   *http.Client
}

// ExportSpan posts one span for a decision. trace carries the W3C ids +
// authority hash written as traceState.
func (e *OTLPExporter) ExportSpan(attrs AgentSpanAttributes, trace TraceContext, receiptID string) error {
	if e == nil || e.Endpoint == "" {
		return fmt.Errorf("otlp exporter not configured")
	}
	values := SpanAttributes(attrs)
	if receiptID != "" {
		values["agentid.receipt_id"] = receiptID
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	attributes := make([]any, 0, len(keys))
	for _, k := range keys {
		attributes = append(attributes, map[string]any{
			"key":   k,
			"value": map[string]any{"stringValue": fmt.Sprint(values[k])},
		})
	}
	now := time.Now().UTC()
	span := map[string]any{
		"traceId":           trace.TraceID,
		"spanId":            trace.SpanID,
		"traceState":        trace.Tracestate(),
		"name":              attrs.Operation,
		"startTimeUnixNano": fmt.Sprint(now.UnixNano()),
		"endTimeUnixNano":   fmt.Sprint(now.UnixNano()),
		"attributes":        attributes,
	}
	payload := map[string]any{
		"resourceSpans": []any{
			map[string]any{
				"resource": map[string]any{"attributes": []any{
					map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "agentid"}},
				}},
				"scopeSpans": []any{
					map[string]any{
						"scope": map[string]any{"name": "agentid"},
						"spans": []any{span},
					},
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := e.Client
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Second}
	}
	resp, err := client.Post(e.Endpoint, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("otlp export HTTP %d", resp.StatusCode)
	}
	return nil
}
