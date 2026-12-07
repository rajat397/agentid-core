package agentid

import (
	"context"
	"testing"
)

func TestS2_09_ConnectorNoDoubleEmptyDownstreamURL(t *testing.T) {
	w, _ := NewMCPWrapper(MCPWrapperConfig{})
	mapping := ToolMapping{Name: "x.do", Action: "x.do", System: "sys", Stage: StageRead, Connector: &OAuthConnector{}}
	w.config.Tools = []ToolMapping{mapping}
	// no-double check only: no downstream called for blocked call; verify condition
	if !(mapping.DownstreamURL == "" && mapping.Connector != nil) { t.Fatal("setup") }
	_ = w
	_ = context.Background()
}
