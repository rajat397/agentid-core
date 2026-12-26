package agentid

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeMCPStdioServer serves one MCP stdio session on r/w until the
// client disconnects. behavior selects a failure mode.
func fakeMCPStdioServer(t *testing.T, r io.Reader, w io.Writer, behavior string) {
	t.Helper()
	encoder := json.NewEncoder(w)
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
	for scanner.Scan() {
		var msg map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			t.Errorf("fake server: bad client message %q: %v", scanner.Text(), err)
			return
		}
		method := stringField(msg, "method")
		id := msg["id"]
		if id == nil {
			continue // notification
		}
		switch method {
		case "initialize":
			encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake", "version": "0"},
			}})
		case "tools/list":
			switch behavior {
			case "error":
				encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32603, "message": "boom"}})
			case "hang":
				return
			default:
				encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": toolsListFixture()})
			}
		default:
			encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	}
}

func TestFetchToolsListHandshake(t *testing.T) {
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	go func() {
		defer stdoutW.Close()
		fakeMCPStdioServer(t, stdinR, stdoutW, "ok")
	}()
	result, err := FetchToolsList(stdinW, stdoutR)
	stdinW.Close()
	if err != nil {
		t.Fatal(err)
	}
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) != 4 {
		t.Fatalf("tools = %#v", result["tools"])
	}
}

func TestFetchToolsListErrors(t *testing.T) {
	run := func(behavior string) error {
		stdinR, stdinW := io.Pipe()
		stdoutR, stdoutW := io.Pipe()
		go func() {
			defer stdoutW.Close()
			fakeMCPStdioServer(t, stdinR, stdoutW, behavior)
		}()
		_, err := FetchToolsList(stdinW, stdoutR)
		stdinW.Close()
		return err
	}
	if err := run("error"); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("jsonrpc error not propagated: %v", err)
	}
	if err := run("hang"); err == nil {
		t.Fatal("closed stream without tools/list response accepted")
	}
}

func TestDoctorDiscoverLiveCLI(t *testing.T) {
	dir := t.TempDir()
	outDir := filepath.Join(dir, "live")
	t.Setenv("AGENTID_MCP_HELPER", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	stdout, errOut, code := runCLI(t, "doctor", "--discover-live", "--trust-annotations", "--command", exe, "--server", "fake",
		"--out", outDir, "--", "-test.run=TestMCPHelperProcess", "--")
	if code != 0 {
		t.Fatalf("discover-live exit %d stdout=%s stderr=%s", code, stdout, errOut)
	}
	if !strings.Contains(stdout, "search_docs: read") {
		t.Fatalf("live classification summary missing:\n%s", stdout)
	}
	if _, err := os.Stat(filepath.Join(outDir, "tools.json")); err != nil {
		t.Fatalf("tools.json not written: %v", err)
	}
	if _, _, code := runCLI(t, "doctor", "--discover-live", "--trust-annotations", "--server", "fake", "--out", outDir); code != 2 {
		t.Fatalf("missing --command exit=%d want 2", code)
	}
}

// TestMCPHelperProcess is the re-exec target for TestDoctorDiscoverLiveCLI:
// when run as a child with AGENTID_MCP_HELPER=1 it behaves as a fake MCP
// stdio server; otherwise it is a no-op.
func TestMCPHelperProcess(t *testing.T) {
	if os.Getenv("AGENTID_MCP_HELPER") != "1" {
		return
	}
	fakeMCPStdioServer(t, os.Stdin, os.Stdout, "ok")
	os.Exit(0)
}

func TestFetchToolsListAnswersServerRequests(t *testing.T) {
	stdinR, stdinW := io.Pipe()
	stdoutR, stdoutW := io.Pipe()
	go func() {
		defer stdoutW.Close()
		encoder := json.NewEncoder(stdoutW)
		scanner := bufio.NewScanner(stdinR)
		scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
		for scanner.Scan() {
			var msg map[string]any
			json.Unmarshal(scanner.Bytes(), &msg)
			switch stringField(msg, "method") {
			case "initialize":
				encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": map[string]any{}})
			case "tools/list":
				// Server-initiated ping while the client waits for the list.
				encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": 99, "method": "ping"})
				if !scanner.Scan() {
					return
				}
				var reply map[string]any
				json.Unmarshal(scanner.Bytes(), &reply)
				if intValue(reply["id"]) != 99 {
					encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "error": map[string]any{"code": -32603, "message": "client did not answer ping"}})
					return
				}
				encoder.Encode(map[string]any{"jsonrpc": "2.0", "id": msg["id"], "result": toolsListFixture()})
			}
		}
	}()
	result, err := FetchToolsList(stdinW, stdoutR)
	stdinW.Close()
	if err != nil {
		t.Fatal(err)
	}
	if tools, _ := result["tools"].([]any); len(tools) != 4 {
		t.Fatalf("tools = %#v", result["tools"])
	}
}
