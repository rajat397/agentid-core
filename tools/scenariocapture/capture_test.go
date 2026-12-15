package main

import (
	"strings"
	"testing"
)

func TestSanitizeTerminalText(t *testing.T) {
	cases := map[string]string{
		"plain":                    "plain",
		"colors":                   "\x1b[31mred\x1b[0m text",
		"progress overwrites":      "loading 10%\rloading 50%\rdone\n",
		"cursor moves":             "\x1b[2K\x1b[1Gclean",
		"osc title":                "\x1b]0;title\x07visible",
		"backspace":                "abc\bX",
		"no trailing newline kept": "tail",
	}
	want := map[string]string{
		"plain":                    "plain",
		"colors":                   "red text",
		"progress overwrites":      "done\n",
		"cursor moves":             "clean",
		"osc title":                "visible",
		"backspace":                "abX",
		"no trailing newline kept": "tail",
	}
	for name, input := range cases {
		if got := sanitizeTerminalText(input); got != want[name] {
			t.Fatalf("%s: sanitize(%q) = %q want %q", name, input, got, want[name])
		}
	}
}

func TestParseScriptTiming(t *testing.T) {
	// script -T format: "<delay seconds> <bytes>" per chunk.
	timing := "0.10 4\n0.20 5\n0.30 6\n"
	output := "ab\ncd\nef\n"
	lines := parseScriptTiming([]byte(timing), []byte(output))
	if len(lines) != 3 {
		t.Fatalf("lines = %+v", lines)
	}
	wantTimes := []float64{0.1, 0.3, 0.3} // last chunk clamps at EOF
	wantText := []string{"ab", "cd", "ef"}
	for i, line := range lines {
		if line.Text != wantText[i] {
			t.Fatalf("line %d text = %q want %q", i, line.Text, wantText[i])
		}
		if diff := line.Time - wantTimes[i]; diff > 0.001 || diff < -0.001 {
			t.Fatalf("line %d time = %v want %v", i, line.Time, wantTimes[i])
		}
	}
	// A partial final line is kept with the last time.
	partial := parseScriptTiming([]byte("0.10 2\n"), []byte("hi"))
	if len(partial) != 1 || partial[0].Text != "hi" {
		t.Fatalf("partial = %+v", partial)
	}
}

func TestRenderReplayHTML(t *testing.T) {
	lines := []timedLine{{Text: "first", Time: 0.5}, {Text: "second <b>&", Time: 2.0}}
	html := renderReplayHTML("demo", lines, 6)
	for _, want := range []string{"demo", "data-time", "first", "second", "&lt;b&gt;&amp;", "?t="} {
		if !strings.Contains(html, want) {
			t.Fatalf("replay html missing %q:\n%s", want, html)
		}
	}
	if strings.Contains(html, "second <b>&") {
		t.Fatal("replay html must escape terminal text")
	}
}

func TestFrameTimes(t *testing.T) {
	lines := []timedLine{{Time: 0.2}, {Time: 1.0}, {Time: 2.4}}
	times := frameTimes(lines, 4, 1.0) // fps 4, 1s tail, starts at 0
	if len(times) < 10 {
		t.Fatalf("frames = %v", times)
	}
	if times[0] != 0 {
		t.Fatalf("first frame = %v", times[0])
	}
	last := times[len(times)-1]
	if 3.4-last >= 1.0/4 || last > 3.4 {
		t.Fatalf("last frame = %v, want the last step <= 3.4 (2.4 + 1s tail)", last)
	}
}
