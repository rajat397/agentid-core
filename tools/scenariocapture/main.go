// Command scenariocapture records a scenario's terminal session and renders it
// into a replay video plus key screenshots under
// intent-work/scenario-media/<name>/.
//
// Headless-first: script(1) provides a real PTY for the recording, headless
// Chrome renders the replay frames, and ffmpeg encodes them. No GUI window is
// required (this environment cannot create one), and no external Go module is
// used.
//
// Usage:
//
//	go run ./tools/scenariocapture -name 01-git-mcp -script intent-work/scenario-media/01-git-mcp/demo.sh
package main

import (
	"flag"
	"fmt"
	"html"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type timedLine struct {
	Text string
	Time float64
}

func main() {
	name := flag.String("name", "", "scenario name (media folder under -out)")
	scriptPath := flag.String("script", "", "shell script to record")
	outRoot := flag.String("out", "intent-work/scenario-media", "media root")
	width := flag.Int("width", 1280, "frame width")
	height := flag.Int("height", 720, "frame height")
	fps := flag.Int("fps", 4, "frames per second")
	tail := flag.Float64("tail", 2.0, "seconds to hold the final frame")
	noVideo := flag.Bool("no-video", false, "record and screenshot only (skip frame rendering)")
	flag.Parse()
	if *name == "" || *scriptPath == "" {
		fmt.Fprintln(os.Stderr, "usage: scenariocapture -name NAME -script FILE [-out ROOT] [-width W] [-height H] [-fps N] [-tail S] [-no-video]")
		os.Exit(2)
	}
	if err := run(*name, *scriptPath, *outRoot, *width, *height, *fps, *tail, *noVideo); err != nil {
		fmt.Fprintln(os.Stderr, "scenariocapture:", err)
		os.Exit(1)
	}
}

func run(name, scriptPath, outRoot string, width, height, fps int, tail float64, noVideo bool) error {
	absScript, err := filepath.Abs(scriptPath)
	if err != nil {
		return err
	}
	if _, err := os.Stat(absScript); err != nil {
		return fmt.Errorf("demo script: %w", err)
	}
	// Absolute paths throughout: Chrome resolves a relative --screenshot
	// path unpredictably, and script(1)/ffmpeg inherit the cwd.
	absRoot, err := filepath.Abs(outRoot)
	if err != nil {
		return err
	}
	dir := filepath.Join(absRoot, name)
	framesDir := filepath.Join(dir, "frames")
	shotsDir := filepath.Join(dir, "screenshots")
	for _, d := range []string{framesDir, shotsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	sessionLog := filepath.Join(dir, "session.log")
	timingLog := filepath.Join(dir, "timing.log")
	// script(1): real PTY, child exit code propagated (-e), timing per chunk.
	record := exec.Command("script", "-q", "-e", "-c", "bash "+absScript, "-T", timingLog, "-O", sessionLog, "/dev/null")
	record.Stdout = os.Stdout
	record.Stderr = os.Stderr
	if err := record.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "scenariocapture: recorded session exited with %v (continuing with what was captured)\n", err)
	}
	timing, err := os.ReadFile(timingLog)
	if err != nil {
		return fmt.Errorf("timing log: %w", err)
	}
	output, err := os.ReadFile(sessionLog)
	if err != nil {
		return fmt.Errorf("session log: %w", err)
	}
	lines := parseScriptTiming(timing, output)
	if len(lines) == 0 {
		return fmt.Errorf("session produced no output")
	}
	replayPath := filepath.Join(dir, "replay.html")
	if err := os.WriteFile(replayPath, []byte(renderReplayHTML(name, lines, 100)), 0o644); err != nil {
		return err
	}
	frames := 0
	if !noVideo {
		chrome, err := exec.LookPath("google-chrome")
		if err != nil {
			return fmt.Errorf("google-chrome not found (needed to render frames): %w", err)
		}
		times := frameTimes(lines, fps, tail)
		for i, at := range times {
			framePath := filepath.Join(framesDir, fmt.Sprintf("frame_%04d.png", i))
			target := fmt.Sprintf("file://%s?t=%.2f", replayPath, at)
			shot := exec.Command(chrome, "--headless", "--disable-gpu", "--hide-scrollbars",
				"--window-size="+strconv.Itoa(width)+","+strconv.Itoa(height),
				"--virtual-time-budget=500", "--screenshot="+framePath, target)
			if out, err := shot.CombinedOutput(); err != nil {
				return fmt.Errorf("chrome frame %d: %w: %s", i, err, strings.TrimSpace(string(out)))
			}
			frames++
		}
		videoPath := filepath.Join(dir, "replay.mp4")
		encode := exec.Command("ffmpeg", "-y", "-loglevel", "error",
			"-framerate", strconv.Itoa(fps), "-i", filepath.Join(framesDir, "frame_%04d.png"),
			"-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags", "+faststart", videoPath)
		if out, err := encode.CombinedOutput(); err != nil {
			return fmt.Errorf("ffmpeg: %w: %s", err, strings.TrimSpace(string(out)))
		}
		// Key screenshots: first, middle and last rendered frames.
		for label, index := range map[string]int{"first": 0, "middle": frames / 2, "last": frames - 1} {
			data, err := os.ReadFile(filepath.Join(framesDir, fmt.Sprintf("frame_%04d.png", index)))
			if err == nil {
				_ = os.WriteFile(filepath.Join(shotsDir, label+".png"), data, 0o644)
			}
		}
	}
	readme := fmt.Sprintf(`# %s - capture artifacts

Recorded %s by `+"`tools/scenariocapture`"+`.

- `+"`session.log`"+`: raw PTY transcript (ANSI included)
- `+"`timing.log`"+`: per-chunk timing from script(1)
- `+"`replay.html`"+`: terminal replay (?t=SECONDS reveals lines up to that time)
- `+"`replay.mp4`"+`: encoded replay (%d frames at %d fps, %dx%d)
- `+"`screenshots/`"+`: first/middle/last frames

Reproduce:

    go run ./tools/scenariocapture -name %s -script %s

Honesty: this is a rendered replay of the real recorded terminal session, not a
literal desktop screen capture (no GUI window can be created in this
environment). It shows what the run printed; no certification is claimed and
no guarantee is made.
`, name, dateTimeNow().Format("2006-01-02T15:04:05Z"), frames, fps, width, height, name, scriptPath)
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(readme), 0o644); err != nil {
		return err
	}
	fmt.Printf("captured %s: %d lines, %d frames -> %s\n", name, len(lines), frames, dir)
	return nil
}

func dateTimeNow() time.Time { return time.Now().UTC() }

// sanitizeTerminalText strips ANSI escape sequences and applies carriage
// return / backspace overwrites so a raw PTY transcript reads like the final screen.
func sanitizeTerminalText(input string) string {
	var out []rune
	i := 0
	skipEscape := func() {
		// i points at ESC
		i++
		if i >= len(input) {
			return
		}
		switch input[i] {
		case '[': // CSI: until a final byte 0x40-0x7e
			i++
			for i < len(input) && !(input[i] >= 0x40 && input[i] <= 0x7e) {
				i++
			}
			i++ // consume final byte
		case ']': // OSC: until BEL or ST
			i++
			for i < len(input) {
				if input[i] == 0x07 {
					i++
					break
				}
				if input[i] == 0x1b && i+1 < len(input) && input[i+1] == '\\' {
					i += 2
					break
				}
				i++
			}
		default:
			i++ // two-byte escape
		}
	}
	for i < len(input) {
		c := input[i]
		switch c {
		case 0x1b:
			skipEscape()
		case '\r':
			for len(out) > 0 && out[len(out)-1] != '\n' {
				out = out[:len(out)-1]
			}
			i++
		case '\b':
			if len(out) > 0 && out[len(out)-1] != '\n' {
				out = out[:len(out)-1]
			}
			i++
		case '\n':
			out = append(out, '\n')
			i++
		default:
			if c < 0x20 && c != '\t' {
				i++
				continue
			}
			out = append(out, rune(c))
			i++
		}
	}
	return string(out)
}

// parseScriptTiming turns script(1) timing + raw output into lines with the
// time at which each line finished arriving (the final partial line keeps
// the last time).
func parseScriptTiming(timing, output []byte) []timedLine {
	type chunk struct {
		at  float64
		end int
	}
	var chunks []chunk
	total := 0.0
	offset := 0
	for _, raw := range strings.Split(strings.TrimSpace(string(timing)), "\n") {
		fields := strings.Fields(raw)
		if len(fields) != 2 {
			continue
		}
		delay, err1 := strconv.ParseFloat(fields[0], 64)
		size, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil || size < 0 {
			continue
		}
		total += delay
		offset += size
		if offset > len(output) {
			offset = len(output)
		}
		chunks = append(chunks, chunk{at: total, end: offset})
	}
	if len(chunks) == 0 {
		return nil
	}
	timeAt := func(index int) float64 {
		for _, ch := range chunks {
			if index < ch.end {
				return ch.at
			}
		}
		return chunks[len(chunks)-1].at
	}
	var lines []timedLine
	start := 0
	raw := string(output)
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\n' {
			continue
		}
		text := sanitizeTerminalText(raw[start : i+1])
		text = strings.TrimSuffix(text, "\n")
		lines = append(lines, timedLine{Text: text, Time: timeAt(i)})
		start = i + 1
	}
	if start < len(raw) {
		lines = append(lines, timedLine{Text: sanitizeTerminalText(raw[start:]), Time: timeAt(len(raw) - 1)})
	}
	return lines
}

// renderReplayHTML writes a terminal-style page; ?t=SECONDS reveals every
// line that had arrived by then (default: all).
func renderReplayHTML(title string, lines []timedLine, cols int) string {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n")
	b.WriteString("<title>" + html.EscapeString(title) + " - replay</title>\n")
	b.WriteString("<style>\n")
	b.WriteString("body{margin:0;background:#0d1117;color:#c9d1d9;font:16px/1.45 'DejaVu Sans Mono',monospace;}\n")
	b.WriteString(".bar{padding:10px 16px;background:#161b22;border-bottom:1px solid #30363d;color:#8b949e;}\n")
	b.WriteString(".term{padding:18px 20px;white-space:pre-wrap;word-break:break-word;}\n")
	b.WriteString(".line{display:block;min-height:1.45em;}\n")
	b.WriteString("</style></head><body>\n")
	b.WriteString("<div class=\"bar\">" + html.EscapeString(title) + " &middot; rendered terminal replay &middot; append ?t=SECONDS to reveal lines up to that time</div>\n")
	b.WriteString("<div class=\"term\" id=\"term\">\n")
	for _, line := range lines {
		b.WriteString(fmt.Sprintf("<span class=\"line\" data-time=\"%.3f\">%s</span>\n", line.Time, html.EscapeString(line.Text)))
	}
	b.WriteString("</div>\n<script>\n")
	b.WriteString("const at = parseFloat(new URLSearchParams(location.search).get('t') || '1e9');\n")
	b.WriteString("for (const el of document.querySelectorAll('.line')) {\n")
	b.WriteString("  if (parseFloat(el.dataset.time) <= at) el.style.display = 'block'; else el.style.display = 'none';\n")
	b.WriteString("}\n</script>\n</body></html>\n")
	return b.String()
}

// frameTimes returns the video timestamps: 0 to the last line plus tail, at fps.
func frameTimes(lines []timedLine, fps int, tail float64) []float64 {
	if len(lines) == 0 || fps <= 0 {
		return nil
	}
	last := lines[len(lines)-1].Time + tail
	step := 1.0 / float64(fps)
	var times []float64
	for at := 0.0; at <= last; at += step {
		times = append(times, at)
	}
	sort.Float64s(times)
	return times
}
