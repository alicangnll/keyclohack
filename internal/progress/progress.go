// Package progress renders live progress for long-running scan phases.
//
// The tracker writes to stderr: an animated single-line bar on a TTY, and
// milestone lines (0/25/50/75/100%) when stderr is redirected, which keeps CI
// logs readable. Progress is enabled in "auto" mode only for TTYs.
package progress

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	ModeAuto   = "auto"
	ModeAlways = "always"
	ModeNever  = "never"

	barWidth      = 20
	minRenderGap  = 90 * time.Millisecond
	milestoneStep = 25
)

// Tracker renders one progress phase at a time.
type Tracker struct {
	mu   sync.Mutex
	out  io.Writer
	mode string

	enabled bool
	tty     bool

	phase   string
	total   int
	done    int
	detail  string
	started time.Time

	lastRender time.Time
	lastMile   int
	closed     bool
}

// Enabled reports whether progress output would be enabled for mode and out.
func Enabled(mode string, out io.Writer) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case ModeAlways:
		return true
	case ModeNever:
		return false
	}
	return isTTY(out)
}

// New creates a tracker. A nil writer defaults to stderr.
func New(out io.Writer, mode string) *Tracker {
	if out == nil {
		out = os.Stderr
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != ModeAlways && mode != ModeNever {
		mode = ModeAuto
	}
	return &Tracker{
		out:      out,
		mode:     mode,
		enabled:  Enabled(mode, out),
		tty:      isTTY(out),
		lastMile: -1,
	}
}

func isTTY(out io.Writer) bool {
	file, ok := out.(*os.File)
	if !ok {
		return false
	}
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// Enabled reports whether this tracker will render anything.
func (t *Tracker) Enabled() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.enabled && !t.closed
}

// IsTTY reports whether the output supports animated updates.
func (t *Tracker) IsTTY() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.tty
}

// StartPhase starts (or replaces) the current phase.
func (t *Tracker) StartPhase(name string, total int) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.closed {
		return
	}
	if t.phase != "" {
		t.finishLocked()
	}
	t.phase = strings.TrimSpace(name)
	t.total = total
	t.done = 0
	t.detail = ""
	t.started = time.Now()
	t.lastRender = time.Time{}
	t.lastMile = -1
	if t.tty {
		t.renderLocked(true)
	} else if t.total > 0 {
		fmt.Fprintf(t.out, "[%s] started (0/%d)\n", t.phase, t.total)
	} else {
		fmt.Fprintf(t.out, "[%s] started\n", t.phase)
	}
}

// Advance increments the current phase by n.
func (t *Tracker) Advance(n int) {
	if t == nil || n <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.closed || t.phase == "" {
		return
	}
	t.done += n
	if t.total > 0 && t.done > t.total {
		t.done = t.total
	}
	t.renderLocked(false)
}

// SetDetail sets the free-form line shown after the bar.
func (t *Tracker) SetDetail(format string, args ...any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.closed || t.phase == "" {
		return
	}
	t.detail = fmt.Sprintf(format, args...)
	t.renderLocked(false)
}

// EndPhase finishes the current phase and returns the cursor to a new line.
func (t *Tracker) EndPhase() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.closed || t.phase == "" {
		return
	}
	t.finishLocked()
}

func (t *Tracker) finishLocked() {
	if t.tty {
		t.renderLocked(true)
		fmt.Fprintln(t.out)
	} else {
		line := fmt.Sprintf("[%s] complete", t.phase)
		if t.total > 0 {
			line = fmt.Sprintf("[%s] complete (%d/%d)", t.phase, t.done, t.total)
		}
		if t.detail != "" {
			line += " | " + t.detail
		}
		fmt.Fprintln(t.out, line)
	}
	t.phase = ""
	t.detail = ""
}

// Logf prints a milestone line, clearing the animated bar first on a TTY.
func (t *Tracker) Logf(format string, args ...any) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.enabled || t.closed {
		return
	}
	if t.tty && t.phase != "" {
		fmt.Fprint(t.out, "\r\x1b[2K")
	}
	fmt.Fprintf(t.out, format+"\n", args...)
	if t.tty && t.phase != "" {
		t.lastRender = time.Time{}
		t.renderLocked(true)
	}
}

// Close finishes any active phase and stops rendering.
func (t *Tracker) Close() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return
	}
	if t.enabled && t.phase != "" {
		t.finishLocked()
	}
	t.closed = true
}

func (t *Tracker) renderLocked(force bool) {
	if t.phase == "" {
		return
	}
	if !force && time.Since(t.lastRender) < minRenderGap {
		return
	}
	pct := -1
	if t.total > 0 {
		pct = t.done * 100 / t.total
	}
	if t.tty {
		line := t.formatTTY(pct)
		fmt.Fprintf(t.out, "\r\x1b[2K%s", line)
		t.lastRender = time.Now()
		return
	}
	if pct < 0 || pct >= 100 {
		return
	}
	milestone := pct / milestoneStep * milestoneStep
	if milestone <= t.lastMile {
		return
	}
	t.lastMile = milestone
	line := fmt.Sprintf("[%s] %d%% (%d/%d)", t.phase, milestone, t.done, t.total)
	if t.detail != "" {
		line += " | " + t.detail
	}
	fmt.Fprintln(t.out, line)
}

func (t *Tracker) formatTTY(pct int) string {
	bar := strings.Repeat(" ", barWidth)
	if pct >= 0 {
		filled := pct * barWidth / 100
		if filled > barWidth {
			filled = barWidth
		}
		bar = strings.Repeat("=", filled) + strings.Repeat(" ", barWidth-filled)
	}
	percent := "  ?%"
	if pct >= 0 {
		percent = fmt.Sprintf("%3d%%", pct)
	}
	counts := ""
	if t.total > 0 {
		counts = fmt.Sprintf(" %d/%d", t.done, t.total)
	}
	eta := ""
	if pct > 0 && pct < 100 && t.total > 0 {
		elapsed := time.Since(t.started)
		remaining := elapsed * time.Duration(t.total-t.done) / time.Duration(t.done)
		if remaining > time.Second {
			eta = " ETA " + remaining.Round(time.Second).String()
		}
	}
	line := fmt.Sprintf("[%s] [%s] %s%s", t.phase, bar, percent, counts)
	if eta != "" {
		line += eta
	}
	if t.detail != "" {
		line += " | " + t.detail
	}
	return line
}
