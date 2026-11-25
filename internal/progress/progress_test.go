package progress

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestDisabledDoesNotWrite(t *testing.T) {
	var buf bytes.Buffer
	tracker := New(&buf, "never")
	tracker.StartPhase("Phase", 4)
	tracker.Advance(2)
	tracker.Logf("hello")
	tracker.EndPhase()
	tracker.Close()
	if buf.Len() != 0 {
		t.Fatalf("disabled tracker wrote output: %q", buf.String())
	}
}

func TestMilestonesAndCompletion(t *testing.T) {
	var buf bytes.Buffer
	tracker := New(&buf, "always")
	if !tracker.Enabled() {
		t.Fatal("always mode must be enabled")
	}
	tracker.StartPhase("Realm enumeration", 4)
	tracker.Advance(1)
	tracker.Logf("found: 1 | last: demo")
	tracker.Advance(3)
	tracker.EndPhase()
	tracker.Close()
	out := buf.String()
	for _, want := range []string{
		"[Realm enumeration] started (0/4)",
		"[Realm enumeration] 25% (1/4)",
		"found: 1 | last: demo",
		"[Realm enumeration] complete (4/4)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func TestEnabledModes(t *testing.T) {
	if Enabled("always", io.Discard) != true {
		t.Fatal("always should be enabled")
	}
	if Enabled("never", io.Discard) != false {
		t.Fatal("never should be disabled")
	}
	if Enabled("auto", io.Discard) != false {
		t.Fatal("auto should be disabled for a non-TTY writer")
	}
}
