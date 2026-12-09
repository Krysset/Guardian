package trace

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

const id = "4bf92f3577b34da6a3ce929d0e0e4736"

// Only a well-formed W3C traceparent gives a trace id: lower-case hex, no all-zero id, not version ff,
// exactly four fields.
//
// Covers: P9
func TestTraceparent(t *testing.T) {
	for h, want := range map[string]string{
		"00-" + id + "-00f067aa0ba902b7-01":                      id,
		"01-" + id + "-00f067aa0ba902b7-00":                      id,
		"ff-" + id + "-00f067aa0ba902b7-01":                      "",
		"00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01": "",
		"00-" + strings.ToUpper(id) + "-00f067aa0ba902b7-01":     "",
		"00-" + id + "-00f067aa0ba902b7-01-extra":                "",
		"00-" + id[:31] + "-00f067aa0ba902b7-01":                 "",
		"":                                                       "",
		id:                                                       "",
	} {
		if got := FromParent(h); got != want {
			t.Errorf("FromParent(%q) = %q, want %q", h, got, want)
		}
	}
	if Parent(context.Background()) != "" {
		t.Error("Parent without a trace must be empty")
	}
	p := Parent(With(context.Background(), id))
	if FromParent(p) != id || p == Parent(With(context.Background(), id)) {
		t.Errorf("Parent %q must continue the trace with a new span each time", p)
	}
	if a, b := New(), New(); len(a) != 32 || a == b || FromParent("00-"+a+"-00f067aa0ba902b7-01") != a {
		t.Errorf("New: %q %q", a, b)
	}
}

// Records logged with a context carry its trace id, and the caller's beside it; others carry neither.
//
// Covers: P9
func TestLogHandlerAddsTheTrace(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(LogHandler{slog.NewJSONHandler(&buf, nil)}).With("component", "x")
	ctx := WithCaller(With(context.Background(), id), "0123456789abcdef0123456789abcdef")
	log.InfoContext(ctx, "with")
	log.InfoContext(context.Background(), "without")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"trace_id":"`+id+`"`) ||
		!strings.Contains(lines[0], `"caller_trace_id":"0123456789abcdef0123456789abcdef"`) || strings.Contains(lines[1], "trace_id") {
		t.Errorf("log:\n%s", buf.String())
	}
}
