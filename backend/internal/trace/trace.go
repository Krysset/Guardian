// Package trace carries a trace id through what one request causes: its log lines, its answers, and the
// emails and back-channel logouts it queues. httpx.Trace gives each request one; this package has what
// every other package needs to read it, pass it on and log it. It imports nothing of Guardian's.
//
// A trace id is 32 lower-case hex digits, a W3C trace context's trace-id.
package trace

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"regexp"
)

type key struct{}

// callerKey holds the trace id a request arrived with (its traceparent), logged beside Guardian's own.
type callerKey struct{}

// WithCaller records the trace id the request arrived with.
func WithCaller(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, callerKey{}, id)
}

// Caller is the trace id the request arrived with, or "".
func Caller(ctx context.Context) string {
	id, _ := ctx.Value(callerKey{}).(string)
	return id
}

// New is a random trace id.
func New() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// With puts a trace id into a context: for work that started from a request and goes on without it (a
// queued email), or for a background job that should be traceable on its own.
func With(ctx context.Context, id string) context.Context { return context.WithValue(ctx, key{}, id) }

// ID is the context's trace id, or "".
func ID(ctx context.Context) string {
	id, _ := ctx.Value(key{}).(string)
	return id
}

// parentRe is a W3C traceparent: version, trace-id, parent-id, flags.
var parentRe = regexp.MustCompile(`^([0-9a-f]{2})-([0-9a-f]{32})-[0-9a-f]{16}-[0-9a-f]{2}$`)

// FromParent is the trace id of a valid traceparent header, or "".
func FromParent(h string) string {
	m := parentRe.FindStringSubmatch(h)
	if m == nil || m[1] == "ff" || m[2] == "00000000000000000000000000000000" {
		return ""
	}
	return m[2]
}

// Parent is a traceparent header that continues the context's trace with a new span (for requests
// Guardian sends, such as back-channel logouts), or "" without a trace.
func Parent(ctx context.Context) string {
	id := ID(ctx)
	if id == "" {
		return ""
	}
	span := make([]byte, 8)
	rand.Read(span)
	return "00-" + id + "-" + hex.EncodeToString(span) + "-01"
}

// LogHandler adds "trace_id" to every record logged with a context that has one (slog.InfoContext and the
// like), and "caller_trace_id" when the request arrived with a trace of its own. main wraps the process's
// handler in it.
type LogHandler struct{ slog.Handler }

func (h LogHandler) Handle(ctx context.Context, rec slog.Record) error {
	if id := ID(ctx); id != "" {
		rec.AddAttrs(slog.String("trace_id", id))
	}
	if id := Caller(ctx); id != "" {
		rec.AddAttrs(slog.String("caller_trace_id", id))
	}
	return h.Handler.Handle(ctx, rec)
}

func (h LogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return LogHandler{h.Handler.WithAttrs(attrs)}
}

func (h LogHandler) WithGroup(name string) slog.Handler { return LogHandler{h.Handler.WithGroup(name)} }
