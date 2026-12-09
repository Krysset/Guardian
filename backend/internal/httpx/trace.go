package httpx

import (
	"context"
	"net/http"

	"guardian/internal/trace"
)

// Every request gets a trace id (package trace). It ties together what one request leaves behind: the
// X-Trace-Id response header, "trace_id" in every log line written with the request's context, in API
// errors and on error pages (where people see it as the reference to give an administrator), and in the
// emails and back-channel logouts the request caused.
//
// Guardian always makes its own trace id: anyone can send a traceparent, and a reference that a client
// chose would not be Guardian's to vouch for. A request that arrives with a valid traceparent (from a
// gateway or an app that traces) has that trace id logged beside Guardian's, as caller_trace_id, so the
// caller's trace still finds Guardian's lines.

// TraceHeader is the response header with the request's trace id.
const TraceHeader = "X-Trace-Id"

// Trace gives the request a new trace id, in its context and the response header, and keeps the caller's
// (from a valid traceparent) beside it for the logs.
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := trace.New()
		w.Header().Set(TraceHeader, id)
		ctx := trace.With(r.Context(), id)
		if caller := trace.FromParent(r.Header.Get("traceparent")); caller != "" {
			ctx = trace.WithCaller(ctx, caller)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// TraceID is the context's trace id, or "".
func TraceID(ctx context.Context) string { return trace.ID(ctx) }
