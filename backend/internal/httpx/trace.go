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
// A request that arrives with a valid traceparent header (from a gateway or an app that traces) keeps that
// trace id, so Guardian's lines join the caller's trace. The id only labels log lines: a client choosing it
// can do no more than mislabel its own requests.

// TraceHeader is the response header with the request's trace id.
const TraceHeader = "X-Trace-Id"

// Trace gives the request its trace id (the caller's, or a new one), in its context and the response header.
func Trace(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := trace.FromParent(r.Header.Get("traceparent"))
		if id == "" {
			id = trace.New()
		}
		w.Header().Set(TraceHeader, id)
		next.ServeHTTP(w, r.WithContext(trace.With(r.Context(), id)))
	})
}

// TraceID is the context's trace id, or "".
func TraceID(ctx context.Context) string { return trace.ID(ctx) }
