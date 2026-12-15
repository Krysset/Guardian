package httpx

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
)

// Problem is the API's error body (docs/openapi.yaml, Error).
type Problem struct {
	Error   string `json:"error"`            // the reason's code: what clients branch on
	Message string `json:"message"`          // for people (the management UI shows it)
	Detail  string `json:"detail,omitempty"` // for developers: what exactly was wrong
	TraceID string `json:"trace_id"`         // the request's trace id: the reference for the logs
}

// Fail answers an API request with a problem. A server error (5xx) is logged first, with its cause, the
// route and a stack trace, under the request's trace id.
func Fail(w http.ResponseWriter, r *http.Request, f fault.Failure) {
	p := f.Problem()
	if p.Status >= 500 {
		LogProblem(r, p, fault.Stack(1))
	}
	JSON(w, p.Status, Problem{Error: p.Code, Message: p.Message, Detail: p.Detail, TraceID: TraceID(r.Context())})
}

// LogProblem writes the log line of a server error: the reason, the cause, the route and the stack, with
// the trace id from the request's context. Nothing in it names a person: causes are errors from the
// database, the mail server (redacted) and the like.
func LogProblem(r *http.Request, p *fault.Problem, stack []string) {
	if Abandoned(r) {
		// The caller went away and its read was stopped (P16): nothing failed, and nobody reads the answer.
		slog.DebugContext(r.Context(), "request abandoned by its caller", "method", r.Method, "route", route(r))
		return
	}
	attrs := []any{"error", p.Code, "method", r.Method, "route", route(r)}
	if p.Detail != "" {
		attrs = append(attrs, "detail", p.Detail)
	}
	if p.Cause != nil {
		attrs = append(attrs, "cause", p.Cause.Error())
	}
	attrs = append(attrs, "stack", stack)
	slog.ErrorContext(r.Context(), "request failed", attrs...)
}

// route is the request's route pattern (/api/v1/apps/{app}), never the path itself, which can hold ids.
func route(r *http.Request) string {
	if rc := chi.RouteContext(r.Context()); rc != nil && rc.RoutePattern() != "" {
		return rc.RoutePattern()
	}
	return "unmatched"
}

// PanicPage answers a request whose handler panicked, when it is not an API request. web sets it to its
// error page; until then the API's answer is used.
var PanicPage func(w http.ResponseWriter, r *http.Request, p *fault.Problem)

// Recover turns a panic in a handler into a logged server error (with the panic's stack) and the usual
// answer: the API's error body under /api/, the error page elsewhere. It replaces chi's Recoverer, which
// answered with an empty page and printed its own unstructured trace. When the handler had started its
// answer already, adding an error to it would make a broken answer look whole: the connection is cut
// instead (http.ErrAbortHandler), so the client sees it fail.
func Recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &startedWriter{ResponseWriter: w}
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			if v == http.ErrAbortHandler {
				panic(v) // the server's way to abort a response: not a failure
			}
			err, ok := v.(error)
			if !ok {
				err = fmt.Errorf("%v", v)
			}
			p := fault.Internal.From(fmt.Errorf("panic: %w", err))
			LogProblem(r, p, fault.Stack(2))
			if sw.started {
				panic(http.ErrAbortHandler)
			}
			if PanicPage != nil && !strings.HasPrefix(r.URL.Path, "/api/") {
				PanicPage(w, r, p)
				return
			}
			JSON(w, p.Status, Problem{Error: p.Code, Message: p.Message, TraceID: TraceID(r.Context())})
		}()
		next.ServeHTTP(sw, r)
	})
}

// startedWriter notes whether the answer was started (its status or a byte of its body sent).
type startedWriter struct {
	http.ResponseWriter
	started bool
}

func (s *startedWriter) WriteHeader(code int) {
	s.started = true
	s.ResponseWriter.WriteHeader(code)
}

func (s *startedWriter) Write(b []byte) (int, error) {
	s.started = true
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the writer underneath (flushing, deadlines).
func (s *startedWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// statusAbandoned is the status recorded for a request whose caller went away before it was answered:
// 499, "client closed request", as nginx records it. Nobody receives it.
const statusAbandoned = 499

// Abandoned reports whether r's caller went away, so its work was cancelled (a read: changes run to the end,
// see FinishChanges). Its failure is the caller's leaving, not a server error.
func Abandoned(r *http.Request) bool { return r.Context().Err() != nil }
