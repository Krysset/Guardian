package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	"guardian/internal/trace"
)

// captureLog sends the default logger to a buffer, with the trace id handler, for one test.
func captureLog(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(trace.LogHandler{Handler: slog.NewJSONHandler(&buf, nil)}))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// router is Trace and Recover in front of a few routes, as in the real routers.
func router() http.Handler {
	r := chi.NewRouter()
	r.Use(Trace, Recover)
	r.Get("/api/v1/broken", func(w http.ResponseWriter, r *http.Request) {
		Fail(w, r, fault.Internal.From(errors.New("pq: relation is missing")).With("listing the widgets"))
	})
	r.Get("/api/v1/refused", func(w http.ResponseWriter, r *http.Request) {
		Fail(w, r, fault.Invalid.With("limit must be 1-200"))
	})
	r.Get("/api/v1/panics", func(http.ResponseWriter, *http.Request) { panic("nil map") })
	r.Get("/page-panics", func(http.ResponseWriter, *http.Request) { panic(errors.New("index out of range")) })
	return r
}

// A request gets a trace id, or keeps the one of a valid traceparent; it comes back in X-Trace-Id.
//
// Covers: P9
func TestEveryRequestHasATraceID(t *testing.T) {
	h := router()
	get := func(parent string) string {
		req := httptest.NewRequest("GET", "/api/v1/refused", nil)
		if parent != "" {
			req.Header.Set("traceparent", parent)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body Problem
		json.Unmarshal(rec.Body.Bytes(), &body)
		if body.TraceID != rec.Header().Get(TraceHeader) {
			t.Errorf("trace_id %q, header %q", body.TraceID, rec.Header().Get(TraceHeader))
		}
		return body.TraceID
	}
	a, b := get(""), get("")
	if len(a) != 32 || a == b {
		t.Errorf("new trace ids %q and %q", a, b)
	}
	const caller = "4bf92f3577b34da6a3ce929d0e0e4736"
	if got := get("00-" + caller + "-00f067aa0ba902b7-01"); got != caller {
		t.Errorf("a valid traceparent's trace id is not kept: %q", got)
	}
	for _, bad := range []string{"00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01", "ff-" + caller + "-00f067aa0ba902b7-01",
		"00-" + strings.ToUpper(caller) + "-00f067aa0ba902b7-01", "00-" + caller + "-xyz-01", caller} {
		if got := get(bad); got == caller || len(got) != 32 {
			t.Errorf("traceparent %q: trace id %q", bad, got)
		}
	}
	if p := trace.Parent(trace.With(t.Context(), caller)); trace.FromParent(p) != caller {
		t.Errorf("Parent %q does not continue the trace", p)
	}
}

// A server error answers the reason's message and the trace id, never the cause, and logs the cause, the
// route and the stack under the trace id. A refusal (4xx) is not logged.
//
// Covers: P9
func TestServerErrorsAreLoggedWithTheirTraceID(t *testing.T) {
	logged := captureLog(t)
	h := router()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/broken", nil))
	var body Problem
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 500 || body.Error != "server_error" || body.Message != fault.Internal.Message || body.TraceID == "" ||
		strings.Contains(rec.Body.String(), "relation") {
		t.Fatalf("answer %d %s", rec.Code, rec.Body.String())
	}
	var line map[string]any
	if err := json.Unmarshal(logged.Bytes(), &line); err != nil {
		t.Fatalf("log: %v %s", err, logged)
	}
	stack, _ := line["stack"].([]any)
	if line["trace_id"] != body.TraceID || line["cause"] != "pq: relation is missing" || line["route"] != "/api/v1/broken" ||
		line["detail"] != "listing the widgets" || len(stack) == 0 || !strings.Contains(stack[0].(string), "httpx.router") {
		t.Errorf("log line %v", line)
	}

	logged.Reset()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/api/v1/refused", nil))
	if logged.Len() != 0 {
		t.Errorf("a refusal was logged: %s", logged)
	}
}

// A panic is a logged server error with the panic's stack: the API's error body under /api/, the error
// page elsewhere (PanicPage), never an empty page.
//
// Covers: P9
func TestPanicsAreServerErrors(t *testing.T) {
	logged := captureLog(t)
	h := router()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/panics", nil))
	var body Problem
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 500 || body.Error != "server_error" || body.TraceID != rec.Header().Get(TraceHeader) {
		t.Errorf("API panic: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logged.String(), `"cause":"panic: nil map"`) || !strings.Contains(logged.String(), body.TraceID) ||
		!strings.Contains(logged.String(), "problem_test.go") {
		t.Errorf("panic log: %s", logged)
	}

	shown := ""
	PanicPage = func(w http.ResponseWriter, r *http.Request, p *fault.Problem) {
		shown = p.Code + " " + TraceID(r.Context())
		w.WriteHeader(p.Status)
	}
	t.Cleanup(func() { PanicPage = nil })
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/page-panics", nil))
	if rec.Code != 500 || shown != "server_error "+rec.Header().Get(TraceHeader) {
		t.Errorf("page panic: %d, page %q", rec.Code, shown)
	}
}
