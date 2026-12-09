package httpx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	promtest "github.com/prometheus/client_golang/prometheus/testutil"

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

// A request gets a trace id of Guardian's own, which comes back in X-Trace-Id; a valid traceparent's trace id
// is logged beside it, never used in its place.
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
	logged := captureLog(t)
	if got := get("00-" + caller + "-00f067aa0ba902b7-01"); got == caller || len(got) != 32 {
		t.Errorf("a caller chose Guardian's trace id: %q", got)
	}
	slog.InfoContext(context.Background(), "unrelated") // no trace: no ids
	h2 := chi.NewRouter()
	h2.Use(Trace)
	h2.Get("/", func(w http.ResponseWriter, r *http.Request) { slog.InfoContext(r.Context(), "seen") })
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("traceparent", "00-"+caller+"-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	h2.ServeHTTP(rec, req)
	if !strings.Contains(logged.String(), `"caller_trace_id":"`+caller+`"`) ||
		!strings.Contains(logged.String(), `"trace_id":"`+rec.Header().Get(TraceHeader)+`"`) {
		t.Errorf("the caller's trace id is not logged beside Guardian's: %s", logged)
	}
	for _, bad := range []string{"00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01", "ff-" + caller + "-00f067aa0ba902b7-01",
		"00-" + strings.ToUpper(caller) + "-00f067aa0ba902b7-01", "00-" + caller + "-xyz-01", caller} {
		if trace.FromParent(bad) != "" {
			t.Errorf("traceparent %q was taken as valid", bad)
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

// A panic after the answer started cuts the connection (http.ErrAbortHandler) instead of appending an error
// to a half-sent answer that would look whole; a handler's own ErrAbortHandler passes through. Either way
// the panic is counted in the request metrics.
//
// Covers: P9
func TestPanicsAfterTheAnswerStartedCutTheConnection(t *testing.T) {
	captureLog(t)
	r := chi.NewRouter()
	r.Use(Trace, Metrics("test"), Recover)
	r.Get("/half", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"partial":`))
		panic("lost the rest")
	})
	r.Get("/abort", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	r.Get("/early", func(http.ResponseWriter, *http.Request) { panic("before anything") })
	serve := func(path string) (rec *httptest.ResponseRecorder, recovered any) {
		rec = httptest.NewRecorder()
		defer func() { recovered = recover() }()
		r.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec, nil
	}
	for _, path := range []string{"/half", "/abort"} {
		if rec, v := serve(path); v != http.ErrAbortHandler || strings.Contains(rec.Body.String(), "server_error") {
			t.Errorf("%s: recovered %v, body %q", path, v, rec.Body.String())
		}
	}
	before := promtest.ToFloat64(httpRequests.WithLabelValues("test", "/early", "GET", "500"))
	if rec, v := serve("/early"); v != nil || rec.Code != 500 {
		t.Errorf("/early: %v %d", v, rec.Code)
	}
	if promtest.ToFloat64(httpRequests.WithLabelValues("test", "/early", "GET", "500"))-before != 1 {
		t.Error("a panic's 500 was not counted")
	}
}
