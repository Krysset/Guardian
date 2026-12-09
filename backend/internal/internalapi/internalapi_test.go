package internalapi

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInternalRouterBasics(t *testing.T) {
	h := Router()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Errorf("/healthz = %d", rec.Code)
	}

	// introspection is gone, and the public API must not exist on this listener
	for _, c := range []struct{ method, path string }{{"POST", "/introspect"}, {"GET", "/authorize"}, {"POST", "/token"}, {"GET", "/login"}} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(c.method, c.path, nil))
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s on the internal listener = %d, want 404/405", c.method, c.path, rec.Code)
		}
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "guardian_") {
		t.Errorf("/metrics = %d, body lacks guardian_ metrics", rec.Code)
	}
}

// Readiness follows the database, and fails at once when Guardian starts shutting down; liveness does
// neither, so Kubernetes never restarts a pod because the database is away.
//
// Covers: P6
func TestReadinessFollowsTheDatabaseAndShutdown(t *testing.T) {
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	h := Router()
	previous := ping
	t.Cleanup(func() { ping = previous; draining.Store(false); dbDown.Store(false) })
	probe := func(path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec.Code
	}
	ping = func(context.Context) error { return nil }
	if probe("/readyz") != 200 {
		t.Error("ready with a database")
	}
	ping = func(context.Context) error { return errors.New("connection refused") }
	if probe("/readyz") != http.StatusServiceUnavailable || probe("/healthz") != 200 {
		t.Error("without the database: readyz must fail and healthz must not")
	}
	ping = func(context.Context) error { return nil }
	Drain()
	if probe("/readyz") != http.StatusServiceUnavailable || probe("/healthz") != 200 {
		t.Error("while draining: readyz must fail and healthz must not")
	}
}

// A failing readiness probe is expected (every probe while shutting down or while the database is away),
// so it is no server error in the log: the database going away and coming back are logged once each, with
// the cause.
//
// Covers: P6, P9
func TestReadinessDoesNotFloodTheLog(t *testing.T) {
	var logged bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logged, nil)))
	previous := ping
	t.Cleanup(func() { slog.SetDefault(old); ping = previous; draining.Store(false); dbDown.Store(false) })
	dbDown.Store(false)
	h := Router()
	probe := func() {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/readyz", nil))
	}
	ping = func(context.Context) error { return errors.New("dial tcp: connection refused") }
	probe()
	probe()
	probe()
	ping = func(context.Context) error { return nil }
	probe()
	Drain()
	probe()
	probe()
	lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "connection refused") || !strings.Contains(lines[1], "ready again") ||
		strings.Contains(logged.String(), `"level":"ERROR"`) {
		t.Errorf("log:\n%s", logged.String())
	}
}
