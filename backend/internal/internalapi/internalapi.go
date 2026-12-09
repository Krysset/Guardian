// Package internalapi serves the cluster-internal listener: Prometheus metrics and Kubernetes probes.
package internalapi

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// Router serves the cluster-internal listener. It
// must never be exposed through the public ingress; a NetworkPolicy should restrict it to Prometheus
// and the kubelet.
func Router() http.Handler {
	r := chi.NewRouter()
	r.Use(httpx.Trace, httpx.Metrics("internal"), httpx.Recover)
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) { httpx.Success(w) }) // liveness: process is up
	r.Get("/readyz", readyz)                                                             // readiness: database reachable
	r.Handle("/metrics", promhttp.Handler())
	return r
}

// ping checks the database; tests replace it.
var ping = func(ctx context.Context) error { return db.GetDatabaseConnection().PingContext(ctx) }

// draining is set when the process has been told to stop: readiness then fails at once, so the load
// balancer stops sending new requests while those in flight finish.
var draining atomic.Bool

// Drain makes /readyz answer 503 from now on.
func Drain() { draining.Store(true) }

// readyz answers whether this replica should get requests. Its refusals are expected (every probe while
// shutting down or while the database is away), so they are not logged as server errors: the database
// going away and coming back is logged once each, with the cause.
func readyz(w http.ResponseWriter, r *http.Request) {
	if draining.Load() {
		notReady(w, r, "shutting down")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := ping(ctx); err != nil {
		if dbDown.CompareAndSwap(false, true) {
			slog.WarnContext(r.Context(), "not ready: the database cannot be reached", "error", err)
		}
		notReady(w, r, "database unavailable")
		return
	}
	if dbDown.CompareAndSwap(true, false) {
		slog.InfoContext(r.Context(), "ready again: the database can be reached")
	}
	httpx.Success(w)
}

// dbDown is whether the last readiness check found the database away.
var dbDown atomic.Bool

// notReady answers 503 with the API's error body, without httpx.Fail's server-error log line.
func notReady(w http.ResponseWriter, r *http.Request, detail string) {
	httpx.JSON(w, fault.Unavailable.Status, httpx.Problem{Error: fault.Unavailable.Code, Message: fault.Unavailable.Message,
		Detail: detail, TraceID: httpx.TraceID(r.Context())})
}
