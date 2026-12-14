// Package logout delivers OpenID Connect Back-Channel Logout 1.0 notices: when sessions end, every app that
// received tokens under them and registered a back-channel logout URI is told, server to server, with a
// signed logout_token. Every package that ends sessions (api, web, oidc) sends through here.
package logout

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	db "guardian/internal/store"
	"guardian/internal/tlspolicy"
	"guardian/internal/trace"
)

// keys sign the logout tokens; the server sets them at start (SetKeys), with the other signing keys.
var keys *auth.Keys

// SetKeys sets the keys logout tokens are signed with.
func SetKeys(k *auth.Keys) { keys = k }

// Back-channel logouts go through a bounded queue served by a few workers, so a burst (an account with
// many sessions signing out everywhere, a member removed from a group linked to many apps) cannot start an
// unbounded number of goroutines and outgoing requests. A failed delivery is tried again after a delay, on a
// timer, without holding a worker. Delivery is best effort and does not survive a restart: the next refresh
// is the safety net.
//
// One address gets at most logoutPerTarget deliveries at a time: an app that hangs would otherwise hold every
// worker for the client's timeout and starve the healthy apps. A job for a busy address waits on a timer
// and joins the queue again.
const (
	logoutQueueSize = 1024
	logoutWorkers   = 8
	logoutPerTarget = 2
)

var (
	inFlightMu sync.Mutex
	inFlight   = map[string]int{}
)

// startDelivery reserves one of the address's delivery slots, and reports whether it got one.
func startDelivery(uri string) bool {
	inFlightMu.Lock()
	defer inFlightMu.Unlock()
	if inFlight[uri] >= logoutPerTarget {
		return false
	}
	inFlight[uri]++
	return true
}

func endDelivery(uri string) {
	inFlightMu.Lock()
	defer inFlightMu.Unlock()
	if inFlight[uri]--; inFlight[uri] <= 0 {
		delete(inFlight, uri)
	}
}

var logoutRetryDelays = []time.Duration{2 * time.Second, 8 * time.Second, 18 * time.Second}

// logoutBusyDelay is how long a job for an address with all its slots taken waits before joining the queue
// again.
var logoutBusyDelay = 500 * time.Millisecond

type logoutJob struct {
	target               db.LogoutTarget
	accountID, sessionID string
	trace                string // of the request that ended the session: sent on as traceparent, and logged
	attempt              int
}

var (
	logoutQueue = make(chan logoutJob, logoutQueueSize)
	logoutsSent = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "guardian", Name: "backchannel_logouts_total",
		Help: "Back-channel logouts: sent (the app answered 2xx), failed (after retries) or dropped (the queue was full).",
	}, []string{"result"})
	logoutQueueDepth = promauto.NewGaugeFunc(prometheus.GaugeOpts{
		Namespace: "guardian", Name: "backchannel_logout_queue_depth",
		Help: "Back-channel logouts waiting in this replica's queue; at 1024 new ones are dropped.",
	}, func() float64 { return float64(len(logoutQueue)) })
)

func init() {
	for _, r := range []string{"sent", "failed", "dropped"} {
		logoutsSent.WithLabelValues(r)
	}
	for i := 0; i < logoutWorkers; i++ {
		go func() {
			for j := range logoutQueue {
				sendBackchannelLogout(j)
			}
		}()
	}
}

func enqueueLogout(j logoutJob) {
	select {
	case logoutQueue <- j:
	default:
		logoutsSent.WithLabelValues("dropped").Inc()
		slog.WarnContext(j.context(), "the back-channel logout queue is full; a logout was dropped")
	}
}

// context is a context with the job's trace id, for its log lines and its request.
func (j logoutJob) context() context.Context { return trace.With(context.Background(), j.trace) }

// Send queues a back-channel logout for each notice. Call it after the change that ended the sessions is
// committed. The context's trace id goes with each, to the app as traceparent.
func Send(ctx context.Context, notices []db.LogoutNotice) {
	for _, n := range notices {
		enqueueLogout(logoutJob{target: n.LogoutTarget, accountID: n.AccountID, sessionID: n.SessionID, trace: trace.ID(ctx)})
	}
}

// sendBackchannelLogout implements OpenID Connect Back-Channel Logout 1.0: a signed logout_token is POSTed
// server-to-server to the app, which then ends its own session for that sid/sub.
func sendBackchannelLogout(j logoutJob) {
	t := j.target
	if !startDelivery(t.URI) {
		time.AfterFunc(logoutBusyDelay, func() { enqueueLogout(j) })
		return
	}
	defer endDelivery(t.URI)
	// Signed for each attempt, so a retry, or a job that waited in the queue, never carries an expired
	// token (they last 2 minutes).
	jti, _ := auth.RandomToken(16)
	now := time.Now()
	token, err := keys.Sign(t.SigningAlg, jwt.MapClaims{
		"iss": httpx.Issuer(), "aud": t.ClientID, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": jti,
		"sub": j.accountID, "sid": j.sessionID,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}, "logout+jwt")
	ctx := j.context()
	if err != nil {
		slog.ErrorContext(ctx, "failed to sign a logout token", "error", err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.URI, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	if err != nil {
		slog.WarnContext(ctx, "back-channel logout URI is not usable", "uri", t.URI, "error", err)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if p := trace.Parent(ctx); p != "" {
		req.Header.Set("traceparent", p)
	}
	resp, err := client().Do(req)
	if err == nil {
		// Read (a little of) the body before closing, so the connection can be used again.
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			logoutsSent.WithLabelValues("sent").Inc()
			return
		}
		err = fmt.Errorf("the app answered %s", resp.Status)
	}
	if j.attempt == len(logoutRetryDelays) {
		logoutsSent.WithLabelValues("failed").Inc()
		slog.WarnContext(ctx, "back-channel logout failed after retries", "uri", t.URI, "error", err)
		return
	}
	j.attempt++
	time.AfterFunc(logoutRetryDelays[j.attempt-1], func() { enqueueLogout(j) })
}

// client's TLS follows TLS_POST_QUANTUM; it is set up on first use, after the configuration is read.
var client = sync.OnceValue(func() *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = tlspolicy.Apply(t.TLSClientConfig)
	return &http.Client{
		Transport:     t,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
})
