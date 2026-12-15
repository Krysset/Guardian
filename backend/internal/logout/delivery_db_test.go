package logout

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"guardian/internal/auth"
	db "guardian/internal/store"
	tu "guardian/internal/testutil"
	"guardian/internal/trace"
)

// deliveryKeys signs with keys made for this test, and puts back what was there after it.
func deliveryKeys(t *testing.T) {
	t.Helper()
	tu.RequireTestDB(t)
	tu.Reset(t)
	tu.DeleteSigningKeys()
	previousRing, previousKeys, previousDelays := auth.CurrentKeyring(), keys, logoutRetryDelays
	t.Cleanup(func() {
		auth.SetKeyring(previousRing)
		keys, logoutRetryDelays = previousKeys, previousDelays
		tu.DeleteSigningKeys()
		tu.Reset(t)
	})
	ring, err := auth.ParseKeyring("k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	auth.SetKeyring(ring)
	k, err := auth.LoadKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	keys = k
	logoutRetryDelays = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond, 10 * time.Millisecond}
}

// An app that fails to take a logout gets it again, a fresh token each time, until it answers 2xx; one that
// keeps failing is given up on after the last retry and counted as failed.
//
// Covers: M7
func TestBackchannelLogoutIsRetriedThenGivenUp(t *testing.T) {
	deliveryKeys(t)
	var calls atomic.Int32
	jtis := make(chan string, 8)
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		claims := jwt.MapClaims{}
		if _, err := jwt.ParseWithClaims(r.PostFormValue("logout_token"), claims, keys.Keyfunc); err != nil {
			t.Errorf("attempt %d: the logout token does not verify: %v", n, err)
		}
		jtis <- claims["jti"].(string)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer flaky.Close()
	sent := testutil.ToFloat64(logoutsSent.WithLabelValues("sent"))
	Send(context.Background(), []db.LogoutNotice{{LogoutTarget: db.LogoutTarget{ClientID: "app", URI: flaky.URL, SigningAlg: "RS256"},
		AccountID: "a", SessionID: "s"}})
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		select {
		case jti := <-jtis:
			if seen[jti] {
				t.Error("a retry carried the same token again")
			}
			seen[jti] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("attempt %d never came", i+1)
		}
	}
	waitFor(t, func() bool { return testutil.ToFloat64(logoutsSent.WithLabelValues("sent")) == sent+1 })

	var down atomic.Int32
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		down.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer dead.Close()
	failed := testutil.ToFloat64(logoutsSent.WithLabelValues("failed"))
	Send(context.Background(), []db.LogoutNotice{{LogoutTarget: db.LogoutTarget{ClientID: "app", URI: dead.URL, SigningAlg: "RS256"},
		AccountID: "a", SessionID: "s"}})
	waitFor(t, func() bool { return testutil.ToFloat64(logoutsSent.WithLabelValues("failed")) == failed+1 })
	if n := down.Load(); n != int32(len(logoutRetryDelays)+1) {
		t.Errorf("a failing app was tried %d times, want %d", n, len(logoutRetryDelays)+1)
	}
}

// A logout address that answers with a redirect is not followed: the logout token never goes to an address
// that was not registered, and the redirect does not count as delivered.
//
// Covers: M7
func TestBackchannelLogoutDoesNotFollowRedirects(t *testing.T) {
	deliveryKeys(t)
	var stolen atomic.Int32
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { stolen.Add(1) }))
	defer elsewhere.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer redirecting.Close()
	failed := testutil.ToFloat64(logoutsSent.WithLabelValues("failed"))
	Send(context.Background(), []db.LogoutNotice{{LogoutTarget: db.LogoutTarget{ClientID: "app", URI: redirecting.URL, SigningAlg: "RS256"},
		AccountID: "a", SessionID: "s"}})
	waitFor(t, func() bool { return testutil.ToFloat64(logoutsSent.WithLabelValues("failed")) == failed+1 })
	if stolen.Load() != 0 {
		t.Error("the redirect was followed: the logout token reached another address")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The logout goes to the app with a traceparent that continues the trace of the request that ended the
// session, so the app's log lines can be found with Guardian's.
//
// Covers: M7, P9
func TestBackchannelLogoutCarriesTheTrace(t *testing.T) {
	deliveryKeys(t)
	parents := make(chan string, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parents <- r.Header.Get("traceparent")
	}))
	defer app.Close()
	const id = "4bf92f3577b34da6a3ce929d0e0e4736"
	Send(trace.With(context.Background(), id), []db.LogoutNotice{{LogoutTarget: db.LogoutTarget{ClientID: "app", URI: app.URL,
		SigningAlg: "RS256"}, AccountID: "a", SessionID: "s"}})
	select {
	case p := <-parents:
		if trace.FromParent(p) != id {
			t.Errorf("traceparent = %q", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no logout arrived")
	}
}
