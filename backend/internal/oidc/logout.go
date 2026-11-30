package oidc

import (
	"log/slog"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"net/http"
	"net/url"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	db "guardian/internal/store"
	"guardian/internal/web"
)

// OIDC RP-initiated logout (/logout) and the back-channel logout fan-out.

// parseIDTokenHint accepts an ID token we issued, even if it has expired (that is what the spec wants).
func parseIDTokenHint(hint string) (jwt.MapClaims, bool) {
	if hint == "" {
		return nil, false
	}
	tok, err := jwt.Parse(hint, signingKeys.Keyfunc, jwt.WithValidMethods(auth.Algorithms), jwt.WithoutClaimsValidation())
	if err != nil || !tok.Valid {
		return nil, false
	}
	if typ, _ := tok.Header["typ"].(string); typ != "" && typ != "JWT" {
		return nil, false // reject access tokens / logout tokens used as hints
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok || claims["iss"] != httpx.Issuer {
		return nil, false
	}
	return claims, true
}

// resolvePostLogoutRedirect returns uri only if it is registered for the client identified by the hint / client_id.
func resolvePostLogoutRedirect(hint, clientID, uri string) string {
	if uri == "" {
		return ""
	}
	cid := clientID
	if claims, ok := parseIDTokenHint(hint); ok {
		if aud, err := claims.GetAudience(); err == nil && len(aud) > 0 {
			if cid != "" && cid != aud[0] {
				return ""
			}
			cid = aud[0]
		}
	}
	if cid == "" {
		return ""
	}
	app, err := db.GetAppByClientID(cid)
	if err != nil || !httpx.RedirectURIMatches(app.PostLogoutRedirectURIs, uri, app.ClientType == "public") {
		return ""
	}
	return uri
}

func finishLogout(w http.ResponseWriter, r *http.Request, redirectURI, state string) {
	u, err := url.Parse(redirectURI)
	if redirectURI == "" || err != nil {
		web.Render(w, http.StatusOK, "signedout", web.Page{Title: "Signed out"})
		return
	}
	if state != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func performLogout(w http.ResponseWriter, r *http.Request, sess db.Session) {
	targets, err := db.RevokeSession(sess.ID)
	if err != nil {
		slog.Error("failed to revoke a session", "error", err)
	}
	httpx.ClearSessionCookie(w)
	for _, t := range targets {
		enqueueLogout(logoutJob{target: t, accountID: sess.AccountID, sessionID: sess.ID})
	}
	db.Audit("logout", sess.AccountID, "", httpx.ClientIP(r), map[string]any{"apps_notified": len(targets)})
}

func logoutPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hint, clientID, uri, state := q.Get("id_token_hint"), q.Get("client_id"), q.Get("post_logout_redirect_uri"), q.Get("state")
	redirectURI := resolvePostLogoutRedirect(hint, clientID, uri)

	sess, loggedIn := httpx.SessionFromRequest(r)
	if !loggedIn {
		finishLogout(w, r, redirectURI, state)
		return
	}
	// An ID token from this very session proves the request comes from an app signed in with it: skip the
	// confirmation. Any other (an old one, or one another app holds from an earlier sign-in) only fills in
	// the page, so a page elsewhere cannot sign the person out silently.
	if claims, ok := parseIDTokenHint(hint); ok {
		if sub, _ := claims["sub"].(string); sub == sess.AccountID && claims["sid"] == sess.ID {
			performLogout(w, r, sess)
			finishLogout(w, r, redirectURI, state)
			return
		}
	}
	acct, _ := db.GetAccount(sess.AccountID)
	web.Render(w, http.StatusOK, "signout", web.Page{
		Title: "Sign out?", Username: acct.Username,
		CSRF: httpx.CSRFToken(w, r), IDTokenHint: hint, ClientID: clientID, PostLogoutRedirectURI: uri, State: state,
	})
}

func logoutSubmit(w http.ResponseWriter, r *http.Request) {
	if !httpx.CSRFValid(r) {
		web.Error(w, web.FormExpired)
		return
	}
	if sess, ok := httpx.SessionFromRequest(r); ok {
		performLogout(w, r, sess)
	}
	// "Not you? Sign out" and "Sign out to switch account" continue the app's sign-in as someone else.
	if returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to")); returnTo != "" {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(returnTo), http.StatusSeeOther)
		return
	}
	redirectURI := resolvePostLogoutRedirect(r.PostFormValue("id_token_hint"), r.PostFormValue("client_id"),
		r.PostFormValue("post_logout_redirect_uri"))
	finishLogout(w, r, redirectURI, r.PostFormValue("state"))
}

// Back-channel logouts go through a bounded queue served by a few workers, so a burst (an account with
// many sessions signing out everywhere, a member removed from a group linked to many apps) cannot start an
// unbounded number of goroutines and outgoing requests. A failed delivery is tried again after a delay, on a
// timer, without holding a worker. Delivery is best effort and does not survive a restart: the next refresh
// is the safety net.
const (
	logoutQueueSize = 1024
	logoutWorkers   = 8
)

var logoutRetryDelays = []time.Duration{2 * time.Second, 8 * time.Second, 18 * time.Second}

type logoutJob struct {
	target               db.LogoutTarget
	accountID, sessionID string
	token                string // signed at the first attempt, the same for retries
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
		slog.Warn("the back-channel logout queue is full; a logout was dropped")
	}
}

// SendLogoutNotices queues each back-channel logout.
func SendLogoutNotices(notices []db.LogoutNotice) {
	for _, n := range notices {
		enqueueLogout(logoutJob{target: n.LogoutTarget, accountID: n.AccountID, sessionID: n.SessionID})
	}
}

// sendBackchannelLogout implements OpenID Connect Back-Channel Logout 1.0: a signed logout_token is POSTed
// server-to-server to the app, which then ends its own session for that sid/sub.
func sendBackchannelLogout(j logoutJob) {
	t := j.target
	if j.token == "" {
		jti, _ := auth.RandomToken(16)
		now := time.Now()
		token, err := signingKeys.Sign(t.SigningAlg, jwt.MapClaims{
			"iss": httpx.Issuer, "aud": t.ClientID, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": jti,
			"sub": j.accountID, "sid": j.sessionID,
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		}, "logout+jwt")
		if err != nil {
			slog.Error("failed to sign a logout token", "error", err)
			return
		}
		j.token = token
	}
	resp, err := logoutClient.PostForm(t.URI, url.Values{"logout_token": {j.token}})
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			logoutsSent.WithLabelValues("sent").Inc()
			return
		}
	}
	if j.attempt == len(logoutRetryDelays) {
		logoutsSent.WithLabelValues("failed").Inc()
		slog.Warn("back-channel logout failed after retries", "uri", t.URI)
		return
	}
	j.attempt++
	time.AfterFunc(logoutRetryDelays[j.attempt-1], func() { enqueueLogout(j) })
}

var logoutClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}
