package oidc

// CORS for apps that run in the browser without a server of their own (G5): their JavaScript calls the
// token, userinfo and revocation endpoints directly, and the browser only lets it read the answers when
// Guardian names its origin. An origin counts when it is the origin of a redirect URI registered for an
// enabled app; at /token and /revoke it must be one of the calling app's own. Discovery and the JWKS are
// public, so any origin may read them. Cookies are never allowed (no Access-Control-Allow-Credentials):
// these calls carry tokens, not the person's Guardian session, so another site gains nothing it could not
// do with its own tokens. The management API keeps its own origin check (ALLOWED_ORIGINS).

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	db "guardian/internal/store"
)

// corsMaxAge is how long a browser may remember a preflight answer, in seconds.
const corsMaxAge = "600"

// webOrigin returns the origin (scheme://host[:port]) of a redirect URI, or "" for a native app's
// private-use URI. With anyPort, a loopback IP address matches any port, as an app without a secret's
// redirect URIs do (RFC 8252 7.3), so it has no port here.
func webOrigin(raw string, anyPort bool) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	if h := u.Hostname(); anyPort && (h == "127.0.0.1" || h == "::1") {
		if strings.Contains(h, ":") {
			return u.Scheme + "://[" + h + "]"
		}
		return u.Scheme + "://" + h
	}
	return u.Scheme + "://" + strings.ToLower(u.Host)
}

// originAllowedFor reports whether origin is the web origin of one of the redirect URIs; anyPort as in
// webOrigin.
func originAllowedFor(origin string, redirectURIs []string, anyPort bool) bool {
	want := webOrigin(origin+"/", anyPort)
	if want == "" {
		return false
	}
	for _, r := range redirectURIs {
		if webOrigin(r, anyPort) == want {
			return true
		}
	}
	return false
}

// originRegistered reports whether any enabled app has a redirect URI at origin. The URIs are read at most
// every CORSCacheFor, so preflights (which anyone can send, without credentials) cost no database query
// each; a new app's origin works within that time.
func originRegistered(ctx context.Context, origin string) bool {
	return originAllowedFor(origin, registeredRedirectURIs(ctx), true) // narrowed per app by corsForApp
}

// CORSCacheFor is how long the registered origins are kept; tests set it to 0.
var CORSCacheFor = 30 * time.Second

var corsCache struct {
	sync.Mutex
	uris []string
	at   time.Time
}

func registeredRedirectURIs(ctx context.Context) []string {
	corsCache.Lock()
	defer corsCache.Unlock()
	if time.Since(corsCache.at) >= CORSCacheFor {
		if uris, err := db.EnabledAppRedirectURIs(ctx); err == nil {
			corsCache.uris, corsCache.at = uris, time.Now()
		}
	}
	return corsCache.uris
}

// corsPublic lets any origin read the answer: discovery and the JWKS.
func corsPublic(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Methods", "GET")
			w.Header().Set("Access-Control-Max-Age", corsMaxAge)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

// corsApps lets a registered app's origin read the answer, and answers the browser's preflight.
// methods are the endpoint's methods.
func corsApps(methods string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		w.Header().Add("Vary", "Origin")
		allowed := origin != "" && originRegistered(r.Context(), origin)
		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if r.Method == http.MethodOptions {
			if allowed {
				w.Header().Set("Access-Control-Allow-Methods", methods)
				w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				w.Header().Set("Access-Control-Max-Age", corsMaxAge)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

// corsForApp narrows corsApps once the calling app is known: only that app's own origins may read the
// answer, so a site cannot use another site's app. A loopback origin matches on any port only for an app
// without a secret, as its redirect URIs do; for one with a secret the port must match too.
func corsForApp(w http.ResponseWriter, r *http.Request, app db.App) {
	if origin := r.Header.Get("Origin"); origin != "" && !originAllowedFor(origin, app.RedirectURIs, app.ClientType == "public") {
		w.Header().Del("Access-Control-Allow-Origin")
	}
}
