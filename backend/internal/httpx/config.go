// Package httpx holds what the HTTP packages (oidc, web, api, internalapi) share: the settings they read,
// JSON responses, request helpers, the session cookie and CSRF protection, and request metrics.
package httpx

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"guardian/internal/config"
	db "guardian/internal/store"
)

var (
	// Issuer is the public base URL of this service, e.g. https://auth.example.com (no trailing slash).
	Issuer string

	// SessionIdleTimeout ends a sign-in session that has not been used for this long;
	// SessionMaxLifetime ends it this long after sign-in, however active it is.
	SessionIdleTimeout = 7 * 24 * time.Hour
	SessionMaxLifetime = 30 * 24 * time.Hour

	secureCookies     bool
	sessionCookieName = "guardian_session"
	csrfCookieName    = "guardian_csrf"

	// trustedProxyHops is how many reverse proxies (ingress, load balancer) in front of Guardian append to
	// X-Forwarded-For. 0 = ignore the header and use the TCP peer address.
	trustedProxyHops int
	// trustedProxies are the peers whose X-Forwarded-For counts; empty trusts every peer.
	trustedProxies []netip.Prefix

	// allowedOrigins are the browser origins allowed to send state-changing requests to /api.
	allowedOrigins = map[string]bool{}
)

// Configure must be called once at startup, before serving. The configuration is already validated.
func Configure(cfg config.Config) {
	Issuer = cfg.IssuerURL
	db.SetRoleMFA(cfg.RequireRoleMFA)
	SessionIdleTimeout = cfg.SessionIdleTimeout
	SessionMaxLifetime = cfg.SessionMaxLifetime
	trustedProxyHops = cfg.TrustedProxyHops
	trustedProxies = cfg.TrustedProxies
	if trustedProxyHops > 0 && len(trustedProxies) == 0 {
		slog.Warn("TRUSTED_PROXY_HOPS is set without TRUSTED_PROXY_CIDRS: X-Forwarded-For is believed from any " +
			"peer, so anything that reaches Guardian directly can choose the address its rate limits count")
	}

	allowedOrigins = map[string]bool{Issuer: true}
	for _, o := range cfg.AllowedOrigins {
		allowedOrigins[o] = true
	}

	secureCookies = strings.HasPrefix(Issuer, "https://")
	sessionCookieName, csrfCookieName = "guardian_session", "guardian_csrf"
	if secureCookies {
		// __Host- prefix: browser enforces Secure, Path=/ and no Domain attribute.
		sessionCookieName = "__Host-guardian_session"
		csrfCookieName = "__Host-guardian_csrf"
	}
}

// CookieName returns name with the __Host- prefix when cookies are secure (an https:// issuer), as the
// session and CSRF cookies have.
func CookieName(name string) string {
	if secureCookies {
		return "__Host-" + name
	}
	return name
}

// SecureCookies reports whether cookies carry Secure (an https:// issuer).
func SecureCookies() bool { return secureCookies }

// HSTS tells browsers to reach Guardian only over HTTPS for a year (Strict-Transport-Security), when the
// issuer is https://, so a network attacker cannot strip TLS from a later visit. Without includeSubDomains:
// other hosts under the same domain are not Guardian's to decide.
func HSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secureCookies {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBody caps every request body on the public listener at MaxBodyBytes. Handlers set smaller caps where
// they know their size; this one is for the rest, so no form or JSON body can hold megabytes in memory
// (Go reads up to 10 MB of a form by default).
func MaxBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBodyBytes is the largest request body the public listener reads (MaxBody).
const MaxBodyBytes = 1 << 20
