// Package httpx holds what the HTTP packages (oidc, web, api, internalapi) share: the settings they read,
// JSON responses, request helpers, the session cookie and CSRF protection, and request metrics.
package httpx

import (
	"net/http"
	"slices"
	"strings"

	"guardian/internal/settings"
)

// Issuer is the public base URL of this service, e.g. https://auth.example.com (no trailing slash).
func Issuer() string { return settings.Get().IssuerURL }

// secureCookies: cookies carry Secure and the __Host- prefix when the issuer is https://.
func secureCookies() bool { return strings.HasPrefix(Issuer(), "https://") }

func sessionCookieName() string { return CookieName("guardian_session") }
func csrfCookieName() string    { return CookieName("guardian_csrf") }

// originAllowed reports whether a browser origin may send state-changing requests to /api: the issuer's own,
// or one of ALLOWED_ORIGINS.
func originAllowed(origin string) bool {
	return origin == Issuer() || slices.Contains(settings.Get().AllowedOrigins, origin)
}

// CookieName returns name with the __Host- prefix when cookies are secure (an https:// issuer), as the
// session and CSRF cookies have.
func CookieName(name string) string {
	if secureCookies() {
		return "__Host-" + name
	}
	return name
}

// SecureCookies reports whether cookies carry Secure (an https:// issuer).
func SecureCookies() bool { return secureCookies() }

// HSTS tells browsers to reach Guardian only over HTTPS for a year (Strict-Transport-Security), when the
// issuer is https://, so a network attacker cannot strip TLS from a later visit. Without includeSubDomains:
// other hosts under the same domain are not Guardian's to decide.
func HSTS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if secureCookies() {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// MaxBody caps every request body on the public listener at maxBodyBytes. Handlers set smaller caps where
// they know their size; this one is for the rest, so no form or JSON body can hold megabytes in memory
// (Go reads up to 10 MB of a form by default).
func MaxBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// maxBodyBytes is the largest request body the public listener reads (MaxBody).
const maxBodyBytes = 1 << 20
