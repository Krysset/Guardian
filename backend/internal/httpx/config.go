// Package httpx holds what the HTTP packages (oidc, web, api, internalapi) share: the settings they read,
// JSON responses, request helpers, the session cookie and CSRF protection, and request metrics.
package httpx

import (
	"context"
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

// FinishChanges lets a request that changes something (POST, PUT, PATCH, DELETE) run to the end even if the
// caller goes away, and leaves a read (GET, HEAD, OPTIONS) to be cancelled then, so the database stops work
// nobody waits for. A change and everything that follows from it (the audit entry, the email, the
// back-channel logouts) happen or not because Guardian decides, never because a client hung up halfway:
// hanging up must not skip a rate limit, an audit entry or a notification. The database timeouts still bound
// every statement. The store adds the same rule underneath for reads that write (store.pool).
func FinishChanges(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !readMethod(r.Method) {
			r = r.WithContext(context.WithoutCancel(r.Context()))
		}
		next.ServeHTTP(w, r)
	})
}

// readMethod reports whether a request with this method only reads (GET, HEAD, OPTIONS).
func readMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}
