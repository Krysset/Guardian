package httpx

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/settings"
	db "guardian/internal/store"
)

type contextKey string

const (
	ctxAccountID   contextKey = "account_id"
	ctxSessionID   contextKey = "session_id"
	ctxConfirmedAt contextKey = "confirmed_at"
	ctxAMR         contextKey = "amr"
	ctxIsAdmin     contextKey = "is_admin"
)

// ReauthWindow is how long after signing in, or confirming who they are again, a user may make protected
// changes: username, email, password, two-factor, recovery codes, sessions, connected apps and deleting the
// account. After it, those changes answer 403 reauth_required until POST /api/v1/me/reauth.
const ReauthWindow = 5 * time.Minute

// AccountID is the signed-in account of a request that passed Authenticate.
func AccountID(r *http.Request) string {
	v, _ := r.Context().Value(ctxAccountID).(string)
	return v
}

// SessionID is the session of a request that passed Authenticate.
func SessionID(r *http.Request) string {
	v, _ := r.Context().Value(ctxSessionID).(string)
	return v
}

// ---- Session cookie helpers -------------------------------------------------

// SessionFromRequest returns the live session of the request's session cookie, if any.
func SessionFromRequest(r *http.Request) (db.Session, bool) {
	s, ok, _ := lookupSession(r)
	return s, ok
}

// lookupSession is SessionFromRequest that also says when the session could not be read at all (the
// database did not answer), so the API can answer that instead of "sign in". That error is logged here.
func lookupSession(r *http.Request) (db.Session, bool, error) {
	c, err := r.Cookie(sessionCookieName())
	if err != nil || c.Value == "" {
		return db.Session{}, false, nil
	}
	s, err := db.GetSessionByHash(r.Context(), auth.HashToken(c.Value), settings.Get().SessionIdleTimeout)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return db.Session{}, false, nil
	case err != nil:
		if !Abandoned(r) {
			slog.ErrorContext(r.Context(), "could not read the session", "error", err)
		}
		return db.Session{}, false, err
	}
	return s, true, nil
}

// StartSession always creates a fresh session (never reuses an id, so no session fixation).
func StartSession(w http.ResponseWriter, r *http.Request, accountID string, amr ...string) (db.Session, error) {
	token, err := auth.RandomToken(32)
	if err != nil {
		return db.Session{}, err
	}
	sess, err := db.CreateSession(r.Context(), accountID, auth.HashToken(token), ClientIP(r), r.UserAgent(), settings.Get().SessionMaxLifetime, amr...)
	if err != nil {
		return db.Session{}, err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName(), Value: token, Path: "/",
		Expires: sess.ExpiresAt, MaxAge: int(settings.Get().SessionMaxLifetime.Seconds()),
		HttpOnly: true, Secure: secureCookies(),
		// Lax: the cookie must be sent when an app redirects the browser to /authorize.
		SameSite: http.SameSiteLaxMode,
	})
	return sess, nil
}

// RenewSession records a fresh sign-in of the same account on the browser's session: it keeps the session
// (and so the apps signed in with it), with a new sign-in time and methods, and a new token in the cookie.
func RenewSession(ctx context.Context, w http.ResponseWriter, sess db.Session, amr ...string) error {
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	if err := db.RenewSessionSignIn(ctx, sess.ID, auth.HashToken(token), amr); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName(), Value: token, Path: "/",
		Expires: sess.ExpiresAt, MaxAge: int(time.Until(sess.ExpiresAt).Seconds()),
		HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// ClearSessionCookie removes the session cookie from the browser.
func ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookieName(), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// ---- CSRF (double-submit cookie) for the HTML forms --------------------------

// CSRFToken returns the form token, setting the CSRF cookie the first time.
func CSRFToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(csrfCookieName()); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	t, _ := auth.RandomToken(32)
	http.SetCookie(w, &http.Cookie{
		Name: csrfCookieName(), Value: t, Path: "/",
		HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode,
	})
	return t
}

// CSRFValid reports whether a posted form carries the token of its CSRF cookie.
func CSRFValid(r *http.Request) bool {
	c, err := r.Cookie(csrfCookieName())
	if err != nil || len(c.Value) < 32 || subtle.ConstantTimeCompare([]byte(c.Value), []byte(r.PostFormValue("csrf"))) != 1 {
		csrfRefusals.WithLabelValues("form").Inc()
		return false
	}
	return true
}

// ---- Middleware for the JSON API --------------------------------------------

// Authenticate requires a valid SSO session cookie and puts the account id in the request context.
func Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess, ok, err := lookupSession(r)
		if err != nil {
			Fail(w, r, fault.Unavailable.From(err))
			return
		}
		if !ok {
			Fail(w, r, fault.Unauthorized.With("no valid session cookie: sign in at /login"))
			return
		}
		// An administrator set a temporary password: until the account chooses its own it may only read who
		// it is (so the management UI can send it to the password page) and change the password.
		if sess.MustChangePassword && !(r.Method == http.MethodGet && r.URL.Path == "/api/v1/me") &&
			!(r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/password") {
			Fail(w, r, fault.PasswordChange.With("an administrator set a temporary password: choose a new one with PUT /api/v1/me/password first"))
			return
		}
		ctx := context.WithValue(r.Context(), ctxAccountID, sess.AccountID)
		ctx = context.WithValue(ctx, ctxSessionID, sess.ID)
		ctx = context.WithValue(ctx, ctxConfirmedAt, sess.ConfirmedAt)
		ctx = context.WithValue(ctx, ctxAMR, sess.AMR)
		ctx = context.WithValue(ctx, ctxIsAdmin, sess.IsAdmin)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// recentlyAuthenticated reports whether the request's session confirmed it's its user (a sign-in or
// POST /me/reauth) within ReauthWindow.
func recentlyAuthenticated(r *http.Request) bool {
	t, ok := r.Context().Value(ctxConfirmedAt).(time.Time)
	return ok && time.Since(t) < ReauthWindow
}

// RequireReauth answers 403 reauth_required, and returns false, unless the session proved who its user is
// within ReauthWindow. Handlers of protected changes call it before changing anything.
func RequireReauth(w http.ResponseWriter, r *http.Request) bool {
	if recentlyAuthenticated(r) {
		return true
	}
	Fail(w, r, fault.ConfirmFirst.With("a protected change: confirm with POST /api/v1/me/reauth (password, code or security key), then send this request again within 5 minutes"))
	return false
}

// PassedMFA reports whether the request's session signed in, or stepped up, with two-factor.
func PassedMFA(r *http.Request) bool {
	amr, _ := r.Context().Value(ctxAMR).([]string)
	return TwoFactor(amr)
}

// TwoFactor reports whether a session's amr shows two-factor: a code ("otp"), or a security key or
// passkey ("hwk").
func TwoFactor(amr []string) bool {
	return slices.ContainsFunc(amr, func(m string) bool { return slices.Contains(db.TwoFactorAMR, m) })
}

// RequireMFASession answers 403 mfa_required, and returns false, unless the session passed two-factor.
// Administrators and group owners must use two-factor; a session from before they set it up (or before
// they became one) cannot use their rights until they sign in again.
func RequireMFASession(w http.ResponseWriter, r *http.Request) bool {
	if PassedMFA(r) {
		return true
	}
	Fail(w, r, fault.MFASessionNeeded.With("this needs a session that passed two-factor: step up at /mfa/stepup, or sign in again with two-factor"))
	return false
}

// RequireRoleMFASession is RequireMFASession for an administrator's, group owner's or app admin's rights:
// with REQUIRE_ROLE_MFA off, any session may use them.
func RequireRoleMFASession(w http.ResponseWriter, r *http.Request) bool {
	return !db.RoleMFA() || RequireMFASession(w, r)
}

// IsAdmin reports whether the request's account is a member of the built-in guardian-admins group, as read
// with its session in this request (Authenticate).
func IsAdmin(r *http.Request) bool {
	admin, _ := r.Context().Value(ctxIsAdmin).(bool)
	return admin
}

// AdminOnly requires a member of the built-in guardian-admins group, on routes that Authenticate protects.
func AdminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAdmin(r) {
			Fail(w, r, fault.Forbidden.With("only Guardian administrators may use this route"))
			return
		}
		if !RequireRoleMFASession(w, r) {
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSameOrigin blocks cross-site browser requests to the JSON API (CSRF defence, together with the
// SameSite=Lax session cookie). Browsers always send Origin on cross-origin and on POST requests; only
// origins listed in ISSUER_URL / ALLOWED_ORIGINS may change state. Requests without an Origin header
// (curl, service code) are not browser-driven and cannot ride a victim's cookie.
func RequireSameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			if origin := r.Header.Get("Origin"); origin != "" && !originAllowed(origin) {
				csrfRefusals.WithLabelValues("origin").Inc()
				Fail(w, r, fault.CrossSite.With("Origin "+origin+" is not the issuer or in ALLOWED_ORIGINS"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// ---- Short-lived cookies for multi-step flows -------------------------------

// flowCookieName is the cookie's name: name, with the __Host- prefix when cookies are Secure.
func flowCookieName(name string) string {
	if secureCookies() {
		return "__Host-" + name
	}
	return name
}

// SetFlowCookie sets a short-lived cookie that ties a step of a flow (such as a sign-up waiting for its
// email confirmation) to this browser.
func SetFlowCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: flowCookieName(name), Value: value, Path: "/", MaxAge: int(maxAge.Seconds()),
		HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// FlowCookie returns the value of a flow cookie, or "".
func FlowCookie(r *http.Request, name string) string {
	if c, err := r.Cookie(flowCookieName(name)); err == nil {
		return c.Value
	}
	return ""
}

// ClearFlowCookie removes a flow cookie.
func ClearFlowCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name: flowCookieName(name), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}
