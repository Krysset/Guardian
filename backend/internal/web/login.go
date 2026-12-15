// Package web serves Guardian's own sign-in pages: sign in, sign up, choosing a new password, and the
// templates, styles and error pages they share. The OIDC package renders its consent, no-access and
// sign-out pages with the same templates.
package web

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"unicode"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"guardian/internal/auth"
	"guardian/internal/config"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/passkey"
	"guardian/internal/settings"
	db "guardian/internal/store"
)

// Mount registers the sign-in pages and their static files at the root of the router.
func Mount(r chi.Router) {
	r.Get("/", homePage)
	r.Get("/login", loginPage)
	r.Post("/login/passkey", passkeySubmit)
	r.Post("/login", loginSubmit)
	r.Get("/signup", signupPage)
	r.Post("/signup", signupSubmit)
	r.Get("/password", passwordPage)
	r.Post("/password", passwordSubmit)
	r.Get("/signup/inbox", inboxPage)
	r.Post("/signup/inbox", inboxSubmit)
	r.Get("/confirm", confirmPage)
	r.Post("/confirm", confirmSubmit)
	r.Get("/forgot", forgotPage)
	r.Post("/forgot", forgotSubmit)
	r.Get("/reset", resetPage)
	r.Post("/reset", resetSubmit)
	r.Get("/mfa", mfaPage)
	r.Post("/mfa", mfaSubmit)
	r.Post("/mfa/cancel", mfaCancel)
	r.Get("/mfa/setup", mfaSetupPage)
	r.Get("/mfa/stepup", stepUpPage)
	r.Post("/mfa/setup", mfaSetupSubmit)
	r.Post("/request-access", requestAccessSubmit)
	r.Get("/static/*", serveStatic)
	r.Head("/static/*", serveStatic)
	r.Get("/media/{id}", serveMedia)
	r.Head("/media/{id}", serveMedia)
}

// Sign-ins on the sign-in pages. Neither metric has anything about who: only how, and why not.
var (
	loginsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "guardian", Name: "logins_total",
		Help: "Completed sign-ins by method: password, passkey, password_and_code, password_and_key, " +
			"password_and_recovery_code. A sign-in that fails at any step is counted in guardian_login_failures_total instead.",
	}, []string{"method"})
	loginFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "guardian", Name: "login_failures_total",
		Help: "Failed steps on the sign-in pages (signing in, and the two-factor step before an app that requires it), " +
			"by the factor that failed and why. Attempts refused by the rate limiter are in guardian_rate_limited_total.",
	}, []string{"factor", "reason"})
)

// loginFailureLabels are every factor and reason pair that can happen, so each series exists from the
// start: a graph or an alert of a rate never misses the first failure.
var loginFailureLabels = [][2]string{
	{"password", "wrong_password"}, {"password", "unknown_account"}, {"password", "account_disabled"},
	{"password", "email_unconfirmed"},
	{"passkey", "not_recognised"}, {"passkey", "account_disabled"}, {"passkey", "expired"},
	{"code", "wrong_code"}, {"recovery_code", "wrong_code"}, {"key", "not_recognised"}, {"key", "expired"},
}

func init() {
	for _, m := range []string{"password", "passkey", "password_and_code", "password_and_key", "password_and_recovery_code"} {
		loginsTotal.WithLabelValues(m)
	}
	for _, l := range loginFailureLabels {
		loginFailures.WithLabelValues(l[0], l[1])
	}
}

// Login throttling uses Postgres counters (shared by all replicas). Failures are counted per account and
// IP address together: by default 5 in 15 minutes block that address for that account, and nobody else. A
// separate limit counts every failure from one address, whatever the account. Accounts are never locked,
// so nobody can lock someone else out by guessing their password. The limits are settings
// (config.LoginLimits).
func loginLimits() config.LoginLimits { return settings.Get().LoginLimits }

var wrongLogin = fault.WrongLogin.Message

// continueTo is where a finished sign-in page sends the browser: back into the app's sign-in, or Home.
func continueTo(returnTo string) string {
	if returnTo != "" {
		return returnTo
	}
	return "/"
}

// MustChangePasswordURL is the page an account with a temporary password must pass before anything else.
func MustChangePasswordURL(returnTo string) string {
	if returnTo == "" {
		return "/password"
	}
	return "/password?return_to=" + url.QueryEscape(returnTo)
}

// signedInPage is S8: the browser already has a session and nowhere to go.
func signedInPage(w http.ResponseWriter, r *http.Request, sess db.Session) {
	if sess.MustChangePassword {
		http.Redirect(w, r, MustChangePasswordURL(""), http.StatusFound)
		return
	}
	Render(w, http.StatusOK, "signedin", Page{Title: "Signed in", Username: sess.Username, CSRF: httpx.CSRFToken(w, r)})
}

func loginPage(w http.ResponseWriter, r *http.Request) {
	returnTo := httpx.SafeReturnTo(r.URL.Query().Get("return_to"))
	if sess, ok := httpx.SessionFromRequest(r); ok {
		// An app asked for a fresh sign-in (prompt=login or max_age): show the form, with the username.
		if r.URL.Query().Get("again") == "1" && returnTo != "" {
			page := Page{ReturnTo: returnTo, Notice: "Sign in again to continue.", Login: sess.Username}
			if h := loginHint(r); h != "" {
				page.Login = h
			}
			renderLogin(w, r, page, http.StatusOK)
			return
		}
		if returnTo != "" {
			http.Redirect(w, r, returnTo, http.StatusFound)
			return
		}
		signedInPage(w, r, sess)
		return
	}
	// The app's login_hint fills in the username; the page is the same whether or not it names an account.
	page := Page{ReturnTo: returnTo, Login: loginHint(r)}
	if r.URL.Query().Get("reason") == "expired" {
		page.Notice = "Your session ended. Sign in again to continue."
	}
	switch r.URL.Query().Get("reset") {
	case "done":
		page.Notice = "Your password was changed, and every session was signed out. Sign in with the new one."
	case "passkey":
		page.Notice = "Your passkey was added, and every session was signed out. Sign in with it."
	}
	renderLogin(w, r, page, http.StatusOK)
}

// appSigningIn names the app a sign-in continues to (return_to is its /authorize request), so the sign-in
// and sign-up pages can say "to continue to Mastro": people check it against the app they came from. An
// unknown or disabled app is never named.
func appSigningIn(ctx context.Context, returnTo string) string {
	u, err := url.Parse(returnTo)
	if err != nil || u.Path != "/authorize" {
		return ""
	}
	app, err := db.GetAppByClientID(ctx, u.Query().Get("client_id"))
	if err != nil || !app.Enabled {
		return ""
	}
	return app.PrettyName
}

// loginHint is the username an app expects (hint, from login_hint), only with a return_to and when short
// and printable.
func loginHint(r *http.Request) string {
	h := strings.TrimSpace(r.URL.Query().Get("hint"))
	if r.URL.Query().Get("return_to") == "" || len(h) > 254 || strings.ContainsFunc(h, unicode.IsControl) {
		return ""
	}
	return h
}

// passkeyCookie holds the sign-in page's passkey challenge, so the answer must come from this browser.
const passkeyCookie = "guardian_passkey"

// renderLogin shows S1. Every view carries a fresh passkey challenge for "Sign in with a passkey" and the
// browser's passkey suggestions in the username field; without JavaScript they are simply not offered.
func renderLogin(w http.ResponseWriter, r *http.Request, page Page, status int) {
	page.Title, page.CSRF = "Sign in", httpx.CSRFToken(w, r)
	page.AppName = appSigningIn(r.Context(), page.ReturnTo)
	if page.PoW == nil && loginNeedsPoW(r) {
		if p, err := newPoW(); err != nil {
			slog.ErrorContext(r.Context(), "failed to make a proof-of-work puzzle", "error", err)
		} else {
			page.PoW = &p
		}
	}
	if opts, token, err := passkey.BeginPasskeyLogin(); err != nil {
		if !errors.Is(err, passkey.ErrOff) {
			slog.ErrorContext(r.Context(), "failed to start a passkey sign-in", "error", err)
		}
	} else {
		page.KeyOptions = string(opts)
		httpx.SetFlowCookie(w, passkeyCookie, token, passkey.Timeout)
	}
	Render(w, status, "login", page)
}

// passkeySubmit is "Sign in with a passkey" (V8): the passkey is both factors, so the session counts as
// having passed two-factor. Failures count against the address like wrong passwords.
func passkeySubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to"))
	showError := func(status int, msg string) {
		renderLogin(w, r, Page{Error: msg, ReturnTo: returnTo}, status)
	}
	if !httpx.CSRFValid(r) {
		showError(http.StatusForbidden, fault.FormExpired.Message)
		return
	}
	token := httpx.FlowCookie(r, passkeyCookie)
	httpx.ClearFlowCookie(w, passkeyCookie)
	ip := httpx.ClientIP(r)
	ipKey := "login:ip:" + httpx.LimitAddress(ip)
	// Counted before it is checked, so attempts sent together cannot all slip under the limit; a passkey
	// that works gives it back.
	if n, _ := db.RateLimitHit(r.Context(), ipKey, loginLimits().Window); n > loginLimits().PerIP {
		httpx.CountRefused(r.Context(), "login")
		showError(http.StatusTooManyRequests, fault.TooManyFailures.Message)
		return
	}
	accountID, name, err := passkey.FinishPasskeyLogin(r.Context(), token, []byte(r.PostFormValue("credential")))
	var acct db.Account
	reason := "not_recognised"
	if err == nil {
		if acct, err = db.GetAccount(r.Context(), accountID); err == nil && acct.Status != "active" {
			err, reason = passkey.ErrNotRecognised, "account_disabled"
		}
	}
	switch {
	case errors.Is(err, passkey.ErrExpired):
		loginFailures.WithLabelValues("passkey", "expired").Inc()
		showError(http.StatusBadRequest, fault.TookTooLong.Message)
		return
	case err != nil:
		if !errors.Is(err, passkey.ErrNotRecognised) && !errors.Is(err, sql.ErrNoRows) {
			slog.ErrorContext(r.Context(), "failed to check a passkey", "error", err)
		}
		loginFailures.WithLabelValues("passkey", reason).Inc()
		db.Audit(r.Context(), "login.failure", accountID, "", ip, map[string]any{"method": "passkey"})
		showError(http.StatusUnauthorized, fault.PasskeyUnknown.Message)
		return
	}
	db.RateLimitRefund(r.Context(), ipKey, loginLimits().Window)
	finishSignIn(w, r, acct, "passkey", map[string]any{"method": "passkey", "key_name": name}, returnTo, "hwk", "user")
}

// signInsPerAccount is how many right passwords one account may send in the login window. Ordinary use is a
// sign-in per device now and then; more is someone keeping the password checks busy.
const signInsPerAccount = 20

func loginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	login := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to"))
	powNeeded := false // this account's sign-in needs a puzzle even where the address does not
	showError := func(status int, msg string) {
		if len(login) > 256 {
			login = ""
		}
		page := Page{Error: msg, ReturnTo: returnTo, Login: login}
		if powNeeded {
			if p, err := newPoW(); err == nil {
				page.PoW = &p
			}
		}
		renderLogin(w, r, page, status)
	}
	if !httpx.CSRFValid(r) {
		showError(http.StatusForbidden, fault.FormExpired.Message)
		return
	}
	ip := httpx.ClientIP(r)
	ipKey := "login:ip:" + httpx.LimitAddress(ip)

	if len(login) == 0 || len(login) > 256 || len(password) == 0 || len(password) > 1024 {
		showError(http.StatusUnauthorized, wrongLogin)
		return
	}
	acct, hash, err := db.GetAccountForLogin(r.Context(), login)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		// The database did not answer, which is not "no such account": say so in the log and to the person,
		// and count nothing against anyone, since no password was checked.
		slog.ErrorContext(r.Context(), "could not look up the account to sign in", "error", err)
		showError(http.StatusServiceUnavailable, fault.Unavailable.Message)
		return
	}
	// What was typed, as a keyed hash: a password typed into the name field is never stored, and the
	// per-address limit follows the name typed, not the account, so a username's failures never show on
	// its email address (which would tell whose address it is).
	typed := "name:" + auth.KeyedHash("login-name", strings.ToLower(login))
	userKey := "login:" + typed + ":ip:" + httpx.LimitAddress(ip)
	// Failures from every address count against what was typed, and only decide when a puzzle is needed.
	// Per name typed, not per account: counted per account, failures typed as an email address would
	// trigger the puzzle for the username, which would tell whose address it is.
	accountKey := "login:account:" + typed
	// The attempt is counted before it is checked, so attempts sent together cannot all slip under the
	// limits; a correct password gives it back. The address first: once it is over its limit, nothing more
	// is written, so a flood of names cannot fill the counters.
	refuse := func() {
		// No password is checked, and the answer is the same for every account, so nothing needs hiding by
		// spending the time a check takes: a refusal must stay cheap, or the limit would not limit the load.
		httpx.CountRefused(r.Context(), "login")
		showError(http.StatusTooManyRequests, fault.TooManyFailures.Message)
	}
	// Right passwords are limited too, per account: one self-made account signing in over and over would
	// otherwise keep the password checks busy for everyone.
	successKey := "login-ok:account:" + acct.ID
	counts, cerr := db.CountLoginAttempt(r.Context(), ipKey, userKey, successKey, accountKey, loginLimits().PerIP, loginLimits().Window)
	if cerr != nil {
		slog.ErrorContext(r.Context(), "failed to count a sign-in attempt", "error", cerr)
	}
	ipN := counts.IP
	if ipN > loginLimits().PerIP || counts.User > loginLimits().PerAccountAndIP {
		refuse()
		return
	}
	if err == nil {
		if counts.Successes >= signInsPerAccount {
			db.RateLimitRefund(r.Context(), ipKey, loginLimits().Window, userKey)
			httpx.CountRefused(r.Context(), "login")
			showError(http.StatusTooManyRequests, fault.TooManyForAccount.Message)
			return
		}
	}
	// After a few failures from this address, or many against this account from anywhere, every attempt
	// must answer a puzzle first. The account is never locked: guessing just gets slow.
	if ipN-1 >= powAfterFailures || counts.AccountFails >= powAfterAccountFailures {
		powNeeded = true
		if r.PostFormValue("pow") == "" {
			// The form was shown without a puzzle: show it again, with one.
			powChecks.WithLabelValues("login", "missing").Inc()
			showError(http.StatusBadRequest, fault.PuzzleNeeded.Message)
			return
		}
		if msg := checkFormPoW(r, "login"); msg != "" {
			showError(http.StatusBadRequest, msg)
			return
		}
	}

	if auth.Busy() {
		db.RateLimitRefund(r.Context(), ipKey, loginLimits().Window, userKey)
		httpx.CountRefused(r.Context(), "busy")
		showError(http.StatusServiceUnavailable, fault.Busy.Message)
		return
	}
	valid, reason := false, "wrong_password"
	switch {
	case err == nil && hash != "" && (acct.Status == "active" || acct.Status == "pending"):
		valid = auth.VerifyPassword(password, hash)
	case err != nil: // sql.ErrNoRows: no account has that name or address
		reason = "unknown_account"
		auth.DummyVerify(password) // same cost whether or not the account exists
	default: // no password (only a passkey, or never set), or disabled
		if acct.Status != "active" && acct.Status != "pending" {
			reason = "account_disabled"
		}
		auth.DummyVerify(password)
	}
	if !valid {
		db.RateLimitHit(r.Context(), accountKey, loginLimits().Window)
		loginFailures.WithLabelValues("password", reason).Inc()
		// What was typed is recorded only when it names an account: an unknown name is sometimes a password
		// typed into the wrong field.
		meta := map[string]any{}
		if acct.ID != "" {
			meta["username"] = acct.Username
		}
		db.Audit(r.Context(), "login.failure", acct.ID, "", ip, meta)
		showError(http.StatusUnauthorized, wrongLogin)
		return
	}

	// The right password: the account's owner, so the guessing stops counting against it.
	db.LoginSucceeded(r.Context(), ipKey, userKey, successKey, accountKey, loginLimits().Window)
	if acct.Status == "pending" {
		// The right password, but the sign-up waits for its email confirmation.
		loginFailures.WithLabelValues("password", "email_unconfirmed").Inc()
		msg := fault.EmailUnconfirmed.Message
		if httpx.FlowCookie(r, signupCookie) != "" {
			msg += " To get a new one, go back to the check-your-inbox page."
		}
		showError(http.StatusForbidden, msg)
		return
	}
	next, reason, err := mfaAfterPassword(r.Context(), acct.ID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if next != "" {
		// The password was right; the session starts once the second factor is passed (or set up).
		db.Audit(r.Context(), "login.password_ok", acct.ID, "", ip, map[string]any{"next": next})
		f := mfaFlow{Account: acct.ID, Purpose: "signin", Setup: next == "setup", Reason: reason, ReturnTo: returnTo}
		if f.Setup {
			// A temporary password is replaced before two-factor is set up on it.
			f.NewPassword, f.Steps = acct.MustChangePassword, 2
			if f.NewPassword {
				f.Steps = 3
			}
		}
		startMFAFlow(w, r, f)
		return
	}
	finishSignIn(w, r, acct, "password", nil, returnTo, "pwd")
}
