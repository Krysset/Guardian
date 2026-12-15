package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"guardian/internal/account"
	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// signupPage is S2. With email on, the form asks for an address (optional unless REQUIRE_EMAIL), and a
// sign-up with an address completes only once the address is confirmed (S2b, S12).
func signupPage(w http.ResponseWriter, r *http.Request) {
	returnTo := httpx.SafeReturnTo(r.URL.Query().Get("return_to"))
	if sess, ok := httpx.SessionFromRequest(r); ok {
		if returnTo != "" {
			http.Redirect(w, r, returnTo, http.StatusFound)
			return
		}
		signedInPage(w, r, sess)
		return
	}
	Render(w, http.StatusOK, "signup", Page{Title: "Create an account", CSRF: httpx.CSRFToken(w, r), ReturnTo: returnTo, AppName: appSigningIn(r.Context(), returnTo)})
}

func signupSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	username := strings.TrimSpace(r.PostFormValue("username"))
	email := ""
	if mail.Enabled() {
		email = strings.TrimSpace(r.PostFormValue("email"))
	}
	password, password2 := r.PostFormValue("password"), r.PostFormValue("password2")
	returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to"))
	page := Page{Title: "Create an account", ReturnTo: returnTo, FieldErrors: map[string]string{}}
	if len(username) <= 64 {
		page.Login = username
	}
	if len(email) <= 254 {
		page.Email = email
	}
	show := func(status int) {
		page.CSRF = httpx.CSRFToken(w, r)
		page.AppName = appSigningIn(r.Context(), page.ReturnTo)
		Render(w, status, "signup", page)
	}
	if !httpx.CSRFValid(r) {
		page.Error = fault.FormExpired.Message
		show(http.StatusForbidden)
		return
	}
	// The honeypot: people never see this field; bots that fill in every field do.
	if r.PostFormValue("website") != "" {
		honeypotHit(r, "signup")
		page.Error = fault.SignupFailed.Message
		show(http.StatusBadRequest)
		return
	}
	if msg := checkFormPoW(r, "signup"); msg != "" {
		page.Error = msg
		show(http.StatusBadRequest)
		return
	}
	if !account.ValidUsername(username) {
		page.FieldErrors["username"] = fault.UsernameRule.Message
	}
	if email == "" && account.RequireEmail() {
		page.FieldErrors["email"] = fault.EmailMissing.Message
	} else if email != "" {
		if msg := emailProblem(email); msg != "" {
			page.FieldErrors["email"] = msg
		}
	}
	if msg := account.PasswordProblem(password, username); msg != "" {
		page.FieldErrors["password"] = msg
	} else if password != password2 {
		page.FieldErrors["password2"] = fault.PasswordsDiffer.Message
	}
	if len(page.FieldErrors) > 0 {
		show(http.StatusBadRequest)
		return
	}

	acct, err := account.CreateAccount(r, username, password, email != "")
	switch {
	case errors.Is(err, account.ErrUsernameTaken):
		page.FieldErrors["username"] = fault.UsernameTaken.Message
		show(http.StatusConflict)
		return
	case errors.Is(err, account.ErrBusy):
		page.Error = fault.BusySignup.Message
		show(http.StatusServiceUnavailable)
		return
	case errors.Is(err, account.ErrTooManySignups):
		page.Error = fault.TooManySignups.Message
		w.Header().Set("Retry-After", strconv.Itoa(int(account.SignupWindow.Seconds())))
		show(http.StatusTooManyRequests)
		return
	case err != nil:
		Fail(w, r, fault.Internal.From(err).With("failed to create an account"))
		return
	}

	if email != "" {
		// The account waits for its address. The cookie lets this browser resend the link, change the
		// address, and be signed in by the link.
		cookie, err := auth.RandomToken(32)
		if err == nil {
			err = account.SendConfirmation(r.Context(), acct, email, true, auth.HashToken(cookie), returnTo)
		}
		if err != nil {
			Fail(w, r, fault.Internal.From(err).With("failed to send the sign-up confirmation"))
			return
		}
		httpx.SetFlowCookie(w, signupCookie, cookie, db.PendingSignupLifetime)
		http.Redirect(w, r, "/signup/inbox", http.StatusSeeOther)
		return
	}

	// Sign-up signs the new account in and continues where it started.
	if _, err := startReplacingSession(w, r, acct.ID); err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to start a session"))
		return
	}
	rememberDevice(w, r, acct, false) // its first browser: nothing to tell
	db.TouchLogin(r.Context(), acct.ID)
	http.Redirect(w, r, continueTo(returnTo), http.StatusSeeOther)
}

// honeypotHit records a form whose hidden honeypot field was filled in: a bot, since people never see it.
// The audit log gets the first hit from an address each hour, not every one: a bot can send thousands a
// second, and audit entries are kept for months. The metric still counts them all.
func honeypotHit(r *http.Request, form string) {
	httpx.CountRefused(r.Context(), "honeypot")
	ip := httpx.ClientIP(r)
	if first, err := db.RateLimitFirst(r.Context(), "honeypot:ip:"+httpx.LimitAddress(ip), time.Hour); err == nil && first {
		db.Audit(r.Context(), "honeypot", "", "", ip, map[string]any{"form": form})
	}
}
