package web

import (
	"context"
	"database/sql"
	"errors"
	"guardian/internal/logout"
	"guardian/internal/passkey"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// The pages behind Guardian's emails: confirming an address (S2b, S12), and resetting a forgotten password
// (S10, S11). Every link is a one-time account_token; only its hash is stored.

const (
	confirmLinkLifetime = 24 * time.Hour
	resetLinkLifetime   = time.Hour

	// signupCookie ties a sign-up that waits for its email confirmation to the browser that made it. The
	// confirmation link signs in only in that browser, so a mail scanner that opens the link, or anyone else
	// who gets it, confirms the address but gets no session.
	signupCookie = "guardian_signup"

	mailsPerAccount = 5 // links per account per hour; more are silently not sent
	mailWindow      = time.Hour
	forgotPerIP     = 20 // reset requests per address per hour
	resetPerIP      = 20 // new passwords sent from reset links per address per hour
)

// ErrTooManyMails means the account was sent too many links this hour; the link was not sent.
var ErrTooManyMails = errors.New("too many emails for this account; try again in an hour")

// SendConfirmation emails a link that confirms address for the account (E1). At sign-up, browser is the
// hash of the browser's sign-up cookie and returnTo is where sign-in continues afterwards.
func SendConfirmation(ctx context.Context, acct db.Account, address string, signup bool, browser, returnTo string) error {
	if allowed, err := mailAllowed(acct.ID); err != nil {
		return err
	} else if !allowed {
		return ErrTooManyMails
	}
	// Neither sign-up nor an address change tells whether an address is in use, so both look the same
	// either way: the link is made (so the address shows as waiting), but the address's owner gets E9 or E11
	// instead of it. Nobody ever sees that link, and it could not confirm a taken address anyway.
	used, err := db.EmailInUse(address)
	if err != nil {
		return err
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	t, err := db.CreateAccountToken(acct.ID, db.TokenEmailVerify, auth.HashToken(token), confirmLinkLifetime,
		db.TokenMetadata{Email: address, Signup: signup, Browser: browser, ReturnTo: returnTo})
	if err != nil {
		return err
	}
	// Whoever asks chooses the address, so each address gets only a few of these an hour, whoever asked
	// and from how many accounts: Guardian must not be a way to flood someone's inbox. Over the limit,
	// nothing is sent and the answer stays the same.
	if !recipientAllowed(address) {
		return nil
	}
	if used && signup {
		mail.Enqueue(ctx, mail.AddressHasAccount(address, httpx.Issuer+"/login", httpx.Issuer+"/forgot"))
		return nil
	}
	if used {
		mail.Enqueue(ctx, mail.AddressAddedElsewhere(address))
		return nil
	}
	mail.Enqueue(ctx, mail.ConfirmAddress(address, httpx.Issuer+"/confirm?token="+token, t.ExpiresAt, acct.Zoneinfo, signup))
	return nil
}

// mailsPerRecipient is how many address confirmations (E1, E9, E11) one address gets per mailWindow.
const mailsPerRecipient = 3

// recipientAllowed counts an email to address and reports whether it may still be sent this hour. The
// address is kept only as a keyed hash.
func recipientAllowed(address string) bool {
	n, err := db.RateLimitHit("mail:to:"+auth.KeyedHash("mail-to", strings.ToLower(address)), mailWindow)
	if err != nil || n > mailsPerRecipient {
		httpx.CountRefused("mail")
		return false
	}
	return true
}

// mailAllowed counts a link for the account and reports whether it may still be sent this hour, so nobody
// can flood an inbox through Guardian.
func mailAllowed(accountID string) (bool, error) {
	n, err := db.RateLimitHit("mail:account:"+accountID, mailWindow)
	if err != nil {
		return false, err
	}
	if n > mailsPerAccount {
		httpx.CountRefused("mail")
		return false, nil
	}
	return true, nil
}

// NotifyPasswordChanged sends E3 when the account has an email address.
func NotifyPasswordChanged(ctx context.Context, acct db.Account) {
	if acct.Email != "" {
		mail.Enqueue(ctx, mail.PasswordChanged(acct.Email, time.Now(), acct.Zoneinfo))
	}
}

// ---- S2b: check your inbox ----------------------------------------------------

// pendingSignup returns the confirmation the browser's sign-up waits for.
func pendingSignup(r *http.Request) (db.AccountToken, db.Account, bool) {
	cookie := httpx.FlowCookie(r, signupCookie)
	if cookie == "" {
		return db.AccountToken{}, db.Account{}, false
	}
	t, err := db.FindSignupToken(auth.HashToken(cookie))
	if err != nil && !errors.Is(err, db.ErrTokenExpired) && !errors.Is(err, db.ErrTokenUsed) {
		return db.AccountToken{}, db.Account{}, false
	}
	acct, err := db.GetAccount(t.AccountID)
	if err != nil || acct.Status != "pending" {
		return db.AccountToken{}, db.Account{}, false
	}
	return t, acct, true
}

func inboxPage(w http.ResponseWriter, r *http.Request) {
	t, _, ok := pendingSignup(r)
	if !ok {
		http.Redirect(w, r, "/signup", http.StatusFound)
		return
	}
	// The address in full: the person just typed it, and must be able to spot a typo. The page is only
	// reachable with this browser's sign-up cookie.
	Render(w, http.StatusOK, "inbox", Page{Title: "Check your inbox", CSRF: httpx.CSRFToken(w, r),
		Email: t.Metadata.Email, Change: r.URL.Query().Has("change")})
}

// inboxSubmit resends the link, or sends it to a corrected address.
func inboxSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	t, acct, ok := pendingSignup(r)
	if !ok {
		http.Redirect(w, r, "/signup", http.StatusSeeOther)
		return
	}
	page := Page{Title: "Check your inbox", Email: t.Metadata.Email, FieldErrors: map[string]string{}}
	show := func(status int) {
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, status, "inbox", page)
	}
	if !httpx.CSRFValid(r) {
		page.Error = fault.FormExpired.Message
		show(http.StatusForbidden)
		return
	}
	address := t.Metadata.Email
	if r.PostFormValue("action") == "change" {
		address = strings.TrimSpace(r.PostFormValue("email"))
		page.Change = true
		if msg := emailProblem(address); msg != "" {
			page.FieldErrors["email"] = msg
			show(http.StatusBadRequest)
			return
		}
	}
	err := SendConfirmation(r.Context(), acct, address, true, t.Metadata.Browser, t.Metadata.ReturnTo)
	if errors.Is(err, ErrTooManyMails) {
		page.Error = fault.TooManyLinks.Message
		show(http.StatusTooManyRequests)
		return
	}
	if err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to send a confirmation link"))
		return
	}
	page.Email, page.Change = address, false
	page.Notice = "We sent a new link. Only the newest link works."
	show(http.StatusOK)
}

// emailProblem returns what is wrong with an address typed at sign-up, or "". Whether another account uses it
// is not said here: SendConfirmation tells the address's owner instead.
func emailProblem(address string) string {
	if !ValidEmail(address) {
		return fault.EmailRule.Message
	}
	return ""
}

// ---- S12: email confirmation ----------------------------------------------------

// confirmPage is the link in the confirmation email. Opening it confirms nothing: mail filters open links
// by themselves, and would otherwise confirm an address someone else typed into their account. It shows a
// Confirm button (confirmSubmit). A change of address must also be confirmed while signed in to the account
// that asked for it, so the owner of the address cannot be made to confirm someone else's change.
func confirmPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	t, err := db.PeekAccountToken(auth.HashToken(token), db.TokenEmailVerify)
	if err != nil {
		confirmFailed(w, r, t, err)
		return
	}
	if !t.Metadata.Signup && !signedInAs(r, t.AccountID) {
		result(w, "warn", "Sign in to confirm", "Sign in to the account that asked for this address, then open the link again.",
			&Link{"Sign in", "/login?return_to=" + url.QueryEscape("/confirm?token="+token)})
		return
	}
	heading, msg := "Confirm your email address", "Confirm that "+t.Metadata.Email+" is your address."
	Render(w, http.StatusOK, "confirm", Page{Title: heading, Heading: heading, Message: msg, Token: token, CSRF: httpx.CSRFToken(w, r)})
}

// signedInAs reports whether the request's session belongs to the account.
func signedInAs(r *http.Request, accountID string) bool {
	sess, ok := httpx.SessionFromRequest(r)
	return ok && sess.AccountID == accountID
}

// confirmSubmit is the Confirm button of the email confirmation.
func confirmSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	token := r.PostFormValue("token")
	if !httpx.CSRFValid(r) {
		http.Redirect(w, r, "/confirm?token="+url.QueryEscape(token), http.StatusSeeOther)
		return
	}
	if p, err := db.PeekAccountToken(auth.HashToken(token), db.TokenEmailVerify); err == nil && !p.Metadata.Signup &&
		!signedInAs(r, p.AccountID) {
		http.Redirect(w, r, "/confirm?token="+url.QueryEscape(token), http.StatusSeeOther)
		return
	}
	t, err := db.ConfirmEmail(auth.HashToken(token))
	ip := httpx.ClientIP(r)
	switch {
	case err == nil:
		db.Audit("email.confirmed", t.AccountID, "", ip, map[string]any{"signup": t.Metadata.Signup})
		if t.Metadata.Signup {
			signups.WithLabelValues("confirmed").Inc()
		}
		if !t.Metadata.Signup {
			result(w, "ok", "Email address confirmed", "Thanks. You can now reset your password by email.", &Link{"Go to Home", "/"})
			return
		}
		// The sign-up is complete. Sign in only in the browser that signed up.
		if cookie := httpx.FlowCookie(r, signupCookie); cookie != "" && auth.HashToken(cookie) == t.Metadata.Browser {
			httpx.ClearFlowCookie(w, signupCookie)
			if _, err := startReplacingSession(w, r, t.AccountID); err != nil {
				ServerError(w, r, err)
				return
			}
			rememberDevice(w, r, db.Account{ID: t.AccountID}, false) // its first browser: nothing to tell
			db.TouchLogin(t.AccountID)
			// Back into the app's sign-in, or Home, which says the account is ready.
			next := httpx.SafeReturnTo(t.Metadata.ReturnTo)
			if next == "" {
				next = "/?welcome"
			}
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
		result(w, "ok", "Email address confirmed", "Your account is ready. Sign in to continue.", &Link{"Sign in", "/login"})
	case errors.Is(err, db.ErrEmailTaken):
		if t.Metadata.Signup {
			result(w, "warn", "This address can't be used", "Another account started using it first. Choose a different address.",
				&Link{"Change the address", "/signup/inbox?change"})
			return
		}
		result(w, "warn", "This address can't be used", "Another account started using it first. Choose a different address.", &Link{"Go to Home", "/"})
	default:
		confirmFailed(w, r, t, err)
	}
}

// confirmFailed shows why a confirmation link does not work.
func confirmFailed(w http.ResponseWriter, r *http.Request, t db.AccountToken, err error) {
	switch {
	case t.Metadata.Signup && errors.Is(err, db.ErrTokenExpired):
		result(w, "warn", "This link has expired", "Ask for a new one.", &Link{"Send a new link", "/signup/inbox"})
	case errors.Is(err, db.ErrTokenUsed):
		result(w, "warn", "This link was already used", "Each link works once. If your address is not confirmed yet, ask for a new link.", &Link{"Go to Home", "/"})
	case errors.Is(err, db.ErrTokenExpired), errors.Is(err, db.ErrTokenInvalid):
		result(w, "warn", "This link has expired", "Ask for a new one.", &Link{"Go to Home", "/"})
	default:
		Fail(w, r, fault.Internal.From(err).With("failed to confirm an email address"))
	}
}

// result shows the outcome of a link (S12 and the reset link's states).
func result(w http.ResponseWriter, icon, heading, message string, link *Link) {
	Render(w, http.StatusOK, "result", Page{Title: heading, Heading: heading, Message: message, Link: link, Icon: icon})
}

// ---- S10, S11: forgot and reset password ---------------------------------------------

func forgotPage(w http.ResponseWriter, r *http.Request) {
	if !mail.Enabled() {
		NotFoundHandler(w, r)
		return
	}
	Render(w, http.StatusOK, "forgot", Page{Title: "Forgot password", CSRF: httpx.CSRFToken(w, r)})
}

// forgotSubmit always answers the same, whether or not the account exists or has an address. The email
// goes out in the background, so the answer takes the same time too.
func forgotSubmit(w http.ResponseWriter, r *http.Request) {
	if !mail.Enabled() {
		NotFoundHandler(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	login := strings.TrimSpace(r.PostFormValue("username"))
	page := Page{Title: "Forgot password"}
	if len(login) <= 256 {
		page.Login = login
	}
	if !httpx.CSRFValid(r) {
		page.Error = fault.FormExpired.Message
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, http.StatusForbidden, "forgot", page)
		return
	}
	ip := httpx.ClientIP(r)
	if r.PostFormValue("website") != "" {
		// The honeypot: answer as if the link was sent, and send nothing.
		honeypotHit(r, "forgot")
		Render(w, http.StatusOK, "forgot", Page{Title: "Forgot password", Sent: true})
		return
	}
	if msg := checkFormPoW(r, "forgot"); msg != "" {
		page.Error = msg
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, http.StatusBadRequest, "forgot", page)
		return
	}
	n, err := db.RateLimitHit("forgot:ip:"+httpx.LimitAddress(ip), mailWindow)
	if err != nil {
		ServerError(w, r, err)
		return
	}
	if n > forgotPerIP {
		httpx.CountRefused("forgot")
		page.Error = fault.TooManyFromNetwork.Message
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, http.StatusTooManyRequests, "forgot", page)
		return
	}
	if login != "" && len(login) <= 256 {
		// After the answer, not before: looking the account up, making a link and queueing it takes longer
		// for a real account with an address, and the answer must not show that.
		ctx := context.WithoutCancel(r.Context()) // the answer is sent before this ends
		Background(func() {
			if err := sendResetLink(ctx, login, ip); err != nil {
				slog.ErrorContext(ctx, "failed to send a password reset link", "error", err)
			}
		})
	}
	Render(w, http.StatusOK, "forgot", Page{Title: "Forgot password", Sent: true})
}

func sendResetLink(ctx context.Context, login, ip string) error {
	acct, _, err := db.GetAccountForLogin(login)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (acct.Email == "" || acct.Status != "active")) {
		return nil
	}
	if err != nil {
		return err
	}
	if allowed, err := mailAllowed(acct.ID); err != nil || !allowed {
		return err
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	t, err := db.CreateAccountToken(acct.ID, db.TokenPasswordReset, auth.HashToken(token), resetLinkLifetime, db.TokenMetadata{})
	if err != nil {
		return err
	}
	db.Audit("password.reset_requested", acct.ID, "", ip, nil)
	mail.Enqueue(ctx, mail.ResetPassword(acct.Email, httpx.Issuer+"/reset?token="+url.QueryEscape(token), t.ExpiresAt, acct.Zoneinfo))
	return nil
}

func resetExpired(w http.ResponseWriter) {
	result(w, "warn", "This link no longer works", "Reset links work once, for an hour. Ask for a new one.",
		&Link{"Send a new link", "/forgot"})
}

func resetPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	link, err := db.PeekAccountToken(auth.HashToken(token), db.TokenPasswordReset)
	if err != nil {
		resetExpired(w)
		return
	}
	// An account without a password gets a passkey back, unless the person chooses a password (U22).
	if acct, err := db.GetAccount(link.AccountID); err == nil && !acct.HasPassword && r.URL.Query().Get("password") == "" {
		renderPasskeyReset(w, r, acct, Page{Token: token}, http.StatusOK)
		return
	}
	Render(w, http.StatusOK, "reset", Page{Title: "Reset password", CSRF: httpx.CSRFToken(w, r), Token: token})
}

// renderPasskeyReset is S12 for an account that signs in with passkeys only: add a passkey on this device,
// after a code from its authenticator app or a recovery code when it has one, so the email alone does not
// take an account that has two-factor.
func renderPasskeyReset(w http.ResponseWriter, r *http.Request, acct db.Account, page Page, status int) {
	opts, keyToken, err := passkey.BeginPasskeyRegistration(acct.ID)
	if err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to start adding a passkey"))
		return
	}
	st, err := db.GetMFAStatus(acct.ID)
	if err != nil {
		ServerError(w, r, err)
		return
	}
	page.Title, page.KeyOptions, page.KeyToken = "Add a passkey", string(opts), keyToken
	page.AskCode = st.TOTP || st.RecoveryCodesLeft > 0
	page.CSRF = httpx.CSRFToken(w, r)
	if page.FieldErrors == nil {
		page.FieldErrors = map[string]string{}
	}
	Render(w, status, "reset", page)
}

// resetWithPasskey finishes S12 for an account without a password: the new passkey is checked, then the
// code if the account has one, then the link is used, the passkey saved and every session ended, together.
func resetWithPasskey(w http.ResponseWriter, r *http.Request, token string, link db.AccountToken) {
	acct, err := db.GetAccount(link.AccountID)
	if err != nil || acct.HasPassword {
		resetExpired(w)
		return
	}
	page := Page{Token: token, FieldErrors: map[string]string{}}
	again := func(status int) { renderPasskeyReset(w, r, acct, page, status) }
	if n, err := db.RateLimitHit("reset:ip:"+httpx.LimitAddress(httpx.ClientIP(r)), mailWindow); err != nil {
		ServerError(w, r, err)
		return
	} else if n > resetPerIP {
		httpx.CountRefused("reset")
		page.Error = fault.TooManyFromNetwork.Message
		again(http.StatusTooManyRequests)
		return
	}
	key, err := passkey.FinishRegistration(acct.ID, r.PostFormValue("key_token"), []byte(r.PostFormValue("credential")))
	if err != nil {
		page.Error = fault.PasskeyNotAdded.Message
		again(http.StatusBadRequest)
		return
	}
	// Checked before the code, which may be a recovery code used up by checking it: a reset that would
	// fail anyway must not cost one.
	if inUse, err := db.CredentialRegistered(key.ID); err != nil {
		ServerError(w, r, err)
		return
	} else if inUse {
		page.Error = fault.PasskeyElsewhere.Message
		again(http.StatusConflict)
		return
	}
	st, err := db.GetMFAStatus(acct.ID)
	if err != nil {
		ServerError(w, r, err)
		return
	}
	if st.TOTP || st.RecoveryCodesLeft > 0 {
		code := strings.TrimSpace(r.PostFormValue("code"))
		recovery := !(len(code) == 6 && strings.Trim(code, "0123456789") == "")
		ok, _, _, err := VerifySecondFactor(acct.ID, code, recovery)
		switch {
		case errors.Is(err, ErrTooManyAttempts):
			page.Error = fault.TooManyCodes.Message
			again(http.StatusTooManyRequests)
			return
		case err != nil:
			ServerError(w, r, err)
			return
		case !ok:
			page.FieldErrors["code"] = fault.WrongCode.Message
			again(http.StatusBadRequest)
			return
		}
	}
	name, _ := KeyName("Passkey added with a reset link")
	t, notices, err := db.ResetWithPasskey(auth.HashToken(token), name, key.ID, key.Credential, key.SignCount)
	switch {
	case errors.Is(err, db.ErrTokenInvalid), errors.Is(err, db.ErrTokenExpired), errors.Is(err, db.ErrTokenUsed):
		resetExpired(w)
		return
	case errors.Is(err, db.ErrCredentialInUse):
		page.Error = fault.PasskeyElsewhere.Message
		again(http.StatusConflict)
		return
	case err != nil:
		Fail(w, r, fault.Internal.From(err).With("failed to add a passkey with a reset link"))
		return
	}
	logout.Send(r.Context(), notices)
	if sess, ok := httpx.SessionFromRequest(r); !ok || sess.AccountID == t.AccountID {
		httpx.ClearSessionCookie(w)
	}
	db.Audit("password.reset", t.AccountID, "", httpx.ClientIP(r), map[string]any{"sessions_ended": true, "passkey_added": name})
	if acct.Email != "" {
		mail.Enqueue(r.Context(), mail.PasskeyRecovered(acct.Email, time.Now(), acct.Zoneinfo))
	}
	http.Redirect(w, r, "/login?reset=passkey", http.StatusSeeOther)
}

func resetSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	token := r.PostFormValue("token")
	page := Page{Title: "Reset password", Token: token, FieldErrors: map[string]string{}}
	show := func(status int) {
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, status, "reset", page)
	}
	if !httpx.CSRFValid(r) {
		page.Error = fault.FormExpired.Message
		show(http.StatusForbidden)
		return
	}
	// Hashing costs 64 MiB and is shared with sign-in, so it happens only for a live link, from an address
	// within its limit, and when the hasher is not already full: a flood of made-up links must not make
	// sign-in answer "busy" for everyone.
	link, err := db.PeekAccountToken(auth.HashToken(token), db.TokenPasswordReset)
	if err != nil {
		resetExpired(w)
		return
	}
	if r.PostFormValue("method") == "passkey" {
		resetWithPasskey(w, r, token, link)
		return
	}
	username := ""
	if acct, err := db.GetAccount(link.AccountID); err == nil {
		username = acct.Username
	}
	password, password2 := r.PostFormValue("password"), r.PostFormValue("password2")
	if msg := PasswordProblem(password, username); msg != "" {
		page.FieldErrors["password"] = msg
	} else if password != password2 {
		page.FieldErrors["password2"] = fault.PasswordsDiffer.Message
	}
	if len(page.FieldErrors) > 0 {
		show(http.StatusBadRequest)
		return
	}
	if n, err := db.RateLimitHit("reset:ip:"+httpx.LimitAddress(httpx.ClientIP(r)), mailWindow); err != nil {
		ServerError(w, r, err)
		return
	} else if n > resetPerIP {
		httpx.CountRefused("reset")
		page.Error = fault.TooManyFromNetwork.Message
		show(http.StatusTooManyRequests)
		return
	}
	if auth.Busy() {
		httpx.CountRefused("busy")
		page.Error = fault.Busy.Message
		show(http.StatusServiceUnavailable)
		return
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		ServerError(w, r, err)
		return
	}
	t, notices, err := db.ResetPassword(auth.HashToken(token), hash)
	switch {
	case errors.Is(err, db.ErrTokenInvalid), errors.Is(err, db.ErrTokenExpired), errors.Is(err, db.ErrTokenUsed):
		resetExpired(w)
		return
	case err != nil:
		Fail(w, r, fault.Internal.From(err).With("failed to reset a password"))
		return
	}
	logout.Send(r.Context(), notices)
	// The reset ended every session of the account, this browser's too if it was one; another account's
	// session in this browser is not the reset's business and stays.
	if sess, ok := httpx.SessionFromRequest(r); !ok || sess.AccountID == t.AccountID {
		httpx.ClearSessionCookie(w)
	}
	db.Audit("password.reset", t.AccountID, "", httpx.ClientIP(r), map[string]any{"sessions_ended": true})
	if acct, err := db.GetAccount(t.AccountID); err == nil {
		NotifyPasswordChanged(r.Context(), acct)
	}
	http.Redirect(w, r, "/login?reset=done", http.StatusSeeOther)
}
