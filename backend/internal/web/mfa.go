package web

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"guardian/internal/account"
	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/logout"
	"guardian/internal/passkey"
	db "guardian/internal/store"
)

// Two-factor at sign-in (S13, and S14 for a security key) and the required setup (S15, S16), as pages. The
// rules they follow (checking a code or key, setting one up, recovery codes) are in package account, which
// the API uses too.
//
// Between the password and the second factor the browser holds no session, only a sealed flow cookie
// (encrypted with the key encryption key) that names the account and where sign-in continues. The setup
// carries its state the same way, in a sealed token in the form, so nothing waits in the database until
// the setup is finished.

const (
	mfaCookie       = "guardian_mfa"
	mfaFlowLifetime = 10 * time.Minute
)

// mfaFlow is the sign-in waiting for its second factor.
type mfaFlow struct {
	Account  string `json:"a"`
	Purpose  string `json:"p"` // "signin" (no session yet) or "stepup" (a session that must add two-factor)
	Setup    bool   `json:"s"` // two-factor must be set up first (S15)
	Reason   string `json:"r"` // why it is required, for S15
	ReturnTo string `json:"t"`
	Expires  int64  `json:"e"`
	// Password is a fingerprint of the account's password hash when the flow began: a password change or
	// reset in between ends the flow.
	Password string `json:"w"`
	// NewPassword: the account has a temporary password and must set two-factor up. It chooses its own
	// password first (S3, within the flow), so the second factor is never set up on a password someone
	// else knows. Steps is how many pages the setup takes in all (2, or 3 with the new password), for
	// "Step 2 of 3" on each.
	NewPassword bool `json:"n,omitempty"`
	Steps       int  `json:"k,omitempty"`
}

// passwordFingerprint identifies the account's current password hash without revealing it.
func passwordFingerprint(ctx context.Context, accountID string) string {
	hash, err := db.GetPasswordHash(ctx, accountID)
	if err != nil {
		return ""
	}
	return auth.HashToken("pw:" + hash)[:16]
}

func startMFAFlow(w http.ResponseWriter, r *http.Request, f mfaFlow) {
	f.Expires = time.Now().Add(mfaFlowLifetime).Unix()
	f.Password = passwordFingerprint(r.Context(), f.Account)
	sealed, err := auth.SealJSON("mfa-flow", f)
	if err != nil {
		serverError(w, r, err)
		return
	}
	httpx.SetFlowCookie(w, mfaCookie, sealed, mfaFlowLifetime)
	target := "/mfa"
	switch {
	case f.NewPassword:
		target = "/password"
	case f.Setup:
		target = "/mfa/setup"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func readMFAFlow(r *http.Request) (mfaFlow, bool) {
	var f mfaFlow
	if !auth.OpenJSON("mfa-flow", httpx.FlowCookie(r, mfaCookie), &f) || time.Now().Unix() > f.Expires ||
		(f.Purpose != "signin" && f.Purpose != "stepup") || f.Password != passwordFingerprint(r.Context(), f.Account) {
		return mfaFlow{}, false
	}
	if f.Purpose == "stepup" {
		// A step-up belongs to the session that started it.
		sess, ok := httpx.SessionFromRequest(r)
		if !ok || sess.AccountID != f.Account {
			return mfaFlow{}, false
		}
	}
	return f, true
}

// mfaAfterPassword decides what follows a correct password: the second factor if the account has one,
// the setup if it must have one, or nothing ("") to sign in straight away.
func mfaAfterPassword(ctx context.Context, accountID string) (next, reason string, err error) {
	has, reason, err := db.SecondFactorNeeds(ctx, accountID)
	switch {
	case err != nil || has:
		return "challenge", "", err
	case reason == "":
		return "", "", nil
	}
	return "setup", reason, nil
}

// StepUp sends a signed-in user through two-factor before continuing to returnTo: a code or a security key
// if they have one, otherwise the setup. appName says who requires it.
func StepUp(w http.ResponseWriter, r *http.Request, accountID, returnTo, appName string) {
	has, err := db.HasSecondFactor(r.Context(), accountID)
	if err != nil {
		serverError(w, r, err)
		return
	}
	startMFAFlow(w, r, mfaFlow{Account: accountID, Purpose: "stepup", Setup: !has, Steps: 2,
		Reason: appName + " requires two-factor.", ReturnTo: returnTo})
}

// stepUpPage is where the management UI sends a signed-in user whose session has not passed two-factor
// when a page needs it (an administrator's or group owner's rights, 403 mfa_required). It asks for a code,
// or sets two-factor up first, and returns to return_to (a page of the management UI). Without a session it
// is the sign-in page; a session that already passed two-factor goes straight back.
func stepUpPage(w http.ResponseWriter, r *http.Request) {
	returnTo := httpx.SafeReturnTo(r.URL.Query().Get("return_to"))
	sess, ok := httpx.SessionFromRequest(r)
	if !ok {
		target := "/login"
		if returnTo != "" {
			target += "?return_to=" + url.QueryEscape(returnTo)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	if httpx.TwoFactor(sess.AMR) {
		http.Redirect(w, r, continueTo(returnTo), http.StatusFound)
		return
	}
	area := "The admin area"
	if strings.HasPrefix(returnTo, "/account") {
		area = "This part of your account"
	}
	StepUp(w, r, sess.AccountID, returnTo, area)
}

// ---- S13, S14: the second factor ---------------------------------------------------

// mfaMode picks what S13 asks for: ?recovery, ?key or ?code, else the authenticator code if the account has
// the app and the security key if it has only keys.
func mfaMode(r *http.Request, st db.MFAStatus) string {
	q := r.URL.Query()
	switch {
	case q.Has("recovery"):
		return "recovery"
	case q.Has("key") && len(st.SecurityKeys) > 0, !st.TOTP && len(st.SecurityKeys) > 0 && !q.Has("code"):
		return "key"
	}
	return "code"
}

// renderMFA shows S13 (a code), or S14 (a security key: the page carries a fresh challenge).
func renderMFA(w http.ResponseWriter, r *http.Request, f mfaFlow, mode string, page Page, status int) {
	st, err := db.GetMFAStatus(r.Context(), f.Account)
	if err != nil {
		serverError(w, r, err)
		return
	}
	if mode == "" {
		mode = mfaMode(r, st)
	}
	page.Title = "Two-factor"
	page.StepUp = f.Purpose == "stepup"
	page.Recovery, page.Key = mode == "recovery", mode == "key"
	page.HasTOTP, page.HasKeys = st.TOTP, len(st.SecurityKeys) > 0
	if page.Key {
		opts, token, err := passkey.BeginLogin(r.Context(), f.Account)
		if err != nil {
			Fail(w, r, fault.Internal.From(err).With("failed to start a security key check"))
			return
		}
		page.KeyOptions, page.Token = string(opts), token
	}
	page.CSRF = httpx.CSRFToken(w, r)
	Render(w, status, "mfa", page)
}

func mfaPage(w http.ResponseWriter, r *http.Request) {
	f, ok := readMFAFlow(r)
	if !ok || f.Setup {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	renderMFA(w, r, f, "", Page{}, http.StatusOK)
}

func mfaSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	f, ok := readMFAFlow(r)
	if !ok || f.Setup {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	mode := r.PostFormValue("method")
	if mode != "recovery" && mode != "key" {
		mode = "code"
	}
	fail := func(status int, page Page) { renderMFA(w, r, f, mode, page, status) }
	if !httpx.CSRFValid(r) {
		fail(http.StatusForbidden, Page{Error: fault.FormExpired.Message})
		return
	}
	ip := httpx.ClientIP(r)
	if mode == "key" {
		name, err := account.VerifyKey(r.Context(), f.Account, r.PostFormValue("token"), []byte(r.PostFormValue("credential")))
		switch {
		case errors.Is(err, passkey.ErrExpired):
			loginFailures.WithLabelValues("key", "expired").Inc()
			fail(http.StatusBadRequest, Page{Error: fault.TookTooLong.Message})
		case errors.Is(err, passkey.ErrNotRecognised):
			loginFailures.WithLabelValues("key", "not_recognised").Inc()
			db.Audit(r.Context(), "mfa.failure", f.Account, "", ip, map[string]any{"method": "security_key"})
			fail(http.StatusUnauthorized, Page{Error: fault.KeyNotYours.Message})
		case err != nil:
			Fail(w, r, fault.Internal.From(err).With("failed to check a security key"))
		default:
			completeMFAFlow(w, r, f, "hwk", map[string]any{"method": "security_key", "key_name": name})
		}
		return
	}
	recovery := mode == "recovery"
	ok, method, left, err := account.VerifySecondFactor(r.Context(), f.Account, r.PostFormValue("code"), recovery)
	// A wrong code right after the right password: the owner hears of it (at most once a day), so a password
	// someone else knows is changed before they guess a code.
	if f.Purpose == "signin" && (errors.Is(err, account.ErrTooManyAttempts) || errors.Is(err, account.ErrTooManyToday) || (err == nil && !ok)) {
		account.WrongSecondFactorAfterPassword(r.Context(), f.Account, httpx.DescribeUserAgent(r.UserAgent()), ip)
	}
	switch {
	case errors.Is(err, account.ErrTooManyAttempts):
		msg := fault.TooManyCodesSignIn.Message
		if recovery {
			msg = fault.TooManyRecoveryCodes.Message
		}
		fail(http.StatusTooManyRequests, Page{Error: msg})
		return
	case errors.Is(err, account.ErrTooManyToday):
		fail(http.StatusTooManyRequests, Page{Error: fault.TooManyCodesToday.Message})
		return
	case err != nil:
		Fail(w, r, fault.Internal.From(err).With("failed to check a second factor"))
		return
	case !ok:
		factor := "code"
		if recovery {
			factor = "recovery_code"
		}
		loginFailures.WithLabelValues(factor, "wrong_code").Inc()
		db.Audit(r.Context(), "mfa.failure", f.Account, "", ip, map[string]any{"method": method})
		msg := fault.WrongCode.Message
		if recovery {
			msg = fault.WrongRecoveryCode.Message
		}
		fail(http.StatusUnauthorized, Page{FieldErrors: map[string]string{"code": msg}})
		return
	}
	detail := map[string]any{"method": method}
	if method == "recovery_code" {
		detail["recovery_codes_left"] = left
	}
	completeMFAFlow(w, r, f, "otp", detail)
}

// completeMFAFlow signs in, or steps the session up, once the second factor is passed. amr is the method:
// "otp" for a code, "hwk" for a security key.
func completeMFAFlow(w http.ResponseWriter, r *http.Request, f mfaFlow, amr string, detail map[string]any) {
	httpx.ClearFlowCookie(w, mfaCookie)
	ip := httpx.ClientIP(r)
	if f.Purpose == "stepup" {
		sess, ok := httpx.SessionFromRequest(r)
		if !ok || sess.AccountID != f.Account {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if err := db.StepUpSession(r.Context(), sess.ID, amr); err != nil {
			serverError(w, r, err)
			return
		}
		db.Audit(r.Context(), "mfa.step_up", f.Account, "", ip, detail)
		http.Redirect(w, r, continueTo(httpx.SafeReturnTo(f.ReturnTo)), http.StatusSeeOther)
		return
	}
	acct, err := db.GetAccount(r.Context(), f.Account)
	if err != nil || acct.Status != "active" {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	method := "password_and_code"
	if amr == "hwk" {
		method = "password_and_key"
	} else if detail["method"] == "recovery_code" {
		method = "password_and_recovery_code"
	}
	finishSignIn(w, r, acct, method, detail, httpx.SafeReturnTo(f.ReturnTo), "pwd", amr)
}

// finishSignIn starts the session and continues: to the new-password page first if the account has a
// temporary password, else back into the app's sign-in, or Home. method is the label of guardian_logins_total.
func finishSignIn(w http.ResponseWriter, r *http.Request, acct db.Account, method string, detail map[string]any, returnTo string, amr ...string) {
	// The browser already has a session. The same account signing in again ("Sign in again" for an app)
	// renews it: the fresh sign-in time and methods, and its apps stay signed in. A different account
	// replaces it: the old one ends, with its apps told, instead of living on unseen with its refresh tokens.
	var err error
	if old, ok := httpx.SessionFromRequest(r); ok && old.AccountID == acct.ID {
		err = httpx.RenewSession(r.Context(), w, old, amr...)
	} else {
		_, err = startReplacingSession(w, r, acct.ID, amr...)
	}
	if err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to start or renew a session"))
		return
	}
	loginsTotal.WithLabelValues(method).Inc()
	rememberDevice(w, r, acct, true)
	db.TouchLogin(r.Context(), acct.ID)
	db.Audit(r.Context(), "login.success", acct.ID, "", httpx.ClientIP(r), detail)
	if acct.MustChangePassword {
		returnTo = MustChangePasswordURL(returnTo)
	}
	http.Redirect(w, r, continueTo(returnTo), http.StatusSeeOther)
}

// startReplacingSession starts a session for accountID in this browser. A session the browser already has
// ends first, with its apps told, instead of living on unseen with its refresh tokens when the cookie is
// replaced: every new session goes through here (sign-in, sign-up, a sign-up's confirmation link).
func startReplacingSession(w http.ResponseWriter, r *http.Request, accountID string, amr ...string) (db.Session, error) {
	if old, ok := httpx.SessionFromRequest(r); ok {
		endSession(r, old, "replaced")
	}
	return httpx.StartSession(w, r, accountID, amr...)
}

// mfaCancel leaves the two-factor pages. A sign-in waiting for its second factor ("Cancel sign-in") is
// dropped. A step-up ("Not now") keeps its session, which simply did not step up, and goes Home: the person
// stays signed in to everything else.
func mfaCancel(w http.ResponseWriter, r *http.Request) {
	if !httpx.CSRFValid(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	f, ok := readMFAFlow(r)
	httpx.ClearFlowCookie(w, mfaCookie)
	if ok && f.Purpose == "stepup" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if sess, ok := httpx.SessionFromRequest(r); ok {
		endSession(r, sess, "two-factor")
		httpx.ClearSessionCookie(w)
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- S15, S16: the required setup ----------------------------------------------------

// setupAccount reads a setup flow. A setup flow only adds the first second factor: once the account has
// one (added elsewhere since the flow began), the flow is over, so it can never add or replace a factor
// of an account that already has one.
func setupAccount(r *http.Request) (mfaFlow, db.Account, bool) {
	f, ok := readMFAFlow(r)
	if !ok || !f.Setup || f.NewPassword {
		return mfaFlow{}, db.Account{}, false
	}
	if has, err := db.HasSecondFactor(r.Context(), f.Account); err != nil || has {
		return mfaFlow{}, db.Account{}, false
	}
	acct, err := db.GetAccount(r.Context(), f.Account)
	return f, acct, err == nil
}

// confirmPassword checks the account's password before a step-up adds its first second factor (a step-up
// starts from a session, which may be old or someone else's browser). Wrong passwords count against the
// same limit as confirming it's you in the management UI. It returns the error to show, or "".
func confirmPassword(r *http.Request, accountID, password string) string {
	switch err := account.CountReauthAttempt(r.Context(), accountID); {
	case errors.Is(err, account.ErrTooManyAttempts):
		return fault.TooManyPasswords.Message
	case err != nil:
		httpx.LogProblem(r, fault.Internal.From(err).With("counting a password confirmation"), fault.Stack(1))
		return fault.Internal.Message + " Reference: " + httpx.TraceID(r.Context())
	}
	switch ok, err := account.ReauthPasswordOK(r.Context(), accountID, password); {
	case errors.Is(err, account.ErrBusy):
		httpx.CountRefused(r.Context(), "busy")
		return fault.Busy.Message
	case err != nil || !ok:
		return fault.WrongPassword.Message
	}
	account.ReauthSucceeded(r.Context(), accountID)
	return ""
}

// setupSteps says where in the setup a page is ("Step 2 of 3"), or nothing for a setup of one page.
func setupSteps(f mfaFlow, n int) *Steps {
	if f.Steps < 2 {
		return nil
	}
	return &Steps{N: f.Steps - 2 + n, Of: f.Steps}
}

// renderSetup shows S15: the authenticator app (a QR code), or a security key (?method=key). reuse is the
// setup token of the QR code already shown, so a wrong password leaves the code the person may have scanned.
func renderSetup(w http.ResponseWriter, r *http.Request, f mfaFlow, acct db.Account, key bool, page Page, status int, reuse ...string) {
	page.Title, page.Message, page.Key = "Set up two-factor", f.Reason, key
	page.AskPassword = f.Purpose == "stepup"
	page.StepUp = f.Purpose == "stepup"
	page.Steps = setupSteps(f, 1)
	if key {
		opts, token, err := passkey.BeginRegistration(r.Context(), acct.ID)
		if err != nil {
			Fail(w, r, fault.Internal.From(err).With("failed to start adding a security key"))
			return
		}
		page.KeyOptions, page.Token = string(opts), token
	} else {
		view, err := account.TOTPSetupFor(acct, reuse...)
		if err != nil {
			Fail(w, r, fault.Internal.From(err).With("failed to start a two-factor setup"))
			return
		}
		// The QR code is a PNG that Guardian made itself, so it is safe as a data: URI.
		page.QRCode, page.SecretGroups, page.Token = template.URL(view.QRCode), auth.GroupSecret(view.Secret), view.SetupToken
	}
	page.CSRF = httpx.CSRFToken(w, r)
	Render(w, status, "mfasetup", page)
}

func mfaSetupPage(w http.ResponseWriter, r *http.Request) {
	if f, ok := readMFAFlow(r); ok && f.NewPassword {
		http.Redirect(w, r, "/password", http.StatusFound)
		return
	}
	f, acct, ok := setupAccount(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	renderSetup(w, r, f, acct, r.URL.Query().Get("method") == "key", Page{}, http.StatusOK)
}

func showCodes(w http.ResponseWriter, r *http.Request, f mfaFlow, codes []string, token string, errs map[string]string, status int) {
	Render(w, status, "recoverycodes", Page{Title: "Recovery codes", CSRF: httpx.CSRFToken(w, r),
		Codes: codes, Token: token, FieldErrors: errs, Steps: setupSteps(f, 2)})
}

func mfaSetupSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	f, acct, ok := setupAccount(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !httpx.CSRFValid(r) {
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		return
	}
	// A step-up's setup confirms the password first: otherwise anyone holding the session could add their own
	// second factor, and with it the right to make protected changes.
	if step := r.PostFormValue("step"); f.Purpose == "stepup" && (step == "scan" || step == "key") {
		if msg := confirmPassword(r, acct.ID, r.PostFormValue("current_password")); msg != "" {
			renderSetup(w, r, f, acct, step == "key", Page{FieldErrors: map[string]string{"current_password": msg}}, http.StatusBadRequest, r.PostFormValue("token"))
			return
		}
	}
	switch r.PostFormValue("step") {
	case "scan":
		codes, next, err := account.ConfirmTOTPSetup(acct.ID, r.PostFormValue("token"), r.PostFormValue("code"))
		switch {
		case errors.Is(err, account.ErrWrongCode):
			// A wrong code shows a new secret: the old one may have been scanned wrongly.
			renderSetup(w, r, f, acct, false, Page{FieldErrors: map[string]string{"code": fault.NewQRCode.Message}}, http.StatusBadRequest)
		case err != nil:
			http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		default:
			showCodes(w, r, f, codes, next, nil, http.StatusOK)
		}
	case "key":
		name, valid := account.KeyName(r.PostFormValue("name"))
		if !valid {
			renderSetup(w, r, f, acct, true, Page{FieldErrors: map[string]string{"name": fault.KeyNameTooLong.Message}}, http.StatusBadRequest)
			return
		}
		k, err := passkey.FinishRegistration(r.Context(), acct.ID, r.PostFormValue("token"), []byte(r.PostFormValue("credential")))
		if errors.Is(err, passkey.ErrExpired) || errors.Is(err, passkey.ErrNotRecognised) {
			renderSetup(w, r, f, acct, true, Page{Error: fault.KeyNotAdded.Message}, http.StatusBadRequest)
			return
		} else if err != nil {
			Fail(w, r, fault.Internal.From(err).With("failed to add a security key"))
			return
		}
		saved, codes, next, err := account.AddKey(r.Context(), acct, name, k, httpx.ClientIP(r))
		switch {
		case errors.Is(err, db.ErrCredentialInUse):
			renderSetup(w, r, f, acct, true, Page{Error: fault.KeyRegistered.Message}, http.StatusConflict)
		case err != nil:
			Fail(w, r, fault.Internal.From(err).With("failed to add a security key"))
		case saved != nil:
			completeMFAFlow(w, r, f, "hwk", map[string]any{"method": "security_key", "set_up": true})
		default:
			showCodes(w, r, f, codes, next, nil, http.StatusOK)
		}
	case "codes":
		token := r.PostFormValue("token")
		amr, err := account.FinishSetup(r.Context(), acct, token, r.PostFormValue("code"), httpx.ClientIP(r))
		switch {
		case errors.Is(err, account.ErrWrongCode):
			showCodes(w, r, f, account.SetupCodes(acct.ID, token), token, map[string]string{"code": fault.NotARecoveryCode.Message}, http.StatusBadRequest)
		case err != nil:
			http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
		default:
			method := "totp"
			if amr == "hwk" {
				method = "security_key"
			}
			completeMFAFlow(w, r, f, amr, map[string]any{"method": method, "set_up": true})
		}
	default:
		http.Redirect(w, r, "/mfa/setup", http.StatusSeeOther)
	}
}

// endSession ends a session and tells its apps (back-channel logout). from says why, for the audit log.
func endSession(r *http.Request, sess db.Session, from string) {
	notices, err := db.RevokeSession(r.Context(), sess.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to end a session", "error", err)
		return
	}
	logout.Send(r.Context(), notices)
	db.Audit(r.Context(), "logout", sess.AccountID, "", httpx.ClientIP(r), map[string]any{"from": from})
}
