package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"guardian/internal/logout"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	db "guardian/internal/store"
	"guardian/internal/web"
)

// The username and password rules are shared with the sign-up page (package web).
var usernameRule = web.UsernameRule

// hashingBusy answers 503 busy, and returns true, when so many password checks are waiting that this
// request's hashing should not join the queue (auth.Busy): signed-in changes must not slow sign-in for
// everyone either.
func hashingBusy(w http.ResponseWriter) bool {
	if !auth.Busy() {
		return false
	}
	answerBusy(w)
	return true
}

// answerBusy answers 503 busy: the password hasher that sign-in shares is full.
func answerBusy(w http.ResponseWriter) {
	httpx.CountRefused("busy")
	w.Header().Set("Retry-After", "5")
	httpx.ErrorCode(w, http.StatusServiceUnavailable, "busy", "Too many people are signing in right now. Try again in a moment.")
}

// passwordRefused answers 400 with why the password cannot be username's, and returns true, when it cannot
// (web.PasswordProblem).
func passwordRefused(w http.ResponseWriter, password, username string) bool {
	if msg := web.PasswordProblem(password, username); msg != "" {
		httpx.Error(w, http.StatusBadRequest, msg)
		return true
	}
	return false
}

var validEmail = web.ValidEmail

// profileFields are the account fields both a user and an administrator may change.
type profileFields struct {
	Username    *string `json:"username"`
	DisplayName *string `json:"display_name"`
	GivenName   *string `json:"given_name"`
	FamilyName  *string `json:"family_name"`
	Locale      *string `json:"locale"`
	Zoneinfo    *string `json:"zoneinfo"`
}

// check returns what is wrong with the fields, or "".
func (p profileFields) check() string {
	if p.Username != nil && !web.ValidUsername(*p.Username) {
		return usernameRule
	}
	for name, v := range map[string]*string{"display_name": p.DisplayName, "given_name": p.GivenName, "family_name": p.FamilyName} {
		if v != nil && len(*v) > 128 {
			return name + " may be up to 128 characters"
		}
		if v != nil && mail.PlainText(*v) != strings.TrimSpace(*v) {
			return name + " may not contain control or invisible formatting characters"
		}
	}
	if (p.Locale != nil && len(*p.Locale) > 35) || (p.Zoneinfo != nil && len(*p.Zoneinfo) > 64) {
		return "locale may be up to 35 characters and zoneinfo up to 64"
	}
	return ""
}

func (p profileFields) update() db.AccountUpdate {
	return db.AccountUpdate{Username: p.Username, DisplayName: p.DisplayName, GivenName: p.GivenName,
		FamilyName: p.FamilyName, Locale: p.Locale, Zoneinfo: p.Zoneinfo}
}

// accountFail answers a failed account change.
func accountFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httpx.Error(w, http.StatusNotFound, "Account not found")
	case errors.Is(err, db.ErrLastAdmin):
		httpx.ErrorCode(w, http.StatusConflict, "last_admin",
			"Guardian must keep at least one active administrator whose membership does not expire")
	case db.UniqueViolationOn(err) == "ux_account_email":
		httpx.ErrorCode(w, http.StatusConflict, "email_taken", "That email address is in use")
	case db.UniqueViolationOn(err) == "ux_account_username":
		httpx.ErrorCode(w, http.StatusConflict, "username_taken", "That username is taken")
	case db.IsUniqueViolation(err):
		httpx.Error(w, http.StatusConflict, "That username or email is already in use")
	default:
		slog.Error("account change failed", "error", err)
		httpx.Error(w, http.StatusInternalServerError, "Request failed")
	}
}

// getMe returns the signed-in account, and whether it is an administrator (for the management UI).
func getMe(w http.ResponseWriter, r *http.Request) {
	me, err := db.MeSummary(httpx.AccountID(r))
	if err != nil {
		accountFail(w, err)
		return
	}
	type mfaInfo struct {
		db.MFAStatus
		Required bool `json:"required"`
		// RequiredReason says why: an administrator, a group owner, or an app that requires it.
		RequiredReason string `json:"required_reason,omitempty"`
	}
	type emailInfo struct {
		Enabled      bool       `json:"enabled"`  // this Guardian sends email; without it no address can be confirmed
		Required     bool       `json:"required"` // REQUIRE_EMAIL: the address cannot be removed
		Pending      string     `json:"pending,omitempty"`
		PendingUntil *time.Time `json:"pending_until,omitempty"`
	}
	httpx.JSON(w, http.StatusOK, struct {
		db.Account
		IsAdmin  bool      `json:"is_admin"`
		AppAdmin bool      `json:"app_admin"` // an admin of at least one app: the admin area shows its apps
		MFA      mfaInfo   `json:"mfa"`
		Email    emailInfo `json:"email_settings"`
	}{me.Account, me.IsAdmin, me.AppAdmin, mfaInfo{me.MFA, me.MFARequired != "", me.MFARequired},
		emailInfo{mail.Enabled(), web.RequireEmail(), me.Pending, me.PendingUntil}})
}

// updateMe changes the signed-in user's profile. Only fields present in the body change; "" clears one.
// The email address is not here: it changes through PUT /me/email and its confirmation link.
func updateMe(w http.ResponseWriter, r *http.Request) {
	var req profileFields
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if msg := req.check(); msg != "" {
		httpx.Error(w, http.StatusBadRequest, msg)
		return
	}
	// The username is a protected change; the rest of the profile is not.
	if req.Username != nil && !httpx.RequireReauth(w, r) {
		return
	}
	acct, _, err := db.UpdateAccount(httpx.AccountID(r), req.update())
	if err != nil {
		accountFail(w, err)
		return
	}
	if req.Username != nil {
		db.Audit("account.username_changed", acct.ID, "", httpx.ClientIP(r), map[string]any{"username": acct.Username})
	}
	httpx.JSON(w, http.StatusOK, acct)
}

// changeMyEmail starts a change of the signed-in user's address: it emails a confirmation link to the new
// address (E1) and a notice to the old one (E5). The address changes only when the link is opened.
func changeMyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email string `json:"email"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	if !mail.Enabled() {
		httpx.ErrorCode(w, http.StatusConflict, "email_off", "This Guardian does not send email, so addresses cannot be confirmed")
		return
	}
	if !validEmail(req.Email) {
		httpx.Error(w, http.StatusBadRequest, "email must be an address such as name@example.com")
		return
	}
	acct, err := db.GetAccount(httpx.AccountID(r))
	if err != nil {
		accountFail(w, err)
		return
	}
	if strings.EqualFold(req.Email, acct.Email) {
		httpx.ErrorCode(w, http.StatusConflict, "same_email", "That is already your address")
		return
	}
	// Whether another account has the address is not said here: SendConfirmation emails its owner instead
	// (E11), and the answer is the same.
	err = web.SendConfirmation(acct, req.Email, false, "", "")
	if errors.Is(err, web.ErrTooManyMails) {
		w.Header().Set("Retry-After", "3600")
		httpx.ErrorCode(w, http.StatusTooManyRequests, "too_many_emails", "Too many emails for this account. Try again in an hour.")
		return
	}
	if err != nil {
		accountFail(w, err)
		return
	}
	if acct.Email != "" {
		mail.Enqueue(mail.EmailChanging(acct.Email, req.Email, time.Now(), acct.Zoneinfo))
	}
	db.Audit("email.change_requested", acct.ID, "", httpx.ClientIP(r), nil)
	httpx.JSON(w, http.StatusAccepted, map[string]string{"pending_email": req.Email})
}

// reauth confirms who the signed-in user is with their password, or a code from their authenticator app,
// which opens the window for protected changes (httpx.ReauthWindow).
func reauth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Code     string `json:"code"`
		Key      *struct {
			Token      string          `json:"token"`
			Credential json.RawMessage `json:"credential"`
		} `json:"key"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	id, ip := httpx.AccountID(r), httpx.ClientIP(r)
	// Every way of confirming counts against the same limit (web.CountReauthAttempt); success clears it.
	if err := web.CountReauthAttempt(id); errors.Is(err, web.ErrTooManyAttempts) {
		w.Header().Set("Retry-After", strconv.Itoa(int(web.ReauthWindow.Seconds())))
		httpx.ErrorCode(w, http.StatusTooManyRequests, "rate_limited", "Too many wrong passwords. Try again in 15 minutes.")
		return
	} else if err != nil {
		accountFail(w, err)
		return
	}
	given := 0
	for _, set := range []bool{req.Password != "", req.Code != "", req.Key != nil} {
		if set {
			given++
		}
	}
	if given != 1 {
		httpx.Error(w, http.StatusBadRequest, "Send one of password, code or key")
		return
	}
	var ok bool
	if req.Key != nil {
		_, err := web.VerifyKey(id, req.Key.Token, req.Key.Credential)
		switch {
		case errors.Is(err, passkey.ErrExpired):
			httpx.ErrorCode(w, http.StatusBadRequest, "setup_expired", "That took too long; try again")
			return
		case err != nil && !errors.Is(err, passkey.ErrNotRecognised):
			accountFail(w, err)
			return
		}
		ok = err == nil
	} else if req.Code != "" {
		var err error
		if ok, _, _, err = web.VerifySecondFactor(id, req.Code, false); errors.Is(err, web.ErrTooManyAttempts) {
			w.Header().Set("Retry-After", strconv.Itoa(int(web.ReauthWindow.Seconds())))
			httpx.ErrorCode(w, http.StatusTooManyRequests, "rate_limited", "Too many wrong codes. Try again in 15 minutes.")
			return
		} else if err != nil {
			accountFail(w, err)
			return
		}
	} else {
		var err error
		if ok, err = web.ReauthPasswordOK(id, req.Password); errors.Is(err, web.ErrBusy) {
			answerBusy(w)
			return
		} else if err != nil {
			accountFail(w, err)
			return
		}
	}
	if !ok {
		db.Audit("reauth.failure", id, "", ip, nil)
		if req.Key != nil {
			httpx.ErrorCode(w, http.StatusForbidden, "key_not_recognised", "That security key is not one of yours")
		} else if req.Code != "" {
			httpx.ErrorCode(w, http.StatusForbidden, "wrong_code", "The code is not correct")
		} else {
			httpx.ErrorCode(w, http.StatusForbidden, "wrong_password", "The password is not correct")
		}
		return
	}
	web.ReauthSucceeded(id)
	t, err := db.Reauthenticate(httpx.SessionID(r))
	if err != nil {
		accountFail(w, err)
		return
	}
	db.Audit("reauth.success", id, "", ip, nil)
	httpx.JSON(w, http.StatusOK, map[string]any{"reauthenticated_until": t.Add(httpx.ReauthWindow).UTC()})
}

// changeMyPassword is a protected change: the session must have proved who its user is within the last
// few minutes (POST /me/reauth). It ends the user's other sessions, so a changed password also locks out
// anyone who signed in with the old one.
func changeMyPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if passwordRefused(w, req.NewPassword, "") {
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	id := httpx.AccountID(r)
	me, err := db.GetAccount(id)
	if err != nil {
		accountFail(w, err)
		return
	}
	if passwordRefused(w, req.NewPassword, me.Username) || hashingBusy(w) {
		return
	}
	if err := web.SetOwnPassword(me, req.NewPassword, httpx.ClientIP(r), map[string]any{"other_sessions_ended": true}); err != nil {
		accountFail(w, err)
		return
	}
	notices, err := db.RevokeOtherSessions(id, httpx.SessionID(r))
	if err != nil {
		slog.Error("failed to end other sessions after a password change", "error", err)
	}
	logout.Send(notices)
	httpx.NoContent(w)
}

// ---- Administration ---------------------------------------------------------

// listAccounts: ?q= searches username, display name and email; ?status= is active or disabled;
// ?cursor= continues from next_cursor of the previous page; ?limit= is 1-200 (default 50).
func listAccounts(w http.ResponseWriter, r *http.Request) {
	limit, ok := pageLimit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	status := q.Get("status")
	if status != "" && status != "active" && status != "disabled" && status != "must_change_password" {
		httpx.Error(w, http.StatusBadRequest, "status must be active, disabled or must_change_password")
		return
	}
	if len(q.Get("q")) > 256 {
		httpx.Error(w, http.StatusBadRequest, "q may be up to 256 characters")
		return
	}
	filter := db.AccountFilter{Query: q.Get("q"), Status: status, After: q.Get("cursor"), Limit: limit + 1}
	accounts, err := db.ListAccounts(filter)
	if err != nil {
		accountFail(w, err)
		return
	}
	total, err := db.CountAccounts(filter)
	if err != nil {
		accountFail(w, err)
		return
	}
	resp := map[string]any{"next_cursor": nil, "total": total}
	if len(accounts) > limit {
		accounts = accounts[:limit]
		resp["next_cursor"] = accounts[limit-1].Username
	}
	resp["items"] = accounts
	httpx.JSON(w, http.StatusOK, resp)
}

// createAccount creates an account for someone. An email set here counts as verified.
func createAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Email    string `json:"email"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if !web.ValidUsername(req.Username) {
		httpx.Error(w, http.StatusBadRequest, usernameRule)
		return
	}
	if passwordRefused(w, req.Password, req.Username) {
		return
	}
	if req.Email != "" && !validEmail(req.Email) {
		httpx.Error(w, http.StatusBadRequest, "email must be an address such as alice@example.com")
		return
	}
	if hashingBusy(w) {
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	acct, err := db.CreateAccountWithEmail(req.Username, hash, req.Email)
	if err != nil {
		accountFail(w, err)
		return
	}
	db.Audit("account.created", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": acct.ID, "username": acct.Username})
	httpx.JSON(w, http.StatusCreated, acct)
}

// getAccount returns an account and the groups it is in.
func getAccount(w http.ResponseWriter, r *http.Request) {
	acct, err := db.GetAccount(chi.URLParam(r, "account"))
	if err != nil {
		accountFail(w, err)
		return
	}
	groups, err := db.AccountGroups(acct.ID)
	if err != nil {
		accountFail(w, err)
		return
	}
	mfa, err := db.GetMFAStatus(acct.ID)
	if err != nil {
		accountFail(w, err)
		return
	}
	admin, err := db.IsAdmin(acct.ID)
	if err != nil {
		accountFail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, struct {
		db.Account
		Groups  []db.Membership `json:"groups"`
		IsAdmin bool            `json:"is_admin"`
		MFA     db.MFAStatus    `json:"mfa"`
	}{acct, groups, admin, mfa})
}

// updateAccount changes any profile field, the email (counts as verified; "" removes it) and the status.
// Disabling an account ends all of its sessions and tells apps with back-channel logout at once.
func updateAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		profileFields
		Email  *string `json:"email"`
		Status *string `json:"status"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if msg := req.check(); msg != "" {
		httpx.Error(w, http.StatusBadRequest, msg)
		return
	}
	if req.Email != nil && *req.Email != "" && !validEmail(*req.Email) {
		httpx.Error(w, http.StatusBadRequest, "email must be an address such as alice@example.com")
		return
	}
	if req.Status != nil && *req.Status != "active" && *req.Status != "disabled" {
		httpx.Error(w, http.StatusBadRequest, "status must be active or disabled")
		return
	}
	// Changing someone's address, status or username could hand their account to someone else, lock them
	// out, or make them look like someone else, so the administrator confirms it is them first, like for
	// their own protected changes.
	if (req.Email != nil || req.Status != nil || req.Username != nil) && !httpx.RequireReauth(w, r) {
		return
	}
	u := req.update()
	u.Email, u.Status = req.Email, req.Status
	acct, notices, err := db.UpdateAccount(chi.URLParam(r, "account"), u)
	if err != nil {
		accountFail(w, err)
		return
	}
	logout.Send(notices)
	detail := map[string]any{"target": acct.ID}
	if req.Status != nil {
		detail["status"] = *req.Status
	}
	if req.Email != nil {
		detail["email_changed"] = true
	}
	if req.Username != nil {
		detail["username"] = acct.Username
	}
	db.Audit("account.updated", httpx.AccountID(r), "", httpx.ClientIP(r), detail)
	httpx.JSON(w, http.StatusOK, acct)
}

// setAccountPassword is how an administrator helps someone who cannot reset their own password (for
// example an account without an email). The user must choose a new password at their next sign-in, and
// all of the account's sessions end.
func setAccountPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if passwordRefused(w, req.NewPassword, "") {
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	if hashingBusy(w) {
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	id := chi.URLParam(r, "account")
	notices, err := db.SetPasswordByAdmin(id, hash)
	if err != nil {
		accountFail(w, err)
		return
	}
	logout.Send(notices)
	db.Audit("password.set_by_admin", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": id})
	httpx.NoContent(w)
}

// startKeyReauth begins confirming it's you with a security key: the options for
// navigator.credentials.get and the token to send back to POST /me/reauth as {key: {token, credential}}.
func startKeyReauth(w http.ResponseWriter, r *http.Request) {
	opts, token, err := passkey.BeginLogin(httpx.AccountID(r))
	if err != nil {
		mfaFail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"options": opts, "token": token})
}
