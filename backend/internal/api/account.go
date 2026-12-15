package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/account"
	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/logout"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	"guardian/internal/settings"
	db "guardian/internal/store"
)

// The username and password rules are shared with the sign-up page (package web).
var usernameRule = account.UsernameRule

// hashingBusy answers 503 busy, and returns true, when so many password checks are waiting that this
// request's hashing should not join the queue (auth.Busy): signed-in changes must not slow sign-in for
// everyone either.
func hashingBusy(w http.ResponseWriter, r *http.Request) bool {
	if !auth.Busy() {
		return false
	}
	answerBusy(w, r)
	return true
}

// answerBusy answers 503 busy: the password hasher that sign-in shares is full.
func answerBusy(w http.ResponseWriter, r *http.Request) {
	httpx.CountRefused(r.Context(), "busy")
	w.Header().Set("Retry-After", "5")
	httpx.Fail(w, r, fault.Busy)
}

// passwordRefused answers 400 with why the password cannot be username's, and returns true, when it cannot
// (account.PasswordProblem).
func passwordRefused(w http.ResponseWriter, r *http.Request, password, username string) bool {
	if reason, bad := account.PasswordReason(password, username); bad {
		httpx.Fail(w, r, reason)
		return true
	}
	return false
}

var validEmail = account.ValidEmail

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
	if p.Username != nil && !account.ValidUsername(*p.Username) {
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
func accountFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httpx.Fail(w, r, fault.AccountGone)
	case errors.Is(err, db.ErrLastAdmin):
		httpx.Fail(w, r, fault.LastAdmin)
	case db.UniqueViolationOn(err) == "ux_account_email":
		httpx.Fail(w, r, fault.EmailTaken)
	case db.UniqueViolationOn(err) == "ux_account_username":
		httpx.Fail(w, r, fault.UsernameTaken)
	case db.IsUniqueViolation(err):
		httpx.Fail(w, r, fault.LoginTaken)
	default:
		httpx.Fail(w, r, fault.Internal.From(err))
	}
}

// getMe returns the signed-in account, and whether it is an administrator (for the management UI).
func getMe(w http.ResponseWriter, r *http.Request) {
	me, err := db.MeSummary(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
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
		Title    string    `json:"site_title"` // THEME_TITLE, for the management UI's titles and headings
	}{me.Account, me.IsAdmin, me.AppAdmin, mfaInfo{me.MFA, me.MFARequired != "", me.MFARequired},
		emailInfo{mail.Enabled(), account.RequireEmail(), me.Pending, me.PendingUntil}, settings.Title()})
}

// updateMe changes the signed-in user's profile. Only fields present in the body change; "" clears one.
// The email address is not here: it changes through PUT /me/email and its confirmation link.
func updateMe(w http.ResponseWriter, r *http.Request) {
	var req profileFields
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if msg := req.check(); msg != "" {
		httpx.Fail(w, r, fault.Invalid.With(msg))
		return
	}
	// The username is a protected change; the rest of the profile is not.
	if req.Username != nil && !httpx.RequireReauth(w, r) {
		return
	}
	acct, _, err := db.UpdateAccount(r.Context(), httpx.AccountID(r), req.update())
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if req.Username != nil {
		db.Audit(r.Context(), "account.username_changed", acct.ID, "", httpx.ClientIP(r), map[string]any{"username": acct.Username})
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
		httpx.Fail(w, r, fault.EmailOff)
		return
	}
	if !validEmail(req.Email) {
		httpx.Fail(w, r, fault.Invalid.With("email must be an address such as name@example.com"))
		return
	}
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if strings.EqualFold(req.Email, acct.Email) {
		httpx.Fail(w, r, fault.SameEmail)
		return
	}
	// Whether another account has the address is not said here: SendConfirmation emails its owner instead
	// (E11), and the answer is the same.
	err = account.SendConfirmation(r.Context(), acct, req.Email, false, "", "")
	if errors.Is(err, account.ErrTooManyMails) {
		w.Header().Set("Retry-After", "3600")
		httpx.Fail(w, r, fault.TooManyEmails)
		return
	}
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if acct.Email != "" {
		mail.Enqueue(r.Context(), mail.EmailChanging(acct.Email, req.Email, time.Now(), acct.Zoneinfo))
	}
	db.Audit(r.Context(), "email.change_requested", acct.ID, "", httpx.ClientIP(r), nil)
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
	// Every way of confirming counts against the same limit (account.CountReauthAttempt); success clears it.
	if err := account.CountReauthAttempt(r.Context(), id); errors.Is(err, account.ErrTooManyAttempts) {
		w.Header().Set("Retry-After", strconv.Itoa(int(account.ReauthAttemptWindow.Seconds())))
		httpx.Fail(w, r, fault.TooManyPasswords)
		return
	} else if err != nil {
		accountFail(w, r, err)
		return
	}
	given := 0
	for _, set := range []bool{req.Password != "", req.Code != "", req.Key != nil} {
		if set {
			given++
		}
	}
	if given != 1 {
		httpx.Fail(w, r, fault.SendOneProof)
		return
	}
	var ok bool
	if req.Key != nil {
		_, err := account.VerifyKey(r.Context(), id, req.Key.Token, req.Key.Credential)
		switch {
		case errors.Is(err, passkey.ErrExpired):
			httpx.Fail(w, r, fault.TookTooLong)
			return
		case err != nil && !errors.Is(err, passkey.ErrNotRecognised):
			accountFail(w, r, err)
			return
		}
		ok = err == nil
	} else if req.Code != "" {
		var err error
		if ok, _, _, err = account.VerifySecondFactor(r.Context(), id, req.Code, false); errors.Is(err, account.ErrTooManyAttempts) {
			w.Header().Set("Retry-After", strconv.Itoa(int(account.ReauthAttemptWindow.Seconds())))
			httpx.Fail(w, r, fault.TooManyCodes)
			return
		} else if err != nil {
			accountFail(w, r, err)
			return
		}
	} else {
		var err error
		if ok, err = account.ReauthPasswordOK(r.Context(), id, req.Password); errors.Is(err, account.ErrBusy) {
			answerBusy(w, r)
			return
		} else if err != nil {
			accountFail(w, r, err)
			return
		}
	}
	if !ok {
		db.Audit(r.Context(), "reauth.failure", id, "", ip, nil)
		if req.Key != nil {
			httpx.Fail(w, r, fault.KeyNotYours)
		} else if req.Code != "" {
			httpx.Fail(w, r, fault.WrongCode)
		} else {
			httpx.Fail(w, r, fault.WrongPassword)
		}
		return
	}
	account.ReauthSucceeded(r.Context(), id)
	t, err := db.Reauthenticate(r.Context(), httpx.SessionID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	db.Audit(r.Context(), "reauth.success", id, "", ip, nil)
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
	if passwordRefused(w, r, req.NewPassword, "") {
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	id := httpx.AccountID(r)
	me, err := db.GetAccount(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if passwordRefused(w, r, req.NewPassword, me.Username) || hashingBusy(w, r) {
		return
	}
	if err := account.SetOwnPassword(r.Context(), me, req.NewPassword, httpx.ClientIP(r), map[string]any{"other_sessions_ended": true}); err != nil {
		accountFail(w, r, err)
		return
	}
	notices, err := db.RevokeOtherSessions(r.Context(), id, httpx.SessionID(r))
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to end other sessions after a password change", "error", err)
	}
	logout.Send(r.Context(), notices)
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
	if status != "" && status != "active" && status != "disabled" && status != "pending" && status != "must_change_password" {
		httpx.Fail(w, r, fault.Invalid.With("status must be active, disabled, pending or must_change_password"))
		return
	}
	if len(q.Get("q")) > 256 {
		httpx.Fail(w, r, fault.Invalid.With("q may be up to 256 characters"))
		return
	}
	filter := db.AccountFilter{Query: q.Get("q"), Status: status, After: q.Get("cursor"), Limit: limit + 1}
	accounts, err := db.ListAccounts(r.Context(), filter)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	total, err := db.CountAccounts(r.Context(), filter)
	if err != nil {
		accountFail(w, r, err)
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
	if !account.ValidUsername(req.Username) {
		httpx.Fail(w, r, fault.UsernameRule.With(usernameRule))
		return
	}
	if passwordRefused(w, r, req.Password, req.Username) {
		return
	}
	if req.Email != "" && !validEmail(req.Email) {
		httpx.Fail(w, r, fault.Invalid.With("email must be an address such as alice@example.com"))
		return
	}
	if hashingBusy(w, r) {
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	acct, err := db.CreateAccountWithEmail(r.Context(), req.Username, hash, req.Email,
		db.Event("account.created", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"username": req.Username}))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, acct)
}

// getAccount returns an account and the groups it is in.
func getAccount(w http.ResponseWriter, r *http.Request) {
	acct, err := db.GetAccount(r.Context(), chi.URLParam(r, "account"))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	groups, err := db.AccountGroups(r.Context(), acct.ID)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	mfa, err := db.GetMFAStatus(r.Context(), acct.ID)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	admin, err := db.IsAdmin(r.Context(), acct.ID)
	if err != nil {
		accountFail(w, r, err)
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
		httpx.Fail(w, r, fault.Invalid.With(msg))
		return
	}
	if req.Email != nil && *req.Email != "" && !validEmail(*req.Email) {
		httpx.Fail(w, r, fault.Invalid.With("email must be an address such as alice@example.com"))
		return
	}
	if req.Status != nil && *req.Status != "active" && *req.Status != "disabled" {
		httpx.Fail(w, r, fault.Invalid.With("status must be active or disabled"))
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
	id := chi.URLParam(r, "account")
	detail := map[string]any{"target": id}
	if req.Status != nil {
		detail["status"] = *req.Status
	}
	if req.Email != nil {
		detail["email_changed"] = true
	}
	if req.Username != nil {
		detail["username"] = *req.Username
	}
	acct, notices, err := db.UpdateAccount(r.Context(), id, u, db.Event("account.updated", httpx.AccountID(r), "", httpx.ClientIP(r), detail))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices)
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
	if passwordRefused(w, r, req.NewPassword, "") {
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	if hashingBusy(w, r) {
		return
	}
	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	id := chi.URLParam(r, "account")
	notices, err := db.SetPasswordByAdmin(r.Context(), id, hash,
		db.Event("password.set_by_admin", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": id}))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices)
	httpx.NoContent(w)
}

// startKeyReauth begins confirming it's you with a security key: the options for
// navigator.credentials.get and the token to send back to POST /me/reauth as {key: {token, credential}}.
func startKeyReauth(w http.ResponseWriter, r *http.Request) {
	opts, token, err := passkey.BeginLogin(r.Context(), httpx.AccountID(r))
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"options": opts, "token": token})
}
