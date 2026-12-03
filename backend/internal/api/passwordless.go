package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"guardian/internal/httpx"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	db "guardian/internal/store"
	"guardian/internal/web"
)

// Removing the password (U22). The account signs in with a passkey first, the way it will from now on:
// without typing its username, so the passkey is shown to sign in on its own. Then the password goes.
//
//	POST /me/password/remove         -> {options, token}: for navigator.credentials.get
//	POST /me/password/remove/finish  -> {token, credential}: 204 once the password is gone

func startPasswordRemoval(w http.ResponseWriter, r *http.Request) {
	acct, err := db.GetAccount(httpx.AccountID(r))
	if err != nil {
		accountFail(w, err)
		return
	}
	if !acct.HasPassword {
		httpx.ErrorCode(w, http.StatusConflict, "no_password", "Your account has no password.")
		return
	}
	opts, token, err := passkey.BeginPasskeyLogin()
	if err != nil {
		mfaFail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"options": opts, "token": token})
}

func finishPasswordRemoval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token      string          `json:"token"`
		Credential json.RawMessage `json:"credential"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	id := httpx.AccountID(r)
	// Attempts count against the same limit as confirming it's you.
	if err := web.CountReauthAttempt(id); errors.Is(err, web.ErrTooManyAttempts) {
		httpx.ErrorCode(w, http.StatusTooManyRequests, "rate_limited", "Too many attempts. Try again in 15 minutes.")
		return
	} else if err != nil {
		accountFail(w, err)
		return
	}
	signedIn, _, err := passkey.FinishPasskeyLogin(req.Token, req.Credential)
	switch {
	case errors.Is(err, passkey.ErrExpired):
		httpx.ErrorCode(w, http.StatusBadRequest, "setup_expired", "That took too long; try again.")
		return
	case errors.Is(err, passkey.ErrNotRecognised) || (err == nil && signedIn != id):
		httpx.ErrorCode(w, http.StatusBadRequest, "key_not_recognised",
			"That passkey does not sign in to this account on its own. Use a passkey of this account, or add one first.")
		return
	case err != nil:
		accountFail(w, err)
		return
	}
	switch err := db.RemovePassword(id); {
	case errors.Is(err, db.ErrNoPassword):
		httpx.ErrorCode(w, http.StatusConflict, "no_password", "Your account has no password.")
		return
	case errors.Is(err, db.ErrNoPasskey):
		httpx.ErrorCode(w, http.StatusConflict, "no_passkey", "Add a passkey first.")
		return
	case err != nil:
		accountFail(w, err)
		return
	}
	web.ReauthSucceeded(id)
	db.Audit("password.removed", id, "", httpx.ClientIP(r), nil)
	if acct, err := db.GetAccount(id); err == nil && acct.Email != "" {
		mail.Enqueue(mail.PasswordRemoved(acct.Email, time.Now(), acct.Zoneinfo))
	}
	httpx.NoContent(w)
}
