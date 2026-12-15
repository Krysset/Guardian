package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	db "guardian/internal/store"
)

// Removing the password (U22). The account signs in with a passkey first, the way it will from now on:
// without typing its username, so the passkey is shown to sign in on its own. Then the password goes.
//
//	POST /me/password/remove         -> {options, token}: for navigator.credentials.get
//	POST /me/password/remove/finish  -> {token, credential}: 204 once the password is gone

func startPasswordRemoval(w http.ResponseWriter, r *http.Request) {
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if !acct.HasPassword {
		httpx.Fail(w, r, fault.NoPassword)
		return
	}
	opts, token, err := passkey.BeginPasskeyLogin()
	if err != nil {
		mfaFail(w, r, err)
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
	if err := account.CountReauthAttempt(r.Context(), id); errors.Is(err, account.ErrTooManyAttempts) {
		httpx.Fail(w, r, fault.TooManyAttempts)
		return
	} else if err != nil {
		accountFail(w, r, err)
		return
	}
	signedIn, _, err := passkey.FinishPasskeyLogin(r.Context(), req.Token, req.Credential)
	switch {
	case errors.Is(err, passkey.ErrExpired):
		httpx.Fail(w, r, fault.TookTooLong)
		return
	case errors.Is(err, passkey.ErrNotRecognised) || (err == nil && signedIn != id):
		httpx.Fail(w, r, fault.PasskeyElsewhere)
		return
	case err != nil:
		accountFail(w, r, err)
		return
	}
	switch err := db.RemovePassword(r.Context(), id); {
	case errors.Is(err, db.ErrNoPassword):
		httpx.Fail(w, r, fault.NoPassword)
		return
	case errors.Is(err, db.ErrNoPasskey):
		httpx.Fail(w, r, fault.NoPasskey)
		return
	case err != nil:
		accountFail(w, r, err)
		return
	}
	account.ReauthSucceeded(r.Context(), id)
	db.Audit(r.Context(), "password.removed", id, "", httpx.ClientIP(r), nil)
	if acct, err := db.GetAccount(r.Context(), id); err == nil && acct.Email != "" {
		mail.Enqueue(r.Context(), mail.PasswordRemoved(acct.Email, time.Now(), acct.Zoneinfo))
	}
	httpx.NoContent(w)
}
