package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/logout"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	db "guardian/internal/store"
)

// Two-factor for the signed-in user (U11), and the admin reset (A9). Setting up, removing and renewing
// are protected changes. Nothing is saved until it is proven: an authenticator app produces a code, a
// security key answers, and the first method's recovery codes are typed back.
//
//	POST /me/mfa/totp          -> the secret, its QR code, setup_token
//	POST /me/mfa/totp/confirm  -> {setup_token, code}: the recovery codes, a new setup_token
//	POST /me/mfa/keys          -> {options, setup_token}: for navigator.credentials.create
//	POST /me/mfa/keys/finish   -> {setup_token, credential, name}: 201 the key, or for the first method
//	                              200 the recovery codes and a new setup_token
//	POST /me/mfa/finish        -> {setup_token, recovery_code}: saved

// factorGuard lets a change to the account's own second factors go ahead: it needs a recent confirm-it's-you,
// and, once the account has a second factor, a session that passed it. A session signed in with the password
// alone must not add, replace or remove factors (or renew recovery codes and use one): that would give it
// two-factor, and with it administrator or owner rights, without the factor. The management UI sends such a
// session to /mfa/stepup, as for any 403 mfa_required.
func factorGuard(w http.ResponseWriter, r *http.Request) bool {
	// Two-factor first, so the person is not asked to confirm it's them and then sent away to step up.
	if !httpx.PassedMFA(r) {
		has, err := db.HasSecondFactor(r.Context(), httpx.AccountID(r))
		if err != nil {
			accountFail(w, r, err)
			return false
		}
		if has && !httpx.RequireMFASession(w, r) {
			return false
		}
	}
	return httpx.RequireReauth(w, r)
}

func mfaFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, account.ErrSetupExpired), errors.Is(err, passkey.ErrExpired):
		httpx.Fail(w, r, fault.TookTooLong)
	case errors.Is(err, account.ErrWrongCode):
		httpx.Fail(w, r, fault.WrongSetupCode)
	case errors.Is(err, passkey.ErrNotRecognised):
		httpx.Fail(w, r, fault.KeyNotChecked)
	case errors.Is(err, db.ErrCredentialInUse):
		httpx.Fail(w, r, fault.KeyRegistered)
	case errors.Is(err, db.ErrNoTOTP):
		httpx.Fail(w, r, fault.NoTOTP)
	case errors.Is(err, db.ErrNoSecondFactor):
		httpx.Fail(w, r, fault.NoSecondFactor)
	case errors.Is(err, db.ErrKeyNotFound):
		httpx.Fail(w, r, fault.KeyNotFound)
	case errors.Is(err, passkey.ErrNoKeys):
		httpx.Fail(w, r, fault.NoKeys)
	default:
		accountFail(w, r, err)
	}
}

func startTOTPSetup(w http.ResponseWriter, r *http.Request) {
	if !factorGuard(w, r) {
		return
	}
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	view, err := account.NewTOTPSetup(acct)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, view)
}

func confirmTOTPSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken string `json:"setup_token"`
		Code       string `json:"code"`
	}
	if !httpx.DecodeJSON(w, r, &req) || !factorGuard(w, r) {
		return
	}
	codes, token, err := account.ConfirmTOTPSetup(httpx.AccountID(r), req.SetupToken, req.Code)
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"recovery_codes": codes, "setup_token": token})
}

// finishSetup saves an authenticator app or a first security key once a recovery code is typed back.
func finishSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken   string `json:"setup_token"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !httpx.DecodeJSON(w, r, &req) || !factorGuard(w, r) {
		return
	}
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if hashingBusy(w, r) {
		return
	}
	amr, err := account.FinishSetup(r.Context(), acct, req.SetupToken, req.RecoveryCode, httpx.ClientIP(r))
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	// The session has just shown it holds the app or the key.
	if err := db.StepUpSession(r.Context(), httpx.SessionID(r), amr); err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

func startKeySetup(w http.ResponseWriter, r *http.Request) {
	if !factorGuard(w, r) {
		return
	}
	opts, token, err := passkey.BeginRegistration(r.Context(), httpx.AccountID(r))
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"options": opts, "setup_token": token})
}

func finishKeySetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken string          `json:"setup_token"`
		Credential json.RawMessage `json:"credential"`
		Name       string          `json:"name"`
	}
	if !httpx.DecodeJSON(w, r, &req) || !factorGuard(w, r) {
		return
	}
	name, ok := account.KeyName(req.Name)
	if !ok {
		httpx.Fail(w, r, fault.Invalid.With("name must be at most 64 characters"))
		return
	}
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	k, err := passkey.FinishRegistration(r.Context(), acct.ID, req.SetupToken, req.Credential)
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	if hashingBusy(w, r) {
		return
	}
	saved, codes, token, err := account.AddKey(r.Context(), acct, name, k, httpx.ClientIP(r))
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	if saved == nil {
		httpx.JSON(w, http.StatusOK, map[string]any{"recovery_codes": codes, "setup_token": token})
		return
	}
	if err := db.StepUpSession(r.Context(), httpx.SessionID(r), "hwk"); err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"key": saved})
}

func renameKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	name, ok := account.KeyName(req.Name)
	if !ok || strings.TrimSpace(req.Name) == "" {
		httpx.Fail(w, r, fault.Invalid.With("name must be 1-64 characters"))
		return
	}
	id := httpx.AccountID(r)
	k, err := db.RenameSecurityKey(r.Context(), id, chi.URLParam(r, "key"), name)
	if err != nil {
		mfaFail(w, r, err)
		return
	}
	db.Audit(r.Context(), "mfa.key_renamed", id, "", httpx.ClientIP(r), map[string]any{"key_name": name})
	httpx.JSON(w, http.StatusOK, k)
}

func removeTOTP(w http.ResponseWriter, r *http.Request) { removeFactor(w, r, "totp") }
func removeKey(w http.ResponseWriter, r *http.Request)  { removeFactor(w, r, chi.URLParam(r, "key")) }

// removeFactor removes the authenticator app or one security key; the recovery codes go with the last
// method. An account that must use two-factor (administrators, group owners) keeps at least one.
func removeFactor(w http.ResponseWriter, r *http.Request, factor string) {
	if !factorGuard(w, r) {
		return
	}
	id := httpx.AccountID(r)
	reason, err := db.MFARequirement(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	name, _, err := db.RemoveFactor(r.Context(), id, factor, reason != "")
	if errors.Is(err, db.ErrLastPasskey) {
		httpx.Fail(w, r, fault.LastPasskey)
		return
	}
	if errors.Is(err, db.ErrLastFactor) {
		httpx.Fail(w, r, fault.LastFactor.With(reason+" Keep at least one two-factor method."))
		return
	} else if err != nil {
		mfaFail(w, r, err)
		return
	}
	method, event, detail := "Authenticator app", "mfa.totp_removed", map[string]any(nil)
	if factor != "totp" {
		method, event, detail = account.KeyMethod(name), "mfa.key_removed", map[string]any{"key_name": name}
	}
	db.Audit(r.Context(), event, id, "", httpx.ClientIP(r), detail)
	if acct, err := db.GetAccount(r.Context(), id); err == nil && acct.Email != "" {
		mail.Enqueue(r.Context(), mail.TwoFactorChanged(acct.Email, false, method, time.Now(), acct.Zoneinfo))
	}
	httpx.NoContent(w)
}

// renewRecoveryCodes makes new recovery codes; finishRecoveryCodes puts them in place once one is typed back.
func renewRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	if !factorGuard(w, r) {
		return
	}
	id := httpx.AccountID(r)
	if has, err := db.HasSecondFactor(r.Context(), id); err != nil {
		accountFail(w, r, err)
		return
	} else if !has {
		mfaFail(w, r, db.ErrNoSecondFactor)
		return
	}
	codes, token, err := account.NewRecoveryCodeSet(id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"recovery_codes": codes, "setup_token": token})
}

func finishRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupToken   string `json:"setup_token"`
		RecoveryCode string `json:"recovery_code"`
	}
	if !httpx.DecodeJSON(w, r, &req) || !factorGuard(w, r) {
		return
	}
	if hashingBusy(w, r) {
		return
	}
	if err := account.FinishRecoveryCodes(r.Context(), httpx.AccountID(r), req.SetupToken, req.RecoveryCode, httpx.ClientIP(r)); err != nil {
		mfaFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

// resetAccountMFA is the last step of the recovery ladder (A9): an administrator removes an account's
// two-factor methods, giving a reason. The account is signed out everywhere and told by email.
func resetAccountMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reasons []string `json:"reasons"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	reasons, ok := mail.ResetReasons(req.Reasons)
	if !ok {
		httpx.Fail(w, r, fault.Invalid.With("reasons must name one or more of: "+strings.Join(mail.ResetReasonCodes(), ", ")))
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	acct, err := db.GetAccount(r.Context(), chi.URLParam(r, "account"))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if !acct.HasPassword {
		httpx.Fail(w, r, fault.Passwordless)
		return
	}
	n, err := db.RemoveMFA(r.Context(), acct.ID, db.Event("mfa.reset", httpx.AccountID(r), "", httpx.ClientIP(r),
		map[string]any{"account": acct.ID, "reasons": reasons, "sessions_ended": true}))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if n == 0 {
		httpx.Fail(w, r, fault.NoFactors)
		return
	}
	notices, err := db.RevokeOtherSessions(r.Context(), acct.ID, "")
	if err != nil {
		accountFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices)
	if acct.Email != "" {
		mail.Enqueue(r.Context(), mail.TwoFactorReset(acct.Email, reasons, time.Now(), acct.Zoneinfo))
	}
	httpx.NoContent(w)
}
