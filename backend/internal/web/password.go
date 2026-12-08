package web

import (
	"context"
	"net/http"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// passwordPage is S3: an administrator set a temporary password, and the account must choose its own
// before it can do anything else. There is no way to skip it.
func passwordPage(w http.ResponseWriter, r *http.Request) {
	returnTo := httpx.SafeReturnTo(r.URL.Query().Get("return_to"))
	sess, ok := httpx.SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if !sess.MustChangePassword {
		http.Redirect(w, r, continueTo(returnTo), http.StatusFound)
		return
	}
	Render(w, http.StatusOK, "password", Page{Title: "Choose a new password", CSRF: httpx.CSRFToken(w, r), ReturnTo: returnTo})
}

func passwordSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to"))
	sess, ok := httpx.SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	page := Page{Title: "Choose a new password", ReturnTo: returnTo, FieldErrors: map[string]string{}}
	show := func(status int) {
		page.CSRF = httpx.CSRFToken(w, r)
		Render(w, status, "password", page)
	}
	if !httpx.CSRFValid(r) {
		page.Error = fault.FormExpired.Message
		show(http.StatusForbidden)
		return
	}
	acct, err := db.GetAccount(sess.AccountID)
	if err != nil {
		ServerError(w, r, err)
		return
	}
	if !acct.MustChangePassword {
		http.Redirect(w, r, continueTo(returnTo), http.StatusSeeOther)
		return
	}
	// Checking against the temporary password and hashing the new one use the hasher sign-in shares.
	if auth.Busy() {
		httpx.CountRefused("busy")
		page.Error = fault.Busy.Message
		show(http.StatusServiceUnavailable)
		return
	}
	password, password2 := r.PostFormValue("password"), r.PostFormValue("password2")
	if msg := PasswordProblem(password, acct.Username); msg != "" {
		page.FieldErrors["password"] = msg
	} else if password != password2 {
		page.FieldErrors["password2"] = fault.PasswordsDiffer.Message
	} else if hash, err := db.GetPasswordHash(acct.ID); err == nil && hash != "" && auth.VerifyPassword(password, hash) {
		page.FieldErrors["password"] = fault.TemporaryReused.Message
	}
	if len(page.FieldErrors) > 0 {
		show(http.StatusBadRequest)
		return
	}
	if err := SetOwnPassword(r.Context(), acct, password, httpx.ClientIP(r), map[string]any{"replaced_temporary": true}); err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to save a new password"))
		return
	}
	http.Redirect(w, r, continueTo(returnTo), http.StatusSeeOther)
}

// SetOwnPassword saves a new password the account chose itself, already checked against the rules: hashed,
// stored (which ends a temporary password and unused reset links), audited with detail, and the account
// told by email.
func SetOwnPassword(ctx context.Context, acct db.Account, password, ip string, detail map[string]any) error {
	hash, err := auth.HashPassword(password)
	if err == nil {
		err = db.UpdatePasswordHash(acct.ID, hash)
	}
	if err != nil {
		return err
	}
	db.Audit("password.changed", acct.ID, "", ip, detail)
	NotifyPasswordChanged(ctx, acct)
	return nil
}
