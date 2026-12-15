package api

import (
	"guardian/internal/logout"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// Deleting accounts (U15, A7, A8) and "download my data" (U14). A deleted account is disabled at once and
// erased after the grace period (DELETION_GRACE_PERIOD); an administrator can restore it until then, or
// erase it at once.

// deleteMe deletes the signed-in user's own account. A protected change, confirmed by typing the username.
func deleteMe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	acct, err := db.GetAccount(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.Username), acct.Username) {
		httpx.Fail(w, r, fault.TypeToVerify)
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	notices, err := db.SoftDeleteAccount(r.Context(), acct.ID, acct.ID,
		db.Event("account.deleted", acct.ID, "", httpx.ClientIP(r), map[string]any{"target": acct.ID, "by": "self"}))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices)
	httpx.ClearSessionCookie(w)
	d, _ := db.GetDeletedAccount(r.Context(), acct.ID)
	httpx.JSON(w, http.StatusOK, map[string]any{"erase_after": d.EraseAfter})
}

// exportMe is "download my data": a JSON file with everything Guardian holds about the account.
func exportMe(w http.ResponseWriter, r *http.Request) {
	// Everything about the account in one file: someone at an unlocked computer must not walk off with it.
	if !httpx.RequireReauth(w, r) {
		return
	}
	data, err := db.ExportAccountData(r.Context(), httpx.AccountID(r))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	db.Audit(r.Context(), "account.exported", httpx.AccountID(r), "", httpx.ClientIP(r), nil)
	w.Header().Set("Content-Disposition", `attachment; filename="guardian-data-`+time.Now().UTC().Format("2006-01-02")+`.json"`)
	httpx.JSON(w, http.StatusOK, data)
}

// deleteAccount deletes someone else's account (A7). It waits out the grace period like a self-deletion.
func deleteAccount(w http.ResponseWriter, r *http.Request) {
	if !httpx.RequireReauth(w, r) {
		return
	}
	id := chi.URLParam(r, "account")
	if _, err := db.GetAccount(r.Context(), id); err != nil {
		accountFail(w, r, err)
		return
	}
	notices, err := db.SoftDeleteAccount(r.Context(), id, httpx.AccountID(r),
		db.Event("account.deleted", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": id}))
	if err != nil {
		accountFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices) // apps that support back-channel logout drop the user at once
	httpx.NoContent(w)
}

// listDeletedAccounts is AD12: accounts in their grace period.
func listDeletedAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := db.ListDeletedAccounts(r.Context())
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, list(accounts))
}

// restoreAccount brings a deleted account back during its grace period (A8). A protected change: the account
// gets its group memberships back, administrators' and owners' included, which adding them directly needs a
// recent confirm-it's-you for.
func restoreAccount(w http.ResponseWriter, r *http.Request) {
	if !httpx.RequireReauth(w, r) {
		return
	}
	id := chi.URLParam(r, "account")
	if _, err := db.RestoreAccount(r.Context(), id, db.Event("account.restored", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": id})); err != nil {
		accountFail(w, r, err)
		return
	}
	acct, err := db.GetAccount(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, acct)
}

// eraseAccount erases an account at once ("erase now"), confirmed by typing its username. An account that
// is not deleted yet is deleted first, with the same refusal for the last administrator.
func eraseAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	id := chi.URLParam(r, "account")
	username := ""
	if d, err := db.GetDeletedAccount(r.Context(), id); err == nil {
		username = d.Username
	} else if acct, err := db.GetAccount(r.Context(), id); err == nil {
		username = acct.Username
	} else {
		accountFail(w, r, err)
		return
	}
	if !strings.EqualFold(strings.TrimSpace(req.Username), username) {
		httpx.Fail(w, r, fault.TypeToVerify)
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	if _, err := db.GetDeletedAccount(r.Context(), id); err != nil {
		notices, err := db.SoftDeleteAccount(r.Context(), id, httpx.AccountID(r),
			db.Event("account.deleted", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": id, "erase": "now"}))
		if err != nil {
			accountFail(w, r, err)
			return
		}
		logout.Send(r.Context(), notices)
	}
	if err := db.EraseAccount(r.Context(), id, db.Event("account.erased", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"by": "admin"})); err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}
