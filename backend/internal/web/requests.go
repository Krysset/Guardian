package web

import (
	"errors"
	"net/http"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// "Ask to join" on the no-access page (S7). Requests themselves (A33) are in package account.

// requestAccessSubmit is "Ask to join" on the no-access page (S7): it asks for one of the app's requestable
// groups and shows the page again with what happened.
func requestAccessSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<14)
	sess, ok := httpx.SessionFromRequest(r)
	if !ok || !httpx.CSRFValid(r) {
		Fail(w, r, fault.PageFormExpired)
		return
	}
	returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to"))
	_, err := account.AskToJoin(r, sess.AccountID, r.PostFormValue("group"), r.PostFormValue("message"))
	outcome := "sent"
	switch {
	case errors.Is(err, db.ErrAlreadyRequested):
		outcome = "already"
	case errors.Is(err, account.ErrTooManyRequests):
		outcome = "limit"
	case errors.Is(err, db.ErrNotRequestable):
		outcome = "closed"
	case err != nil:
		Fail(w, r, fault.Internal.From(err).With("failed to record a group request"))
		return
	}
	if returnTo == "" {
		http.Redirect(w, r, "/account/groups", http.StatusSeeOther)
		return
	}
	// Back to the app's sign-in, which shows the no-access page again with what happened.
	http.Redirect(w, r, returnTo+"&requested="+outcome, http.StatusSeeOther)
}

// RequestNotice is what the no-access page says after "Ask to join" (requested=...), or "".
func RequestNotice(outcome string) string {
	switch outcome {
	case "sent":
		return "Your request was sent. You get an email when it is decided."
	case "already":
		return fault.AlreadyRequested.Message
	case "limit":
		return fault.TooManyRequests.Message
	case "closed":
		return fault.NoLongerOpen.Message
	}
	return ""
}
