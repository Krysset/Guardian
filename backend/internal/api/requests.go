package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// Requests for access to apps (A33): the account's own (/me/access-requests) and the ones it decides
// (/access-requests).

// listMyAccessRequests returns the account's requests for access (open, and decided in the last 30 days)
// and the apps it may ask for.
func listMyAccessRequests(w http.ResponseWriter, r *http.Request) {
	id := httpx.AccountID(r)
	requests, err := db.MyAccessRequests(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	requestable, err := db.RequestableApps(r.Context(), id, "")
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"requests": requests, "requestable": requestable})
}

// askForAccess asks for access to a requestable app; the people who decide are told.
func askForAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID   string `json:"app_id"`
		Message string `json:"message"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if len([]rune(req.Message)) > account.MaxRequestMessage {
		httpx.Fail(w, r, fault.Invalid.With("message may be up to 500 characters"))
		return
	}
	q, err := account.AskForAccess(r, httpx.AccountID(r), req.AppID, req.Message)
	switch {
	case errors.Is(err, db.ErrNotRequestable):
		httpx.Fail(w, r, fault.NotRequestable)
	case errors.Is(err, db.ErrAlreadyRequested):
		httpx.Fail(w, r, fault.AlreadyRequested)
	case errors.Is(err, account.ErrTooManyRequests):
		httpx.Fail(w, r, fault.TooManyRequests)
	case err != nil:
		accountFail(w, r, err)
	default:
		httpx.JSON(w, http.StatusCreated, q)
	}
}

// withdrawMyAccessRequest withdraws one of the account's open requests.
func withdrawMyAccessRequest(w http.ResponseWriter, r *http.Request) {
	id, request := httpx.AccountID(r), chi.URLParam(r, "request")
	_, err := db.WithdrawAccessRequest(r.Context(), id, request,
		db.Event("access.request_withdrawn", id, "", httpx.ClientIP(r), map[string]any{"request": request}))
	if errors.Is(err, db.ErrRequestNotOpen) {
		httpx.Fail(w, r, fault.NoOpenRequest)
		return
	}
	if err != nil {
		accountFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

// requestToDecide is an open request with the groups the account deciding may add its requester to.
type requestToDecide struct {
	db.AccessRequest
	Groups []db.OfferedGroup `json:"groups"`
}

// listAccessRequests returns the open requests the account decides, oldest first, each with the groups it
// may approve them into. Only an administrator can see one with none (an app nobody else decides): it can
// then only deny, or link a group first.
func listAccessRequests(w http.ResponseWriter, r *http.Request) {
	id := httpx.AccountID(r)
	admin, err := db.IsAdmin(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	requests, err := db.OpenAccessRequests(r.Context(), id, admin)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	offered := map[string][]db.OfferedGroup{}
	out := make([]requestToDecide, 0, len(requests))
	for _, q := range requests {
		groups, ok := offered[q.AppID]
		if !ok {
			if groups, err = db.OfferedGroups(r.Context(), id, q.AppID, admin); err != nil {
				accountFail(w, r, err)
				return
			}
			offered[q.AppID] = groups
		}
		out = append(out, requestToDecide{q, groups})
	}
	httpx.JSON(w, http.StatusOK, list(out))
}

// decideAccessRequest approves a request (adding its requester to group_id, one of the app's groups the
// account may add members to, optionally until expires_at) or denies it.
func decideAccessRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve   *bool      `json:"approve"`
		GroupID   string     `json:"group_id"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	// Who may decide is checked first: to anyone else the request does not exist, whatever they sent.
	q, err := db.GetAccessRequest(r.Context(), chi.URLParam(r, "request"))
	if errors.Is(err, db.ErrRequestNotOpen) {
		httpx.Fail(w, r, fault.RequestNotFound)
		return
	}
	if err != nil {
		accountFail(w, r, err)
		return
	}
	d, err := account.DeciderFor(r.Context(), httpx.AccountID(r), q.AppID)
	if errors.Is(err, account.ErrNotDecider) {
		// The same answer as for a request that does not exist: who asked for what is not for others.
		httpx.Fail(w, r, fault.RequestNotFound)
		return
	}
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if req.Approve == nil {
		httpx.Fail(w, r, fault.Invalid.With("approve (true or false) is required"))
		return
	}
	if !*req.Approve && (req.GroupID != "" || req.ExpiresAt != nil) {
		httpx.Fail(w, r, fault.Invalid.With("group_id and expires_at only go with an approval"))
		return
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		httpx.Fail(w, r, fault.Invalid.With("expires_at must be in the future"))
		return
	}
	if *req.Approve {
		if !d.Offers(req.GroupID) {
			httpx.Fail(w, r, fault.GroupNotOffered)
			return
		}
		// An approval adds a member, so it asks for a recent sign-in where adding one would.
		group, err := db.GetGroup(r.Context(), req.GroupID)
		if err != nil {
			groupFail(w, r, err)
			return
		}
		if !rightsReauth(w, r, group) {
			return
		}
	}
	decided, err := account.DecideRequest(r, q, d, *req.Approve, req.GroupID, req.ExpiresAt)
	switch {
	case errors.Is(err, db.ErrRequestNotOpen):
		httpx.Fail(w, r, fault.RequestNotOpen)
	case errors.Is(err, db.ErrRequesterUnavailable):
		httpx.Fail(w, r, fault.RequesterGone)
	case errors.Is(err, account.ErrGroupNotOffered):
		httpx.Fail(w, r, fault.GroupNotOffered)
	case err != nil:
		accountFail(w, r, err)
	default:
		httpx.JSON(w, http.StatusOK, decided)
	}
}
