package account

import (
	"errors"
	"log/slog"
	"net/http"
	"time"
	"unicode/utf8"

	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// Requests to join a group (A33): made from the account area or from the no-access page (S7), decided by
// the group's owners, or by Guardian admins when it has no owner group. Both sides are told by email.

const (
	// requestsPerHour limits how many requests one account makes, so asking cannot be used to spam the
	// people who decide.
	requestsPerHour = 10
	// MaxRequestMessage is the longest message a request may carry.
	MaxRequestMessage = 500
)

// ErrTooManyRequests: the account asked too often in the last hour.
var ErrTooManyRequests = errors.New("too many requests to join groups in the last hour; try again later")

// AskToJoin records the signed-in account's request to join a group and tells the people who decide.
func AskToJoin(r *http.Request, accountID, groupID, message string) (db.GroupRequest, error) {
	message = mail.PlainText(message) // shown to the deciders, in the management UI and by email
	if utf8.RuneCountInString(message) > MaxRequestMessage {
		message = string([]rune(message)[:MaxRequestMessage])
	}
	n, err := db.RateLimitHit("group-request:account:"+accountID, time.Hour)
	if err != nil {
		return db.GroupRequest{}, err
	}
	if n > requestsPerHour {
		httpx.CountRefused("group_request")
		return db.GroupRequest{}, ErrTooManyRequests
	}
	q, err := db.RequestGroup(accountID, groupID, message)
	if err != nil {
		return db.GroupRequest{}, err
	}
	db.Audit("group.request_made", accountID, "", httpx.ClientIP(r), map[string]any{"group": groupID, "request": q.ID})
	deciders, err := db.GroupDeciders(groupID)
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to find who decides a group request", "error", err)
	}
	group, _ := db.GetGroup(groupID)
	// Requests for a group without owners (or owned by the administrators' group) are the administrators'
	// own kind of notification, and they decide them in the admin area.
	kind, link := kindGroupRequest, httpx.Issuer()+"/account/groups/"+groupID
	if group.OwnerGroupID == "" || isAdminGroup(group.OwnerGroupID) {
		kind, link = kindGroupRequestUnowned, httpx.Issuer()+"/admin/groups/"+groupID
	}
	for _, d := range deciders {
		// Named by username: the display name is the requester's own text (see mail.GroupRequested).
		Notify(r.Context(), d, q.AccountID, kind, q.Username+" asks to join "+q.GroupName, link, func() mail.Message {
			return mail.GroupRequested(d.Email, q.Username, q.DisplayName, q.GroupName, message, link, NotificationsURL(), q.CreatedAt, d.Zoneinfo)
		})
	}
	return q, nil
}

// DecideRequest approves or denies a request of the group, audits it, and tells the requester.
func DecideRequest(r *http.Request, groupID, requestID, via string, approve bool, expiresAt *time.Time) (db.GroupRequest, error) {
	by := httpx.AccountID(r)
	event, meta := "group.request_denied", map[string]any{"group": groupID, "request": requestID, "via": via}
	if approve {
		event = "group.request_approved"
		if expiresAt != nil {
			meta["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
		}
	}
	q, err := db.DecideGroupRequest(groupID, requestID, by, approve, expiresAt, db.Event(event, by, "", httpx.ClientIP(r), meta))
	if err != nil {
		return db.GroupRequest{}, err
	}
	if acct, err := db.GetAccount(q.AccountID); err == nil && acct.Email != "" {
		mail.Enqueue(r.Context(), mail.GroupRequestDecided(acct.Email, q.GroupName, approve, httpx.Issuer()+"/account/groups", time.Now(), acct.Zoneinfo))
	}
	return q, nil
}

// isAdminGroup reports whether the group is the built-in administrators' group.
func isAdminGroup(groupID string) bool {
	g, err := db.GetGroup(groupID)
	return err == nil && g.Key == db.AdminGroupKey
}
