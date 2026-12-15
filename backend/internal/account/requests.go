package account

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
	"unicode/utf8"

	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// Requests for access to an app (A33): made from the account area or from the no-access page (S7). The
// person asking names the app only; whoever decides (the owners of its linked groups, or Guardian
// administrators) picks the group to add them to. Both sides are told by email.

const (
	// requestsPerHour limits how many requests one account makes, so asking cannot be used to spam the
	// people who decide.
	requestsPerHour = 10
	// MaxRequestMessage is the longest message a request may carry.
	MaxRequestMessage = 500
)

var (
	// ErrTooManyRequests: the account asked too often in the last hour.
	ErrTooManyRequests = errors.New("too many requests for access in the last hour; try again later")
	// ErrNotDecider: the account does not decide requests for the request's app.
	ErrNotDecider = errors.New("the account does not decide requests for this app")
	// ErrGroupNotOffered: an approval named a group the decider may not add the account to (or one not
	// linked to the app).
	ErrGroupNotOffered = errors.New("the group is not one the decider may add the account to")
)

// requestsURL is the account-area page where requests are decided, linked from every request notification.
func requestsURL() string { return httpx.Issuer() + "/account/requests" }

// AskForAccess records the signed-in account's request for access to an app and tells the people who decide.
func AskForAccess(r *http.Request, accountID, appID, message string) (db.AccessRequest, error) {
	message = mail.PlainText(message) // shown to the deciders, in the management UI and by email
	if utf8.RuneCountInString(message) > MaxRequestMessage {
		message = string([]rune(message)[:MaxRequestMessage])
	}
	n, err := db.RateLimitHit(r.Context(), "access-request:account:"+accountID, time.Hour)
	if err != nil {
		return db.AccessRequest{}, err
	}
	if n > requestsPerHour {
		httpx.CountRefused(r.Context(), "access_request")
		return db.AccessRequest{}, ErrTooManyRequests
	}
	if !db.IsUUID(appID) {
		return db.AccessRequest{}, db.ErrNotRequestable
	}
	// Who is told is read before the request is saved, so the outcome is either a request the deciders hear
	// about or an error and nothing saved (try again), never a request nobody hears about.
	deciders, err := db.AccessDeciders(r.Context(), appID)
	if err != nil {
		return db.AccessRequest{}, fmt.Errorf("finding who decides: %w", err)
	}
	q, err := db.RequestAccess(r.Context(), accountID, appID, message)
	if err != nil {
		return db.AccessRequest{}, err
	}
	db.Audit(r.Context(), "access.request_made", accountID, appID, httpx.ClientIP(r), map[string]any{"request": q.ID})
	link := requestsURL()
	for _, d := range deciders {
		kind := kindAccessRequest
		if d.ByAdmin {
			kind = kindAccessRequestAdmin
		}
		// Named by username: the display name is the requester's own text (see mail.AccessRequested).
		Notify(r.Context(), d.Account, q.AccountID, kind, q.Username+" asks for access to "+q.AppName, link, func() mail.Message {
			return mail.AccessRequested(d.Email, q.Username, q.DisplayName, q.AppName, message, link, NotificationsURL(), q.CreatedAt, d.Zoneinfo)
		})
	}
	return q, nil
}

// Decider is what one account may do with the requests for one app: decide them at all, and add the
// account that asked to which groups.
type Decider struct {
	Admin  bool
	Groups []db.OfferedGroup
}

// DeciderFor returns what the account may do with requests for the app, or ErrNotDecider.
func DeciderFor(ctx context.Context, accountID, appID string) (Decider, error) {
	admin, err := db.IsAdmin(ctx, accountID)
	if err != nil {
		return Decider{}, err
	}
	if !admin {
		decides, err := db.DecidesAccessRequests(ctx, accountID, appID)
		if err != nil {
			return Decider{}, err
		}
		if !decides {
			return Decider{}, ErrNotDecider
		}
	}
	groups, err := db.OfferedGroups(ctx, accountID, appID, admin)
	if err != nil {
		return Decider{}, err
	}
	return Decider{Admin: admin, Groups: groups}, nil
}

// Offers reports whether the decider may add the account that asked to the group.
func (d Decider) Offers(groupID string) bool {
	for _, g := range d.Groups {
		if g.ID == groupID {
			return true
		}
	}
	return false
}

// DecideRequest approves (adding the account to groupID, until expiresAt if given) or denies a request,
// audits it, and tells the requester. The caller has checked, with DeciderFor, that the account decides
// requests for q's app and, for an approval, that it may add members to the group.
func DecideRequest(r *http.Request, q db.AccessRequest, d Decider, approve bool, groupID string, expiresAt *time.Time) (db.AccessRequest, error) {
	if approve && !d.Offers(groupID) {
		return db.AccessRequest{}, ErrGroupNotOffered
	}
	by := httpx.AccountID(r)
	via := "decider"
	if d.Admin {
		via = "admin"
	}
	event, meta := "access.request_denied", map[string]any{"request": q.ID, "via": via}
	if approve {
		event, meta["group"] = "access.request_approved", groupID
		if expiresAt != nil {
			meta["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
		}
	}
	decided, err := db.DecideAccessRequest(r.Context(), q.ID, by, approve, groupID, expiresAt, db.Event(event, by, q.AppID, httpx.ClientIP(r), meta))
	if errors.Is(err, db.ErrGroupNotLinked) {
		return db.AccessRequest{}, ErrGroupNotOffered
	}
	if err != nil {
		return db.AccessRequest{}, err
	}
	if acct, err := db.GetAccount(r.Context(), decided.AccountID); err == nil && acct.Email != "" {
		mail.Enqueue(r.Context(), mail.AccessRequestDecided(acct.Email, decided.AppName, approve, httpx.Issuer()+"/account/apps", time.Now(), acct.Zoneinfo))
	}
	return decided, nil
}
