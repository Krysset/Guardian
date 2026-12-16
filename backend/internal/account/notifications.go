package account

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
	"guardian/internal/trace"
)

// Notifications that are not about security (U19): each kind can come as an email each time, in a daily
// summary, or not at all, chosen per account under Account → Notifications. Security emails are not here:
// they always come.

// NotificationKind is one kind of notification an account can choose how to get.
type NotificationKind struct {
	Key   string `json:"kind"`
	Panel string `json:"panel"` // security (everyone; right away or off), owner (group owners) or admin (Guardian administrators)
	Label string `json:"label"`
	Hint  string `json:"hint"`
}

const (
	// KindNewSignIn is the notification setting of the new-sign-in email.
	KindNewSignIn          = "new_sign_in"
	kindAccessRequest      = "access_request"
	kindAccessRequestAdmin = "access_request_admin"
	kindAccessRequestWait  = db.KindAccessRequestWaiting
)

// notificationKinds are every kind, in the order the account area shows them.
var notificationKinds = []NotificationKind{
	{KindNewSignIn, "security", "Sign-ins from a new browser or device", "An email when your account is signed in to from a browser it has not used before."},
	{kindAccessRequest, "owner", "Requests for access to apps your groups give", "When someone asks for access to an app that a group you own is linked to."},
	{kindAccessRequestAdmin, "admin", "Requests for access that administrators decide", "For apps whose linked groups have no owners, or that nobody else decides."},
	{kindAccessRequestWait, "admin", "Requests left waiting", "When a request for access has had no decision for the days you choose, also one that group owners decide."},
}

// NotificationKindsFor returns the kinds the account can receive: everyone the security kinds, group owners
// requests for access to the apps their groups are linked to, Guardian administrators those nobody else
// decides.
func NotificationKindsFor(ctx context.Context, accountID string) ([]NotificationKind, error) {
	owner, err := db.OwnsAnyGroup(ctx, accountID)
	if err != nil {
		return nil, err
	}
	admin, err := db.IsAdmin(ctx, accountID)
	if err != nil {
		return nil, err
	}
	var out []NotificationKind
	for _, k := range notificationKinds {
		if k.Panel == "security" || (k.Panel == "owner" && owner) || (k.Panel == "admin" && admin) {
			out = append(out, k)
		}
	}
	return out, nil
}

// NotificationsURL is the account-area page with the choices, linked from every email that has them.
func NotificationsURL() string { return httpx.Issuer() + "/account/notifications" }

// Notify sends one notification as the account chose: compose builds the email for "now", and title and
// link are its line in the daily summary. about is the account the notification names, or "" (see
// db.QueueNotification).
func Notify(ctx context.Context, acct db.Account, about, kind, title, link string, compose func() mail.Message) {
	// Whether to send follows the account's choice, never a caller that hung up: a cancelled read would
	// fall back to sending now.
	ctx = context.WithoutCancel(ctx)
	d, err := db.NotificationDelivery(ctx, acct.ID, kind)
	if err != nil {
		slog.Error("failed to read a notification setting", "error", err)
		d = db.DeliveryNow
	}
	switch d {
	case db.DeliveryOff:
	case db.DeliveryDaily:
		if err := db.QueueNotification(ctx, acct.ID, about, kind, title, link); err != nil {
			slog.Error("failed to keep a notification for the daily summary", "error", err)
			mail.Enqueue(ctx, compose()) // better twice than never
		}
	default:
		mail.Enqueue(ctx, compose())
	}
}

// background counts the work handlers leave running after they answer (Background).
var background sync.WaitGroup

// Background runs fn after the handler that calls it has answered. Shutdown waits for it
// (WaitBackground) before it waits for the email queue, so an email it queues is not lost, and nothing is
// queued while the queue is being waited for.
func Background(fn func()) {
	background.Add(1) // in the handler, before the server's Shutdown returns
	go func() {
		defer background.Done()
		fn()
	}()
}

// WaitBackground waits for the work Background started, or until ctx ends.
func WaitBackground(ctx context.Context) error {
	done := make(chan struct{})
	go func() {
		background.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// summaryInterval is how often the daily summaries are checked for.
var summaryInterval = 10 * time.Minute

// StartSummaries sends the daily summaries until ctx ends. Every replica runs it, but each round runs on
// one replica only (db.RunAlone); each summary goes out once anyway (db.TakeSummary).
func StartSummaries(ctx context.Context) {
	go func() {
		t := time.NewTicker(summaryInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				db.RunAlone(ctx, db.SummariesLock, func() {
					AlertWaitingRequests()
					SendDueSummaries(time.Now())
				})
			}
		}
	}()
}

// AlertWaitingRequests tells each Guardian administrator, as it chose, about the requests for access that
// waited longer than its waiting period without a decision; each request once (db.ClaimWaitingRequests).
// Runs with the daily summaries, before them, so one going in a summary that is due goes now.
func AlertWaitingRequests() {
	ctx := trace.With(context.Background(), trace.New())
	alerts, err := db.ClaimWaitingRequests(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "failed to find requests for access left waiting", "error", err)
	}
	link := requestsURL()
	for _, a := range alerts {
		title := "1 request for access is still waiting"
		if a.Requests != 1 {
			title = strconv.Itoa(a.Requests) + " requests for access are still waiting"
		}
		Notify(ctx, a.Account, "", kindAccessRequestWait, title, link, func() mail.Message {
			return mail.AccessRequestsWaiting(a.Email, a.Requests, a.Days, link, NotificationsURL())
		})
	}
}

// summarySlot is the latest time at or before now when the account's summary was due: today at its hour
// in its time zone, or yesterday's if that is still to come.
func summarySlot(now time.Time, hour int, zone string) time.Time {
	loc, err := time.LoadLocation(zone)
	if zone == "" || err != nil {
		loc = time.UTC
	}
	local := now.In(loc)
	slot := time.Date(local.Year(), local.Month(), local.Day(), hour, 0, 0, 0, loc)
	if slot.After(local) {
		slot = time.Date(local.Year(), local.Month(), local.Day()-1, hour, 0, 0, 0, loc)
	}
	return slot
}

// SendDueSummaries sends every summary that is due at now: one whose notifications waited since before its
// latest slot, and that has not gone out since that slot. Notifications that came after the slot wait for
// the next one.
func SendDueSummaries(now time.Time) {
	// A run of its own: its emails and log lines share a trace id.
	ctx := trace.With(context.Background(), trace.New())
	candidates, err := db.SummaryCandidates(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "failed to find daily summaries to send", "error", err)
		return
	}
	for _, c := range candidates {
		slot := summarySlot(now, c.Hour, c.Zoneinfo)
		if !c.OldestPending.Before(slot) {
			continue
		}
		items, err := db.TakeSummary(ctx, c.AccountID, func(last *time.Time) bool { return last == nil || last.Before(slot) })
		if err != nil {
			slog.Error("failed to take a daily summary", "error", err)
			continue
		}
		if len(items) == 0 {
			continue
		}
		lines := make([]mail.Item, len(items))
		for i, n := range items {
			lines[i] = mail.Item{Title: n.Title, When: mail.When(n.CreatedAt, c.Zoneinfo), URL: n.Link}
		}
		mail.Enqueue(ctx, mail.DailySummary(c.Email, lines, NotificationsURL()))
	}
}
