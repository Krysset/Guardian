package api

import (
	"net/http"
	"slices"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// notificationsView is AC9: where emails go, and how each kind of notification the account can receive
// comes.
type notificationsView struct {
	Email       string `json:"email"` // "" without a confirmed address
	SummaryHour int    `json:"summary_hour"`
	// WaitingDays: after how many days a request left waiting is brought up (Guardian administrators,
	// access_request_waiting).
	WaitingDays int                   `json:"waiting_days"`
	Settings    []notificationSetting `json:"settings"`
}

type notificationSetting struct {
	account.NotificationKind
	Delivery db.Delivery `json:"delivery"`
}

func notificationsOf(w http.ResponseWriter, r *http.Request, accountID string) (notificationsView, bool) {
	fail := func(err error) (notificationsView, bool) {
		httpx.Fail(w, r, fault.Internal.From(err))
		return notificationsView{}, false
	}
	acct, err := db.GetAccount(r.Context(), accountID)
	if err != nil {
		return fail(err)
	}
	kinds, err := account.NotificationKindsFor(r.Context(), accountID)
	if err != nil {
		return fail(err)
	}
	chosen, sched, err := db.NotificationSettings(r.Context(), accountID)
	if err != nil {
		return fail(err)
	}
	v := notificationsView{SummaryHour: sched.SummaryHour, WaitingDays: sched.WaitingDays, Settings: []notificationSetting{}, Email: acct.Email}
	for _, k := range kinds {
		d, ok := chosen[k.Key]
		if !ok {
			d = db.DeliveryNow
		}
		v.Settings = append(v.Settings, notificationSetting{k, d})
	}
	return v, true
}

func getMyNotifications(w http.ResponseWriter, r *http.Request) {
	if v, ok := notificationsOf(w, r, httpx.AccountID(r)); ok {
		httpx.JSON(w, http.StatusOK, v)
	}
}

// updateMyNotifications changes the given choices and, when sent, the summary hour and the waiting period.
// Only kinds the account can receive may be set, and the waiting period only by those who receive
// access_request_waiting.
func updateMyNotifications(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SummaryHour *int                   `json:"summary_hour"`
		WaitingDays *int                   `json:"waiting_days"`
		Settings    map[string]db.Delivery `json:"settings"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if req.SummaryHour != nil && (*req.SummaryHour < 0 || *req.SummaryHour > 23) {
		httpx.Fail(w, r, fault.Invalid.With("summary_hour must be a whole hour from 0 to 23"))
		return
	}
	if req.WaitingDays != nil && (*req.WaitingDays < 1 || *req.WaitingDays > 30) {
		httpx.Fail(w, r, fault.Invalid.With("waiting_days must be from 1 to 30"))
		return
	}
	for _, d := range req.Settings {
		if d != db.DeliveryOff && d != db.DeliveryNow && d != db.DeliveryDaily {
			httpx.Fail(w, r, fault.Invalid.With("Each setting must be off, now or daily"))
			return
		}
	}
	id := httpx.AccountID(r)
	kinds, err := account.NotificationKindsFor(r.Context(), id)
	if err != nil {
		accountFail(w, r, err)
		return
	}
	if req.WaitingDays != nil && !slices.ContainsFunc(kinds, func(n account.NotificationKind) bool { return n.Key == db.KindAccessRequestWaiting }) {
		httpx.Fail(w, r, fault.Invalid.With("waiting_days is for Guardian administrators"))
		return
	}
	for k, d := range req.Settings {
		i := slices.IndexFunc(kinds, func(n account.NotificationKind) bool { return n.Key == k })
		if i < 0 {
			httpx.Fail(w, r, fault.Invalid.With("No notification "+k+" for this account"))
			return
		}
		// Security emails come right away or not at all: a day late they no longer help.
		if kinds[i].Panel == "security" && d == db.DeliveryDaily {
			httpx.Fail(w, r, fault.Invalid.With(k+" is sent right away or not at all"))
			return
		}
	}
	if err := db.SetNotificationSettings(r.Context(), id, req.Settings, req.SummaryHour, req.WaitingDays); err != nil {
		accountFail(w, r, err)
		return
	}
	db.Audit(r.Context(), "account.notifications_changed", id, "", httpx.ClientIP(r), nil)
	if v, ok := notificationsOf(w, r, id); ok {
		httpx.JSON(w, http.StatusOK, v)
	}
}
