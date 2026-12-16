package e2e

import (
	"strings"
	"testing"
	"time"

	"guardian/internal/account"
	"guardian/internal/testutil"
)

// Notifications that are not about security: each account chooses per kind between an email right away,
// the daily summary, and nothing. Only the kinds an account can receive are offered.
//
// Covers: U21
func TestE2ENotificationsComeAsEachAccountChose(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	setEmail(t, "root", "root@hyrule.example")
	owner := testutil.CreateAccount(t, "owner")
	setEmail(t, "owner", "owner@hyrule.example")
	testutil.CreateAccount(t, "alice")
	testutil.CreateAccount(t, "bob")
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	wikiUsers := testutil.Group(t, "wiki-users", stewards)
	orphans := testutil.Group(t, "orphans", "")
	wiki, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{wikiUsers}})
	orphanage, _ := testutil.CreateApp(t, "orphanage", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{orphans}})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE id IN ($1, $2)`, wiki.ID, orphanage.ID)

	kinds := func(v map[string]any) []string {
		var out []string
		for _, s := range v["settings"].([]any) {
			m := s.(map[string]any)
			out = append(out, str(m["kind"])+"="+str(m["delivery"]))
		}
		return out
	}

	// Someone who owns nothing chooses only for new sign-ins, and has no address to send to.
	alice := newBrowser(t)
	alice.mustLogin("alice")
	if v := alice.call("GET", "/api/v1/me/notifications", nil, 200); strings.Join(kinds(v), ",") != "new_sign_in=now" || v["email"] != "" {
		t.Errorf("a plain account's notifications: %v", v)
	}
	alice.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"access_request": "off"}}, 400)

	// A group owner chooses for requests for access to apps its groups are linked to; an administrator for
	// those nobody else decides.
	ob := newBrowser(t)
	ob.mustLogin("owner")
	v := ob.call("GET", "/api/v1/me/notifications", nil, 200)
	if got := strings.Join(kinds(v), ","); got != "new_sign_in=now,access_request=now" || v["email"] != "owner@hyrule.example" || v["summary_hour"] != float64(8) {
		t.Fatalf("the owner's notifications: %v", v)
	}
	ob.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"access_request_admin": "off"}}, 400)
	ob.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"access_request": "sometimes"}}, 400)
	ob.call("PUT", "/api/v1/me/notifications", map[string]any{"summary_hour": 24}, 400)
	root := newBrowser(t)
	root.mustLogin("root")
	if got := strings.Join(kinds(root.call("GET", "/api/v1/me/notifications", nil, 200)), ","); got != "new_sign_in=now,access_request_admin=now,access_request_waiting=now" {
		t.Errorf("an administrator's notifications: %s", got)
	}

	// Daily: no email now; the request waits for the summary at the chosen hour, in UTC without a time zone.
	v = ob.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"access_request": "daily"}, "summary_hour": 9}, 200)
	if got := strings.Join(kinds(v), ","); got != "new_sign_in=now,access_request=daily" || v["summary_hour"] != float64(9) {
		t.Fatalf("after the change: %v", v)
	}
	alice.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID, "message": "I write docs"}, 201)
	if _, ok := mailbox.WaitFor("owner@hyrule.example", "alice asks for access"); ok {
		t.Error("an owner who chose the daily summary was emailed right away")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM notification_pending WHERE account_id = $1`, owner.ID); n != 1 {
		t.Fatalf("%d notifications wait for the summary, want 1", n)
	}

	now := time.Now().UTC()
	nineToday := time.Date(now.Year(), now.Month(), now.Day(), 9, 0, 0, 0, time.UTC)
	account.SendDueSummaries(now.Add(-48 * time.Hour)) // before the request: nothing is due
	if n := testutil.Count(t, `SELECT count(*) FROM notification_pending`); n != 1 {
		t.Fatal("a summary went out before the request it holds")
	}
	slot := nineToday // the first 09:00 after the request
	if !slot.After(now) {
		slot = slot.Add(24 * time.Hour)
	}
	next := slot.Add(30 * time.Minute)
	account.SendDueSummaries(next)
	m, ok := mailbox.WaitFor("owner@hyrule.example", "Your daily summary: 1 thing")
	if !ok || !strings.Contains(m.Text, "alice asks for access to App wiki") || !strings.Contains(m.Text, "/account/requests") ||
		!strings.Contains(m.Text, "/account/notifications") {
		t.Fatalf("the summary: %v %s", ok, m.Text)
	}
	before := len(mailbox.Messages())
	account.SendDueSummaries(next.Add(time.Hour)) // the same day: nothing more
	if len(mailbox.Messages()) != before || testutil.Count(t, `SELECT count(*) FROM notification_pending`) != 0 {
		t.Error("a summary went out twice, or kept its notifications")
	}

	// Off: nothing at all. An administrator who did not choose gets the requests nobody else decides right
	// away.
	ob.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"access_request": "off"}}, 200)
	bob := newBrowser(t)
	bob.mustLogin("bob")
	bob.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 201)
	bob.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": orphanage.ID}, 201)
	if m, ok := mailbox.WaitFor("root@hyrule.example", "bob asks for access to App orphanage"); !ok || !strings.Contains(m.Text, "/account/notifications") {
		t.Errorf("the administrator's email: %v %s", ok, m.Text)
	}
	if _, ok := mailbox.WaitFor("owner@hyrule.example", "bob asks for access"); ok {
		t.Error("an owner who turned requests off was emailed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM notification_pending`); n != 0 {
		t.Error("a notification turned off was kept for a summary")
	}

	// Requests left waiting: only an administrator chooses after how many days (3 unless chosen), and is
	// told once, about every request, also the ones group owners decide.
	ob.call("PUT", "/api/v1/me/notifications", map[string]any{"waiting_days": 2}, 400)
	root.call("PUT", "/api/v1/me/notifications", map[string]any{"waiting_days": 0}, 400)
	if v := root.call("GET", "/api/v1/me/notifications", nil, 200); v["waiting_days"] != float64(3) {
		t.Errorf("the default waiting period: %v", v["waiting_days"])
	}
	if v := root.call("PUT", "/api/v1/me/notifications", map[string]any{"waiting_days": 2}, 200); v["waiting_days"] != float64(2) || v["summary_hour"] != float64(8) {
		t.Errorf("after choosing 2 days: %v", v)
	}
	account.AlertWaitingRequests()
	if _, ok := mailbox.WaitFor("root@hyrule.example", "still waiting"); ok {
		t.Error("told about requests that have not waited yet")
	}
	testutil.Exec(t, `UPDATE access_request SET created_at = now() - interval '3 days' WHERE decision IS NULL`)
	if home := root.call("GET", "/api/v1/me/home", nil, 200); home["requests_to_decide"] != float64(3) {
		t.Errorf("the administrator's Home: %v", home["requests_to_decide"])
	}
	account.AlertWaitingRequests()
	m, ok = mailbox.WaitFor("root@hyrule.example", "3 requests for access still waiting")
	if !ok || !strings.Contains(m.Text, "/account/requests") || !strings.Contains(m.Text, "more than 2 days") {
		t.Errorf("the reminder: %v %s", ok, m.Text)
	}
	before = len(mailbox.Messages())
	account.AlertWaitingRequests()
	if len(mailbox.Messages()) != before {
		t.Error("reminded twice about the same requests")
	}
}
