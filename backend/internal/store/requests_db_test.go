package store_test

import (
	"fmt"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Covers: A33
// Who is told about a request for access, and as what: the owners of its linked groups as themselves, never
// the app's admins as such; Guardian administrators for a linked group without owners (or owned by the
// administrators' group); and Guardian administrators when nobody else would be told.
func TestAccessDecidersAreTheOwnersOfTheAppsGroups(t *testing.T) {
	testutil.Reset(t)
	root := testutil.AdminAccount(t, "root")
	owner := testutil.CreateAccount(t, "owner")
	appAdmin := testutil.CreateAccount(t, "appadmin")
	for _, a := range []db.Account{root, owner, appAdmin} {
		testutil.SetProfile(t, a.ID, "", a.Username+"@x.test")
	}
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	admins := testutil.Group(t, "app-admins", "")
	testutil.AddMember(t, admins, appAdmin.ID)
	owned := testutil.Group(t, "owned", stewards)
	unowned := testutil.Group(t, "unowned", "")

	told := func(appID string) string {
		ds, err := db.AccessDeciders(t.Context(), appID)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, d := range ds {
			out += fmt.Sprintf("%s:%v ", d.Username, d.ByAdmin)
		}
		return out
	}
	both, _ := testutil.CreateApp(t, "both", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{owned}, OwnerGroupID: admins})
	if got := told(both.ID); got != "owner:false " {
		t.Errorf("an app with admins and an owned group: %s", got)
	}
	mixed, _ := testutil.CreateApp(t, "mixed", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{owned, unowned}})
	if got := told(mixed.ID); got != "owner:false root:true " {
		t.Errorf("an app with an owned and an unowned group: %s", got)
	}
	lonely, _ := testutil.CreateApp(t, "lonely", testutil.AppOptions{AccessRule: "groups", OwnerGroupID: admins})
	if got := told(lonely.ID); got != "root:true " {
		t.Errorf("an app with admins but no linked groups: %s", got)
	}
	// The app's page warns when no linked group has owners of its own (only administrators would decide).
	adminOwned := testutil.Group(t, "admin-owned", testutil.GroupID(t, db.AdminGroupKey))
	sums, err := db.GroupSummaries(t.Context(), []string{owned, unowned, adminOwned})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintln(sums[0].Key, sums[0].Managed, sums[1].Key, sums[1].Managed, sums[2].Key, sums[2].Managed); got != "admin-owned false owned true unowned false\n" {
		t.Errorf("which linked groups have owners who decide: %s", got)
	}
	// A Guardian administrator who also owns a linked group is told as its owner.
	testutil.AddMember(t, stewards, root.ID)
	if got := told(mixed.ID); got != "owner:false root:false " {
		t.Errorf("an administrator who owns a linked group: %s", got)
	}
}

// Covers: A33, U21
// For a Guardian administrator, Home counts only the requests nobody else decides and those left waiting
// longer than it chose (none of those when it turned the reminder off); a group owner counts its own. Each
// waiting request is brought to each administrator once, and not its own.
func TestRequestsLeftWaitingAreBroughtToAdministratorsOnce(t *testing.T) {
	testutil.Reset(t)
	root := testutil.AdminAccount(t, "root")
	quiet := testutil.AdminAccount(t, "quiet")
	owner := testutil.CreateAccount(t, "owner")
	asker := testutil.CreateAccount(t, "asker")
	for _, a := range []db.Account{root, quiet, owner, asker} {
		testutil.SetProfile(t, a.ID, "", a.Username+"@x.test")
	}
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	owned := testutil.Group(t, "owned", stewards)
	unowned := testutil.Group(t, "unowned", "")
	ownedApp, _ := testutil.CreateApp(t, "owned-app", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{owned}})
	adminApp, _ := testutil.CreateApp(t, "admin-app", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{unowned}})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE`)
	if _, err := db.RequestAccess(t.Context(), asker.ID, ownedApp.ID, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RequestAccess(t.Context(), asker.ID, adminApp.ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.SetNotificationSettings(t.Context(), quiet.ID, map[string]db.Delivery{db.KindAccessRequestWaiting: db.DeliveryOff}, nil, nil); err != nil {
		t.Fatal(err)
	}
	count := func(a db.Account, admin bool) int {
		n, err := db.CountAccessRequestsToDecide(t.Context(), a.ID, admin)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	claim := func() string {
		alerts, err := db.ClaimWaitingRequests(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, a := range alerts {
			out += fmt.Sprintf("%s:%d:%d ", a.Username, a.Requests, a.Days)
		}
		return out
	}
	// New: the owner counts its own, administrators only the one nobody else decides.
	if o, r, q := count(owner, false), count(root, true), count(quiet, true); o != 1 || r != 1 || q != 1 {
		t.Errorf("new requests: owner %d, root %d, quiet %d; want 1, 1, 1", o, r, q)
	}
	if got := claim(); got != "" {
		t.Errorf("new requests brought up: %s", got)
	}
	// Four days later: past root's 3 days, so both count for it and are brought to it once; quiet turned
	// the reminder off.
	testutil.Exec(t, `UPDATE access_request SET created_at = now() - interval '4 days'`)
	if r, q := count(root, true), count(quiet, true); r != 2 || q != 1 {
		t.Errorf("after 4 days: root %d, quiet %d; want 2, 1", r, q)
	}
	if got := claim(); got != "root:2:3 " {
		t.Errorf("after 4 days, brought up: %q", got)
	}
	if got := claim(); got != "" {
		t.Errorf("brought up again: %q", got)
	}
	// A longer period of its own: not yet.
	days := 7
	if err := db.SetNotificationSettings(t.Context(), root.ID, nil, nil, &days); err != nil {
		t.Fatal(err)
	}
	if r := count(root, true); r != 1 {
		t.Errorf("with 7 days: root %d, want 1", r)
	}
}
