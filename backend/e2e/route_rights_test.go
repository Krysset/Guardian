package e2e

import (
	"net/http"
	"testing"

	"guardian/internal/testutil"
)

// The group and app routes are open to every signed-in user and check rights in the handler (the owner of
// that group, the admin of that app), so the router alone does not protect them. Each is tried by someone
// with no rights at all, by the owner of another group and by the admin of another app: all are refused,
// and nothing changes.
//
// Covers: O1, O2, O3, A15, A18, A19
func TestE2EGroupAndAppRoutesRefuseThoseWithoutRightsOverThem(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	nobody := testutil.CreateAccount(t, "nobody")
	owner := testutil.CreateAccount(t, "owner")
	appAdmin := testutil.CreateAccount(t, "appadmin")
	member := testutil.CreateAccount(t, "member")
	testutil.CreateAccount(t, "asker")

	owners := testutil.Group(t, "owners", "")
	testutil.AddMember(t, owners, owner.ID)
	testutil.Group(t, "theirs", owners) // what owner does own
	appAdmins := testutil.Group(t, "app-admins", "")
	testutil.AddMember(t, appAdmins, appAdmin.ID)
	testutil.CreateApp(t, "mine", testutil.AppOptions{OwnerGroupID: appAdmins}) // what appadmin does administer

	target := testutil.Group(t, "target", "") // nobody above owns it
	testutil.AddMember(t, target, member.ID)
	testutil.Exec(t, `UPDATE user_group SET requestable = true WHERE id = $1`, target)
	app, _ := testutil.CreateApp(t, "target-app", testutil.AppOptions{})

	asker := newBrowser(t)
	asker.mustLogin("asker")
	request := asker.call("POST", "/api/v1/me/group-requests", map[string]any{"group_id": target}, http.StatusCreated)

	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/v1/groups/" + target, nil},
		{"GET", "/api/v1/groups/" + target + "/members", nil},
		{"POST", "/api/v1/groups/" + target + "/members", map[string]any{"login": "nobody"}},
		{"PUT", "/api/v1/groups/" + target + "/members/" + nobody.ID, map[string]any{}},
		{"DELETE", "/api/v1/groups/" + target + "/members/" + member.ID, nil},
		{"GET", "/api/v1/groups/" + target + "/requests", nil},
		{"POST", "/api/v1/groups/" + target + "/requests/" + str(request["id"]), map[string]any{"approve": true}},
		{"GET", "/api/v1/apps/" + app.ID, nil},
		{"PATCH", "/api/v1/apps/" + app.ID, map[string]any{"description": "taken over"}},
		{"DELETE", "/api/v1/apps/" + app.ID + "/logo", nil},
		{"PUT", "/api/v1/apps/" + app.ID + "/access", map[string]any{"access_rule": "anyone", "group_ids": []string{}}},
		{"POST", "/api/v1/apps/" + app.ID + "/secret", map[string]any{"grace_seconds": 0}},
	}
	// Signing in and confirming it's you are recorded too; anything else would be a change.
	const changes = `SELECT count(*) FROM audit_log WHERE event_type NOT LIKE 'login.%' AND event_type NOT LIKE 'reauth.%'
		AND event_type NOT LIKE 'mfa.%' AND event_type <> 'group.request_made'`
	before := testutil.Count(t, changes)
	for _, who := range []string{"nobody", "owner", "appadmin"} {
		br := newBrowser(t)
		br.mustLogin(who)
		// A recent sign-in, so no refusal is only "confirm it's you first".
		br.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
		for _, r := range routes {
			resp := br.sendJSON(r.method, r.path, r.body)
			if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s: %s %s answered %d, want 403 or 404", who, r.method, r.path, resp.StatusCode)
			}
			resp.Body.Close()
		}
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1`, target); n != 1 {
		t.Errorf("the target group has %d members, want only the one it had", n)
	}
	if after := testutil.Count(t, changes); after != before {
		t.Errorf("refused requests changed something: %d audit entries of changes before, %d now", before, after)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_request WHERE group_id = $1 AND decision IS NULL`, target); n != 1 {
		t.Errorf("the request was decided (%d open)", n)
	}
}
