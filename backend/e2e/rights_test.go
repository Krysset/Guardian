package e2e

// Batch 1 of the fixes from the second security review (2026-11-30): who may change what.

import (
	"net/http"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// The changes that hand out rights or redirect sign-ins ask an administrator to confirm it is them, so a
// stolen session is not enough. Everyday changes do not.
//
// Covers: A13, A16, A17, A19
func TestE2EChangesThatHandOutRightsNeedARecentSignIn(t *testing.T) {
	newTestEnv(t)
	root := testutil.AdminAccount(t, "root")
	bob := testutil.CreateAccount(t, "bob")
	stewards := testutil.Group(t, "stewards", "")
	plain := testutil.Group(t, "readers", "")
	wiki, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true, OwnerGroupID: stewards})
	admin := newBrowser(t)
	admin.mustLogin("root")
	ageSessions(t, root.ID)
	adminsID := testutil.GroupID(t, db.AdminGroupKey)

	refused := func(method, path string, body any) {
		t.Helper()
		resp := admin.sendJSON(method, path, body)
		wantStatus(t, resp, http.StatusForbidden)
		if e := decodeMap(t, resp); e["error"] != "reauth_required" {
			t.Errorf("%s %s from an old sign-in: %v", method, path, e)
		}
	}
	refused("PUT", "/api/v1/groups/"+adminsID+"/members/"+bob.ID, nil)
	refused("POST", "/api/v1/groups/"+adminsID+"/members", map[string]any{"login": "bob"})
	refused("PUT", "/api/v1/groups/"+stewards+"/members/"+bob.ID, nil) // it owns an app
	refused("PATCH", "/api/v1/apps/"+wiki.ID, map[string]any{"redirect_uris": []string{"https://elsewhere.example/cb"}})
	refused("PATCH", "/api/v1/apps/"+wiki.ID, map[string]any{"is_first_party": false})
	refused("POST", "/api/v1/apps/"+wiki.ID+"/secret", map[string]any{})
	refused("DELETE", "/api/v1/apps/"+wiki.ID, nil)
	refused("POST", "/api/v1/apps", map[string]any{"name": "new-app", "pretty_name": "New", "redirect_uris": []string{"https://new.example/cb"}})
	refused("PATCH", "/api/v1/groups/"+plain, map[string]any{"owner_group_id": stewards})
	refused("DELETE", "/api/v1/groups/"+plain, nil)
	refused("PATCH", "/api/v1/accounts/"+bob.ID, map[string]any{"username": "root2"})
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE account_id = $1`, bob.ID); n != 0 {
		t.Fatal("a refused change was made anyway")
	}

	// Everyday changes go ahead.
	admin.call("PUT", "/api/v1/groups/"+plain+"/members/"+bob.ID, nil, http.StatusNoContent)
	admin.call("PATCH", "/api/v1/apps/"+wiki.ID, map[string]any{"description": "Docs"}, http.StatusOK)

	admin.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
	admin.call("PUT", "/api/v1/groups/"+adminsID+"/members/"+bob.ID, nil, http.StatusNoContent)
}

// A group that every new account joins cannot own groups or apps, in either order and on every path: with
// open sign-up, every new account would become an owner or an app admin.
//
// Covers: A12, A14, A34
func TestE2EGroupsEveryoneJoinsCannotHoldRights(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	admin := newBrowser(t)
	admin.mustLogin("root")
	everyone := testutil.Group(t, "everyone", "")
	stewards := testutil.Group(t, "stewards", "")
	testutil.Group(t, "docs", stewards)
	appOwners := testutil.Group(t, "app-owners", "")
	wiki, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{OwnerGroupID: appOwners})
	admin.call("PATCH", "/api/v1/groups/"+everyone, map[string]any{"join_by_default": true}, http.StatusOK)

	refused := func(method, path string, body any) {
		t.Helper()
		resp := admin.sendJSON(method, path, body)
		wantStatus(t, resp, http.StatusBadRequest)
		if e := decodeMap(t, resp); e["error"] != "owner_joins_by_default" {
			t.Errorf("%s %s: %v", method, path, e)
		}
	}
	refused("PATCH", "/api/v1/groups/"+stewards, map[string]any{"join_by_default": true})  // owns a group
	refused("PATCH", "/api/v1/groups/"+appOwners, map[string]any{"join_by_default": true}) // owns an app
	refused("POST", "/api/v1/groups", map[string]any{"key": "more", "display_name": "More", "owner_group_id": everyone})
	refused("POST", "/api/v1/groups/"+stewards+"/copy", map[string]any{"key": "copied", "display_name": "Copied", "owner_group_id": everyone})
	refused("PATCH", "/api/v1/groups/"+stewards, map[string]any{"owner_group_id": everyone})
	refused("POST", "/api/v1/apps", map[string]any{"name": "blog", "pretty_name": "Blog",
		"redirect_uris": []string{"https://blog.example/cb"}, "owner_group_id": everyone})
	refused("PATCH", "/api/v1/apps/"+wiki.ID, map[string]any{"owner_group_id": everyone})
}

// An app learns from the machine API who each listed person is (sub, username, display name, groups), and
// more only with their permission: an app that is not first-party the scopes they consented to, a
// first-party app what its scopes allow once they have signed in to it, and an app a Guardian admin gave
// member details everything its scopes allow. It never sees accounts that cannot sign in.
//
// Covers: M2
func TestE2EMachineAPIKeepsToConsent(t *testing.T) {
	testutil.Reset(t)
	staff := testutil.Group(t, "staff", "")
	app, secret := testutil.CreateApp(t, "crm", testutil.AppOptions{GroupIDs: []string{staff}, MachineAPI: true,
		Scopes: []string{"openid", "profile", "email", "groups"}})
	for _, name := range []string{"agreed", "never", "gone"} {
		a := testutil.CreateAccount(t, name)
		setEmail(t, name, name+"@example.com")
		testutil.AddMember(t, staff, a.ID)
	}
	testutil.Exec(t, `INSERT INTO account_consent (account_id, app_id, scopes)
		SELECT id, $1, '{openid,profile,email}' FROM account WHERE username = 'agreed'`, app.ID)
	testutil.Exec(t, `UPDATE account SET status = 'disabled' WHERE username = 'gone'`)

	status, body := machineGet(t, clientToken(t, app, secret), "/groups/staff/members")
	if status != http.StatusOK {
		t.Fatalf("members: %d %s", status, body)
	}
	if !strings.Contains(body, "agreed@example.com") {
		t.Error("the email of someone who consented is missing")
	}
	if strings.Contains(body, "never@example.com") || !strings.Contains(body, `"preferred_username":"never"`) {
		t.Errorf("someone who never consented must show only who they are: %s", body)
	}
	if strings.Contains(body, "gone") {
		t.Error("a disabled account was listed")
	}

	// First-party: the email of those who signed in to it, not of the others.
	testutil.Exec(t, `UPDATE app SET is_first_party = TRUE WHERE id = $1`, app.ID)
	testutil.Exec(t, `INSERT INTO app_user (app_id, account_id) SELECT $1, id FROM account WHERE username = 'never'`, app.ID)
	_, body = machineGet(t, clientToken(t, app, secret), "/groups/staff/members")
	if !strings.Contains(body, "never@example.com") || strings.Contains(body, "agreed@example.com") {
		t.Errorf("a first-party app sees the email of exactly those who signed in to it: %s", body)
	}
	// Member details, given by a Guardian admin with a recent sign-in: everyone's.
	testutil.AdminAccount(t, "root")
	admin := newBrowser(t)
	admin.mustLogin("root")
	ageSessions(t, testutil.AccountID(t, "root"))
	access := map[string]any{"access_rule": "groups", "group_ids": []string{staff}, "member_details": true}
	if m := admin.call("PUT", "/api/v1/apps/"+app.ID+"/access", access, http.StatusForbidden); m["error"] != "reauth_required" {
		t.Errorf("member details from an old sign-in: %v", m)
	}
	admin.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
	admin.call("PUT", "/api/v1/apps/"+app.ID+"/access", access, http.StatusOK)
	_, body = machineGet(t, clientToken(t, app, secret), "/groups/staff/members")
	if !strings.Contains(body, "agreed@example.com") || !strings.Contains(body, "never@example.com") {
		t.Errorf("member details: %s", body)
	}
}
