package e2e

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"guardian/internal/fault"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Fifth review (2026-12-08): what it found, pinned.

// Choosing an owner group hands its members rights, so creating or copying a group with one asks the
// administrator to confirm it's them, as changing a group's owner does.
//
// Covers: A14
func TestE2EAnOwnerGroupAtCreationNeedsAConfirmation(t *testing.T) {
	newTestEnv(t)
	root := testutil.AdminAccount(t, "root")
	mallory := testutil.CreateAccount(t, "mallory")
	admin := newBrowser(t)
	admin.mustLogin("root")
	ageSessions(t, root.ID) // a session left open: signed in long ago
	crew := admin.call("POST", "/api/v1/groups", map[string]any{"key": "crew", "display_name": "Crew"}, http.StatusCreated)["id"].(string)
	admin.call("PUT", members(crew, mallory.ID), nil, http.StatusNoContent) // crew owns nothing yet
	source := admin.call("POST", "/api/v1/groups", map[string]any{"key": "staff", "display_name": "Staff"}, http.StatusCreated)["id"].(string)

	for path, body := range map[string]map[string]any{
		"/api/v1/groups":                     {"key": "payroll", "display_name": "Payroll", "owner_group_id": crew},
		"/api/v1/groups/" + source + "/copy": {"key": "staff-copy", "display_name": "Staff copy", "owner_group_id": crew},
	} {
		if m := admin.call("POST", path, body, http.StatusForbidden); m["error"] != fault.ConfirmFirst.Code {
			t.Errorf("POST %s: %v, want reauth_required", path, m)
		}
	}
	if n := testutil.Count(t, `SELECT count(*) FROM user_group WHERE owner_group_id = $1`, crew); n != 0 {
		t.Fatalf("%d groups got an owner without a confirmation", n)
	}
	admin.call("POST", "/api/v1/me/reauth", map[string]any{"code": testutil.TOTPCode(t, root.ID)}, http.StatusOK)
	g := admin.call("POST", "/api/v1/groups", map[string]any{"key": "payroll", "display_name": "Payroll", "owner_group_id": crew},
		http.StatusCreated)["id"].(string)
	if _, owns, _ := db.OwnsGroup(t.Context(), mallory.ID, g); !owns {
		t.Error("after confirming, the owner group was not set")
	}
}

// When an app gets its members' details, a linked group tells it everyone's email and profile, so only
// Guardian administrators change its links; its app admins may still see them.
//
// Covers: A18
func TestE2EOnlyAdministratorsLinkGroupsToAnAppWithMemberDetails(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	alice := testutil.CreateAccount(t, "alice")
	team := testutil.Group(t, "wiki-team", "")
	staff := testutil.Group(t, "staff", team) // alice owns staff through wiki-team
	testutil.AddMember(t, team, alice.ID)
	wiki, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{AccessRule: "groups", OwnerGroupID: team})
	access := func(ids ...string) map[string]any {
		return map[string]any{"access_rule": "groups", "group_ids": ids}
	}
	b := newBrowser(t)
	b.mustLogin("alice")
	b.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", access(staff), http.StatusOK) // details off: an owned group may be linked
	testutil.Exec(t, `UPDATE app SET machine_api = true, member_details = true WHERE id = $1`, wiki.ID)
	for name, ids := range map[string][]string{"unlink": {}, "link again": {staff, team}} {
		if m := b.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", access(ids...), http.StatusForbidden); m["error"] != fault.MemberDetailsLinks.Code {
			t.Errorf("%s: %v", name, m)
		}
	}
	b.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", map[string]any{"access_rule": "anyone", "group_ids": []string{staff}}, http.StatusOK)

	root := newBrowser(t)
	root.mustLogin("root")
	root.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", access(staff, team), http.StatusOK)
	// The body is checked after the permission check, and still checked.
	for _, body := range []map[string]any{{}, {"access_rule": "everyone"}, {"access_rule": "groups", "group_ids": []string{"nope"}}} {
		if m := root.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", body, http.StatusBadRequest); m["error"] != fault.Invalid.Code {
			t.Errorf("%v: %v", body, m)
		}
	}
}

// Without PKCE, only the nonce binds a code to the browser that asked for it: an app that may go without
// PKCE must send one.
//
// Covers: M10
func TestE2EASignInWithoutPKCENeedsANonce(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "alice")
	lax, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true, NoPKCE: true})
	b := newBrowser(t)
	cb := b.authorizeCallback(authParams{app: lax, state: "s"}.values(), "alice")
	if cb.Query().Get("error") != "invalid_request" || cb.Query().Get("code") != "" {
		t.Errorf("no PKCE and no nonce: %s", cb)
	}
	if cb = b.authorizeCallback(authParams{app: lax, state: "s", nonce: "n"}.values(), "alice"); cb.Query().Get("code") == "" {
		t.Errorf("no PKCE, with a nonce: %s", cb)
	}
}

// A browser can only post a form to a web address, so response_mode=form_post to an app's own scheme is
// refused (in the query) instead of leaving the code in Guardian's own address.
//
// Covers: M8
func TestE2EFormPostNeedsAWebRedirectURI(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "alice")
	phone, _ := testutil.CreateApp(t, "phone", testutil.AppOptions{Public: true, FirstParty: true,
		RedirectURIs: []string{"com.example.phone:/cb"}})
	_, challenge := newPKCE(t)
	b := newBrowser(t)
	cb := b.authorizeCallback(authParams{app: phone, state: "s", challenge: challenge,
		extra: url.Values{"response_mode": {"form_post"}}}.values(), "alice")
	if cb.Scheme != "com.example.phone" || cb.Query().Get("error") != "invalid_request" || cb.Query().Get("code") != "" {
		t.Errorf("form_post to a custom scheme: %s", cb)
	}
}

// A group owner adds members by exact username or email address; misses are limited, so the form cannot
// be used to test which addresses have accounts. Administrators, who see every account anyway, are not.
//
// Covers: O3
func TestE2EOwnersCannotTestAddressesWithoutLimit(t *testing.T) {
	newTestEnv(t)
	owner := testutil.CreateAccount(t, "yunobo")
	testutil.CreateAccount(t, "teba")
	owners := testutil.Group(t, "goron-leads", "")
	team := testutil.Group(t, "goron-team", owners)
	testutil.AddMember(t, owners, owner.ID)
	b := newBrowser(t)
	b.mustLogin("yunobo")
	path := "/api/v1/groups/" + team + "/members"
	for i := 0; i < 20; i++ {
		b.call("POST", path, map[string]any{"login": fmt.Sprintf("someone%d@example.test", i)}, http.StatusNotFound)
	}
	if m := b.call("POST", path, map[string]any{"login": "teba"}, http.StatusTooManyRequests); m["message"] != fault.TooManyLookups.Message {
		t.Errorf("after 20 misses: %v", m)
	}
	if testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1`, team) != 0 {
		t.Error("an account was added while the owner was over the limit")
	}
}

// When the database fails, an app is told it is Guardian's failure (500 server_error, with the reference),
// not that its credentials or token are wrong: many libraries sign people out on invalid_client or
// invalid_token. The failure is logged.
//
// Covers: P9
func TestE2EADatabaseFailureIsNotTheAppsFault(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "notes", testutil.AppOptions{FirstParty: true})
	tokens := newBrowser(t).signIn(app, secret, "alice", "openid")
	testutil.Exec(t, `ALTER TABLE app RENAME TO app_away`)
	t.Cleanup(func() { testutil.Exec(t, `ALTER TABLE IF EXISTS app_away RENAME TO app`) })

	status, body := tokenRequest(t, app, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}})
	if status != http.StatusInternalServerError || body["error"] != "server_error" || str(body["trace_id"]) == "" {
		t.Errorf("/token: %d %v", status, body)
	}
	req, _ := http.NewRequest("GET", pubSrv.URL+"/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokens.Access)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	drain(resp)
	if resp.StatusCode != http.StatusInternalServerError {
		t.Errorf("/userinfo: %d", resp.StatusCode)
	}
	testutil.Exec(t, `ALTER TABLE app_away RENAME TO app`)
	if status, _ := tokenRequest(t, app, secret, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tokens.Refresh}}); status != http.StatusOK {
		t.Errorf("after the database came back: %d", status)
	}
}
