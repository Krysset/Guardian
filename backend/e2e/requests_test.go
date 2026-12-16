package e2e

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"guardian/internal/testutil"
)

// A hidden group is left out of its members' own group list, but its owners still manage it and apps still
// get it.
//
// Covers: A26
func TestE2EHiddenGroups(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	alice := testutil.CreateAccount(t, "alice")
	leads := testutil.Group(t, "leads", "")
	secret := testutil.Group(t, "secret-project", leads)
	testutil.AddMember(t, secret, alice.ID)
	testutil.AddMember(t, leads, alice.ID)
	app, appSecret := testutil.CreateApp(t, "tracker", testutil.AppOptions{FirstParty: true, GroupIDs: []string{secret}})

	root := newBrowser(t)
	root.mustLogin("root")
	if g := root.call("PATCH", "/api/v1/groups/"+secret, map[string]any{"hidden": true}, 200); g["hidden"] != true {
		t.Fatalf("hide: %v", g)
	}

	br := newBrowser(t)
	br.mustLogin("alice")
	mine := br.call("GET", "/api/v1/me/groups", nil, 200)
	for _, g := range mine["member_of"].([]any) {
		if g.(map[string]any)["id"] == secret {
			t.Error("a hidden group is in its member's own list")
		}
	}
	found := false
	for _, g := range mine["manages"].([]any) {
		found = found || g.(map[string]any)["id"] == secret
	}
	if !found {
		t.Error("its owner no longer sees the hidden group")
	}
	tok := newBrowser(t).signIn(app, appSecret, "alice", "openid groups")
	if !contains(groupList(map[string]any(verifyAccessToken(t, app, tok.Access))), "secret-project") {
		t.Error("the app no longer gets the hidden group")
	}
}

// Every new account, made by sign-up or by an administrator, joins the groups marked join_by_default.
//
// Covers: A34
func TestE2EDefaultGroups(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	everyone := testutil.Group(t, "everyone", "")
	testutil.Group(t, "others", "")
	root := newBrowser(t)
	root.mustLogin("root")
	root.call("PATCH", "/api/v1/groups/"+everyone, map[string]any{"join_by_default": true}, 200)

	created := root.call("POST", "/api/v1/accounts", map[string]any{"username": "made", "password": testutil.DefaultPassword}, 201)
	self := signUp(t, "self", "long-enough-pw-1")
	wantStatus(t, self, http.StatusSeeOther)
	drain(self)
	resp := signupForm(newBrowser(t), "byform", "", "")
	drain(resp)
	for _, who := range []string{str(created["id"]), testutil.AccountID(t, "self"), testutil.AccountID(t, "byform")} {
		if n := testutil.Count(t, `SELECT count(*) FROM group_member m JOIN user_group g ON g.id = m.group_id
			WHERE m.account_id = $1 AND g.key IN ('everyone', 'others')`, who); n != 1 {
			t.Errorf("account %s is in %d of the groups, want only the default one", who, n)
		}
	}
	// Existing accounts are not added afterwards.
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1 AND account_id = $2`, everyone, testutil.AccountID(t, "root")); n != 0 {
		t.Error("an existing account joined a default group")
	}
}

// People ask for access to an app, never for a group: the owners of its linked groups (Guardian admins for a
// linked group without owners, or when nobody else would be) are told and decide, picking one of the linked
// groups they own; Guardian admins may decide any request; the app's admins as such neither hear of nor see
// requests. An approval adds that membership; the requester is told and can withdraw while it is open. The
// no-access page offers "Ask for access".
//
// Covers: A33
func TestE2EAskingForAccessToAnApp(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	setEmail(t, "root", "root@hyrule.example")
	alice := testutil.CreateAccount(t, "alice")
	setEmail(t, "alice", "alice@hyrule.example")
	owner := testutil.CreateAccount(t, "owner")
	setEmail(t, "owner", "owner@hyrule.example")
	appAdmin := testutil.CreateAccount(t, "appadmin")
	setEmail(t, "appadmin", "appadmin@hyrule.example")
	testutil.CreateAccount(t, "carol")
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	wikiAdmins := testutil.Group(t, "wiki-admins", "")
	testutil.AddMember(t, wikiAdmins, appAdmin.ID)
	writers := testutil.Group(t, "wiki-writers", stewards)
	readers := testutil.Group(t, "wiki-readers", "") // no owners: Guardian admins add to it
	wiki, _ := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true, AccessRule: "groups",
		GroupIDs: []string{writers, readers}, OwnerGroupID: wikiAdmins})
	testutil.CreateApp(t, "forum", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{writers}})
	closed, _ := testutil.CreateApp(t, "closed", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{writers}})
	testutil.CreateApp(t, "open", testutil.AppOptions{AccessRule: "anyone"})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE name IN ('wiki', 'open')`)

	// Only apps that are requestable, open to their groups only, and not usable already can be asked for.
	br := newBrowser(t)
	br.mustLogin("alice")
	listing := br.call("GET", "/api/v1/me/access-requests", nil, 200)
	if r := listing["requestable"].([]any); len(r) != 1 || r[0].(map[string]any)["display_name"] != "App wiki" {
		t.Fatalf("requestable apps = %v", listing["requestable"])
	}
	br.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": closed.ID}, 400)
	br.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID, "group_id": writers}, 400) // no group to name
	q := br.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID, "message": "I write docs"}, 201)
	br.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 409)

	// Everyone who decides is told: the group's owner, and an administrator for the group without owners. The
	// email leads to the requests page. The app's admin is not told.
	for _, to := range []string{"owner", "root"} {
		if m, ok := mailbox.WaitFor(to+"@hyrule.example", "alice asks for access to App wiki"); !ok ||
			!strings.Contains(m.Text, "I write docs") || !strings.Contains(m.Text, "/account/requests") {
			t.Errorf("%s's email: %v %s", to, ok, m.Text)
		}
	}

	// Someone who does not decide sees nothing and cannot decide.
	cb := newBrowser(t)
	cb.mustLogin("carol")
	if open := items(t, cb.call("GET", "/api/v1/access-requests", nil, 200)); len(open) != 0 {
		t.Errorf("carol sees requests: %v", open)
	}
	path := "/api/v1/access-requests/" + str(q["id"])
	cb.call("POST", path, map[string]any{"approve": false}, 404)

	// The owner may add to the group they own, and sees what else it gives; not to the other one.
	ob := newBrowser(t)
	ob.mustLogin("owner")
	if home := ob.call("GET", "/api/v1/me/home", nil, 200); home["requests_to_decide"] != float64(1) {
		t.Errorf("the owner's Home: %v", home["requests_to_decide"])
	}
	open := items(t, ob.call("GET", "/api/v1/access-requests", nil, 200))
	if len(open) != 1 || open[0]["username"] != "alice" || open[0]["app_name"] != "App wiki" || open[0]["message"] != "I write docs" {
		t.Fatalf("the owner's open requests: %v", open)
	}
	groups := open[0]["groups"].([]any)
	if len(groups) != 1 || groups[0].(map[string]any)["id"] != writers ||
		fmt.Sprint(groups[0].(map[string]any)["other_apps"]) != "[App closed App forum]" {
		t.Errorf("the owner's groups to choose from: %v", groups)
	}
	ob.call("POST", path, map[string]any{"approve": true}, 400)
	ob.call("POST", path, map[string]any{"approve": true, "group_id": readers}, 400)
	ob.call("POST", path, map[string]any{"approve": false, "group_id": writers}, 400)

	// The app's admin owns none of the linked groups: they see nothing and can decide nothing.
	if _, ok := mailbox.WaitFor("appadmin@hyrule.example", "asks for access"); ok {
		t.Error("the app's admin was told")
	}
	ab := newBrowser(t)
	ab.mustLogin("appadmin")
	if open := items(t, ab.call("GET", "/api/v1/access-requests", nil, 200)); len(open) != 0 {
		t.Errorf("the app admin's open requests: %v", open)
	}
	ab.call("POST", path, map[string]any{"approve": true, "group_id": writers}, 404)
	ab.call("POST", path, map[string]any{"approve": false}, 404)

	// The owner approves, with an end date; the first decision counts.
	until := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	decided := ob.call("POST", path, map[string]any{"approve": true, "group_id": writers, "expires_at": until}, 200)
	if decided["decision"] != "approved" || decided["group_name"] != "Group wiki-writers" {
		t.Errorf("decided: %v", decided)
	}
	root0 := newBrowser(t)
	root0.mustLogin("root")
	root0.call("POST", path, map[string]any{"approve": false}, 409)
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1 AND account_id = $2 AND expires_at IS NOT NULL`, writers, alice.ID); n != 1 {
		t.Error("the approval did not add the membership with its end date")
	}
	if m, ok := mailbox.WaitFor("alice@hyrule.example", "You can now use App wiki"); !ok || !strings.Contains(m.Text, "/account/requests") {
		t.Errorf("the requester's email: %v %s", ok, m.Text)
	}
	listing = br.call("GET", "/api/v1/me/access-requests", nil, 200)
	if len(listing["requestable"].([]any)) != 0 || listing["requests"].([]any)[0].(map[string]any)["group_name"] != "Group wiki-writers" {
		t.Errorf("after the approval: %v", listing)
	}

	// An administrator may add to every linked group; denied, and withdrawing works.
	bob := testutil.CreateAccount(t, "bob")
	setEmail(t, "bob", "bob@hyrule.example")
	bb := newBrowser(t)
	bb.mustLogin("bob")
	q2 := bb.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 201)
	root := newBrowser(t)
	root.mustLogin("root")
	open = items(t, root.call("GET", "/api/v1/access-requests", nil, 200))
	if len(open) != 1 || len(open[0]["groups"].([]any)) != 2 {
		t.Fatalf("the administrator's open requests: %v", open)
	}
	root.call("POST", "/api/v1/access-requests/"+str(q2["id"]), map[string]any{"approve": false}, 200)
	if _, ok := mailbox.WaitFor("bob@hyrule.example", "was denied"); !ok {
		t.Error("no denial email")
	}
	q3 := bb.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 201)
	bb.call("DELETE", "/api/v1/me/access-requests/"+str(q3["id"]), nil, 204)
	bb.call("DELETE", "/api/v1/me/access-requests/"+str(q3["id"]), nil, 404)

	// Closing the app to requests withdraws its open ones.
	q4 := bb.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 201)
	root.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", map[string]any{"access_rule": "groups", "group_ids": []string{writers, readers}, "requestable": false}, 200)
	if n := testutil.Count(t, `SELECT count(*) FROM access_request WHERE id = $1 AND decision = 'withdrawn'`, q4["id"]); n != 1 {
		t.Error("closing the app left its request open")
	}
	bb.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": wiki.ID}, 400)
	// Its admins open it again (it is their app).
	ab.call("PUT", "/api/v1/apps/"+wiki.ID+"/access", map[string]any{"access_rule": "groups", "group_ids": []string{writers, readers}, "requestable": true}, 200)

	// The no-access page offers "Ask for access", and asking from it works.
	_, challenge := newPKCE(t)
	authorize := "/authorize?" + authParams{app: wiki, scope: "openid", state: "s", challenge: challenge}.values().Encode()
	page := readBody(t, bb.get(authorize))
	if !strings.Contains(page, "Ask for access") {
		t.Fatalf("the no-access page offers nothing: %.600s", page)
	}
	resp := bb.postForm("/request-access", url.Values{"csrf": {bb.csrf()}, "app": {wiki.ID}, "message": {"please"}, "return_to": {authorize}})
	wantStatus(t, resp, http.StatusSeeOther)
	drain(resp)
	next := readBody(t, bb.get(resp.Header.Get("Location")))
	if !strings.Contains(next, "Your request was sent") || !strings.Contains(next, "You have asked for access") || strings.Contains(next, `name="message"`) {
		t.Errorf("after asking from the no-access page: %.800s", next)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM access_request WHERE account_id = $1 AND app_id = $2 AND decision IS NULL`, bob.ID, wiki.ID); n != 1 {
		t.Error("the request from the no-access page was not recorded")
	}

	// An app nobody else decides (no linked groups): Guardian admins are told, and may only deny.
	lonely, _ := testutil.CreateApp(t, "lonely", testutil.AppOptions{AccessRule: "groups"})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE id = $1`, lonely.ID)
	q5 := bb.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": lonely.ID}, 201)
	if _, ok := mailbox.WaitFor("root@hyrule.example", "bob asks for access to App lonely"); !ok {
		t.Error("nobody was told about a request for an app without admins or groups")
	}
	root.call("POST", "/api/v1/access-requests/"+str(q5["id"]), map[string]any{"approve": true, "group_id": writers}, 400)
	root.call("POST", "/api/v1/access-requests/"+str(q5["id"]), map[string]any{"approve": false}, 200)
}
