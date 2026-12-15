package e2e

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/api"
	"guardian/internal/auth"
	"guardian/internal/httpx"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// call sends a JSON request as this browser, checks the status and returns the answer when it is a JSON
// object (nil otherwise, for example for a list).
func (b *browser) call(method, path string, body any, want int) map[string]any {
	b.t.Helper()
	resp := b.sendJSON(method, path, body)
	raw := readBody(b.t, resp)
	if resp.StatusCode != want {
		b.t.Fatalf("%s %s: status %d, want %d (%.300s)", method, path, resp.StatusCode, want, raw)
	}
	var m map[string]any
	json.Unmarshal([]byte(raw), &m)
	return m
}

func members(group, account string) string { return "/api/v1/groups/" + group + "/members/" + account }

// Group changes made through the API reach the app at its next refresh. The app's refresh token stays
// the same; what it returns is decided at refresh time.
//
// Covers: M1
func TestE2EGroupChangesReachTheAppAtItsNextRefresh(t *testing.T) {
	testutil.Reset(t)
	svc, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	testutil.AdminAccount(t, "root")
	user := testutil.CreateAccount(t, "dave")

	admin := newBrowser(t)
	admin.mustLogin("root")
	ub := newBrowser(t)
	tok := ub.signIn(svc, secret, "dave", "openid groups")
	groups := func() []string {
		fresh := refreshed(t, svc, secret, tok.Refresh)
		inAccess := groupList(verifyAccessToken(t, svc, fresh.Access))
		inID := groupList(parseJWT(t, fresh.ID).Claims.(jwt.MapClaims))
		if fmt.Sprint(inAccess) != fmt.Sprint(inID) {
			t.Fatalf("access token says %v, ID token says %v", inAccess, inID)
		}
		return inAccess
	}
	if len(groups()) != 0 {
		t.Fatalf("a new user must be in no group: %v", groups())
	}

	// create two groups and link only one of them to the app
	approvers := str(admin.call("POST", "/api/v1/groups", map[string]any{"key": "approvers", "display_name": "Approvers"}, 201)["id"])
	hr := str(admin.call("POST", "/api/v1/groups", map[string]any{"key": "hr-sensitive", "display_name": "HR"}, 201)["id"])
	admin.call("PUT", members(approvers, user.ID), nil, 204)
	admin.call("PUT", members(hr, user.ID), nil, 204)
	if got := groups(); len(got) != 0 {
		t.Fatalf("groups that are not linked to the app must not be shown to it: %v", got)
	}
	linked := admin.call("PUT", "/api/v1/apps/"+svc.ID+"/access", map[string]any{"access_rule": "anyone", "group_ids": []string{approvers}}, 200)
	if linked["access_rule"] != "anyone" || fmt.Sprint(linked["group_ids"]) != "["+approvers+"]" {
		t.Errorf("app after linking: rule %v, groups %v", linked["access_rule"], linked["group_ids"])
	}
	if got := groups(); len(got) != 1 || got[0] != "approvers" {
		t.Fatalf("after linking the group: %v, want [approvers] and never hr-sensitive", got)
	}

	// userinfo always answers with the groups as they are now
	if _, info := userinfoStatus(t, tok.Access); fmt.Sprint(groupList(info)) != "[approvers]" {
		t.Errorf("userinfo groups = %v", info["groups"])
	}

	// removing the member reaches the next refresh, and userinfo at once
	admin.call("DELETE", members(approvers, user.ID), nil, 204)
	if len(groups()) != 0 {
		t.Fatalf("after removing the member the next refresh must not carry the group: %v", groups())
	}
	if _, info := userinfoStatus(t, tok.Access); len(groupList(info)) != 0 {
		t.Errorf("userinfo still shows %v after the removal", info["groups"])
	}

	// memberships can expire; an expiry in the past is refused
	admin.call("PUT", members(approvers, user.ID), map[string]any{"expires_at": "2000-01-01T00:00:00Z"}, 400)
	if len(groups()) != 0 {
		t.Error("a refused membership took effect")
	}
	admin.call("PUT", members(approvers, user.ID), map[string]any{"expires_at": "2999-01-01T00:00:00Z"}, 204)
	if got := groups(); len(got) != 1 {
		t.Fatalf("a membership that expires in the future must count: %v", got)
	}
	listed := admin.get("/api/v1/groups/" + approvers + "/members")
	if body := readBody(t, listed); !strings.Contains(body, `"username":"dave"`) || !strings.Contains(body, `"expires_at":"2999-01-01T00:00:00Z"`) {
		t.Errorf("member listing: %.300s", body)
	}

	// renaming keeps the key, which is what the app sees
	admin.call("PATCH", "/api/v1/groups/"+approvers, map[string]any{"display_name": "Invoice approvers"}, 200)
	admin.call("PATCH", "/api/v1/groups/"+approvers, map[string]any{"key": "renamed"}, 400)
	if got := groups(); len(got) != 1 || got[0] != "approvers" {
		t.Fatalf("after renaming, the app must still see the same key: %v", got)
	}

	// unknown accounts and unknown groups
	admin.call("PUT", members(approvers, "00000000-0000-0000-0000-000000000000"), nil, 404)
	admin.call("PUT", members("00000000-0000-0000-0000-000000000000", user.ID), nil, 404)
	admin.call("POST", "/api/v1/groups", map[string]any{"key": "approvers", "display_name": "Again"}, 409)
	admin.call("PUT", "/api/v1/apps/"+svc.ID+"/access", map[string]any{"access_rule": "groups", "group_ids": []string{"00000000-0000-0000-0000-000000000000"}}, 400)

	// deleting the group removes it from its members
	admin.call("DELETE", "/api/v1/groups/"+approvers, nil, 204)
	if len(groups()) != 0 {
		t.Error("a deleted group is still reported")
	}

	// every change was audited
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type IN
		('group.created','group.updated','group.deleted','group.member_added','group.member_removed','app.access_changed')`); n != 9 {
		t.Errorf("%d audit entries for the group changes, want 9", n)
	}
}

// Covers: A11, A12, A13
func TestE2EGroupAndAppAPIsAreForAdministrators(t *testing.T) {
	testutil.Reset(t)
	plainAcct := testutil.CreateAccount(t, "plain")
	testutil.AdminAccount(t, "root")
	adminGroup := testutil.GroupID(t, db.AdminGroupKey)
	team := testutil.Group(t, "team", "")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})

	anon := newBrowser(t)
	plain := newBrowser(t)
	plain.mustLogin("plain")
	admin := newBrowser(t)
	admin.mustLogin("root")

	type req struct {
		method, path string
		body         any
	}
	adminOnly := []req{
		{"POST", "/api/v1/groups", map[string]any{"key": "new-group", "display_name": "New"}},
		{"GET", "/api/v1/groups/" + team, nil},
		{"PATCH", "/api/v1/groups/" + team, map[string]any{"description": "changed"}},
		{"GET", "/api/v1/groups/" + team + "/members", nil},
		{"PUT", members(team, plainAcct.ID), nil},
		{"PUT", members(adminGroup, plainAcct.ID), nil}, // nobody may make themselves an administrator
		{"DELETE", members(team, plainAcct.ID), nil},
		{"DELETE", "/api/v1/groups/" + team, nil},
		{"GET", "/api/v1/apps/" + app.ID, nil},
		{"POST", "/api/v1/apps", map[string]any{"name": "x1", "pretty_name": "x", "redirect_uris": []string{"https://x1.test/cb"}}},
		{"PATCH", "/api/v1/apps/" + app.ID, map[string]any{"pretty_name": "Mine"}},
		{"PUT", "/api/v1/apps/" + app.ID + "/access", map[string]any{"access_rule": "anyone", "group_ids": []string{}}},
		{"POST", "/api/v1/apps/" + app.ID + "/secret", nil},
		{"DELETE", "/api/v1/apps/" + app.ID, nil},
		{"GET", "/api/v1/accounts", nil},
		{"POST", "/api/v1/accounts", map[string]any{"username": "made-by-plain", "password": testutil.DefaultPassword}},
		{"GET", "/api/v1/accounts/" + plainAcct.ID, nil},
		{"PATCH", "/api/v1/accounts/" + plainAcct.ID, map[string]any{"email": "plain@example.com"}}, // would be "verified"
		{"PUT", "/api/v1/accounts/" + plainAcct.ID + "/password", map[string]any{"new_password": testutil.DefaultPassword}},
		{"DELETE", "/api/v1/accounts/" + plainAcct.ID, nil},
		{"GET", "/api/v1/audit", nil},
	}
	for _, r := range adminOnly {
		anon.call(r.method, r.path, r.body, http.StatusUnauthorized)
		plain.call(r.method, r.path, r.body, http.StatusForbidden)
	}
	if ok, _ := db.IsAdmin(t.Context(), plainAcct.ID); ok {
		t.Fatal("an ordinary account made itself an administrator")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM user_group WHERE key = 'new-group'`); n != 0 {
		t.Error("an ordinary account created a group")
	}

	// the app listing answers everyone who is signed in, with the apps they are an admin of: none here
	if apps := items(t, plain.call("GET", "/api/v1/apps", nil, http.StatusOK)); len(apps) != 0 {
		t.Errorf("an ordinary account lists apps: %v", apps)
	}

	// the group listing answers everyone who is signed in, but only with what they may manage
	anon.call("GET", "/api/v1/groups", nil, http.StatusUnauthorized)
	if body := readBody(t, plain.get("/api/v1/groups")); strings.TrimSpace(body) != `{"items":[]}` {
		t.Errorf("an account that owns no group must get an empty list, got %.200s", body)
	}
	if body := readBody(t, admin.get("/api/v1/groups")); !strings.Contains(body, `"key":"guardian-admins"`) || !strings.Contains(body, `"key":"team"`) {
		t.Errorf("the administrator's listing lacks groups: %.300s", body)
	}

	// the built-in group cannot be deleted or edited, even by an administrator
	admin.call("DELETE", "/api/v1/groups/"+adminGroup, nil, http.StatusForbidden)
	admin.call("PATCH", "/api/v1/groups/"+adminGroup, map[string]any{"display_name": "Renamed"}, http.StatusForbidden)
	admin.call("PATCH", "/api/v1/groups/"+adminGroup, map[string]any{"owner_group_id": team}, http.StatusForbidden)

	// becoming an administrator opens the API once the account signs in with two-factor (administrators
	// must use it): the old session is refused with mfa_required, a new one works
	admin.call("PUT", members(adminGroup, plainAcct.ID), nil, 204)
	if m := plain.call("GET", "/api/v1/apps", nil, http.StatusForbidden); m["error"] != "mfa_required" {
		t.Errorf("a new administrator's session without two-factor: %v", m)
	}
	plain.mustLogin("plain")
	plain.call("GET", "/api/v1/apps", nil, 200)
	plain.call("POST", "/api/v1/groups", map[string]any{"key": "new-group", "display_name": "New"}, 201)
	// ...and losing it closes it again
	admin.call("DELETE", members(adminGroup, plainAcct.ID), nil, 204)
	plain.call("GET", "/api/v1/accounts", nil, http.StatusForbidden)
	if apps := items(t, plain.call("GET", "/api/v1/apps", nil, 200)); len(apps) != 0 {
		t.Errorf("a former administrator still lists apps: %v", apps)
	}
}

// Covers: O2, O3
func TestE2EGroupOwnersManageOnlyTheMembersOfTheirGroups(t *testing.T) {
	testutil.Reset(t)
	testutil.AdminAccount(t, "root")
	leads := testutil.Group(t, "billing-leads", "")
	users := testutil.Group(t, "billing-users", leads)
	other := testutil.Group(t, "other", "")
	adminGroup := testutil.GroupID(t, db.AdminGroupKey)
	leadAcct := testutil.CreateAccount(t, "lead")
	newcomer := testutil.CreateAccount(t, "newcomer")
	testutil.AddMember(t, leads, leadAcct.ID)

	lead := newBrowser(t)
	lead.mustLogin("lead")

	// the owner sees exactly the group it owns
	body := readBody(t, lead.get("/api/v1/groups"))
	if !strings.Contains(body, `"key":"billing-users"`) || strings.Contains(body, `"key":"other"`) ||
		strings.Contains(body, `"key":"billing-leads"`) || strings.Contains(body, `"key":"guardian-admins"`) {
		t.Errorf("an owner must see only the groups it owns, got %.400s", body)
	}
	lead.call("GET", "/api/v1/groups/"+users, nil, 200)

	// it can add and remove members there
	lead.call("PUT", members(users, newcomer.ID), nil, 204)
	if ok, _ := db.AccountInGroup(t.Context(), newcomer.ID, "billing-users"); !ok {
		t.Fatal("the owner could not add a member")
	}
	if body := readBody(t, lead.get("/api/v1/groups/"+users+"/members")); !strings.Contains(body, `"username":"newcomer"`) {
		t.Errorf("member listing for the owner: %.200s", body)
	}
	lead.call("DELETE", members(users, newcomer.ID), nil, 204)
	if ok, _ := db.AccountInGroup(t.Context(), newcomer.ID, "billing-users"); ok {
		t.Fatal("the owner could not remove a member")
	}

	// and nothing else: not its own owner group, not other groups, not the administrators, no group settings
	for _, group := range []string{leads, other, adminGroup} {
		lead.call("GET", "/api/v1/groups/"+group, nil, http.StatusForbidden)
		lead.call("GET", "/api/v1/groups/"+group+"/members", nil, http.StatusForbidden)
		lead.call("PUT", members(group, newcomer.ID), nil, http.StatusForbidden)
		lead.call("DELETE", members(group, leadAcct.ID), nil, http.StatusForbidden)
	}
	lead.call("PATCH", "/api/v1/groups/"+users, map[string]any{"display_name": "Mine now"}, http.StatusForbidden)
	lead.call("PATCH", "/api/v1/groups/"+users, map[string]any{"owner_group_id": ""}, http.StatusForbidden)
	lead.call("DELETE", "/api/v1/groups/"+users, nil, http.StatusForbidden)
	lead.call("POST", "/api/v1/groups", map[string]any{"key": "more", "display_name": "More"}, http.StatusForbidden)
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE account_id = $1`, newcomer.ID); n != 0 {
		t.Errorf("the owner changed %d memberships outside its group", n)
	}

	// the audit log records that the changes were made as an owner, and through which group
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type IN ('group.member_added','group.member_removed')
		AND metadata->>'via' = 'owner:billing-leads' AND actor_account_id = $1`, leadAcct.ID); n != 2 {
		t.Errorf("%d audit entries marked as made by the owner, want 2", n)
	}

	// ownership ends with membership of the owner group, at once and on the same session
	if err := db.RemoveGroupMember(t.Context(), leads, leadAcct.ID); err != nil {
		t.Fatal(err)
	}
	lead.call("PUT", members(users, newcomer.ID), nil, http.StatusForbidden)
}

// Covers: A23, A5
func TestE2ETheLastAdministratorIsProtected(t *testing.T) {
	testutil.Reset(t)
	root := testutil.AdminAccount(t, "root")
	seeded, _, _ := db.GetAccountByUsername(t.Context(), "admin")
	adminGroup := testutil.GroupID(t, db.AdminGroupKey)
	admin := newBrowser(t)
	admin.mustLogin("root")

	// two administrators: one can go
	admin.call("DELETE", members(adminGroup, seeded.ID), nil, 204)

	// now root is the last one, and cannot remove, expire or delete itself
	admin.call("DELETE", members(adminGroup, root.ID), nil, http.StatusConflict)
	admin.call("PUT", members(adminGroup, root.ID), map[string]any{"expires_at": "2999-01-01T00:00:00Z"}, http.StatusConflict)
	admin.call("DELETE", "/api/v1/accounts/"+root.ID, nil, http.StatusConflict)
	admin.call("PATCH", "/api/v1/accounts/"+root.ID, map[string]any{"status": "disabled"}, http.StatusConflict)
	if ok, _ := db.IsAdmin(t.Context(), root.ID); !ok {
		t.Fatal("the last administrator lost its rights")
	}
	admin.call("GET", "/api/v1/groups", nil, 200) // and can still work

	// with a second administrator, the first can leave
	second := testutil.CreateAccount(t, "second")
	admin.call("PUT", members(adminGroup, second.ID), nil, 204)
	admin.call("DELETE", members(adminGroup, root.ID), nil, 204)
	admin.call("GET", "/api/v1/groups/"+adminGroup, nil, http.StatusForbidden)
}

// Covers: U2, A18
func TestE2EAppAccessRuleDecidesWhoMaySignIn(t *testing.T) {
	testutil.Reset(t)
	team := testutil.Group(t, "team", "")
	app, secret := testutil.CreateApp(t, "intranet", testutil.AppOptions{FirstParty: true, AccessRule: "groups", GroupIDs: []string{team}})
	member := testutil.CreateAccount(t, "member")
	outsider := testutil.CreateAccount(t, "outsider")
	testutil.AddMember(t, team, member.ID)

	// a member of the linked group signs in as usual
	mb := newBrowser(t)
	mb.signIn(app, secret, "member", "openid")

	// anyone else is stopped by Guardian with an explanation, and the app never gets a code
	ob := newBrowser(t)
	ob.mustLogin("outsider")
	_, challenge := newPKCE(t)
	params := authParams{app: app, scope: "openid", state: "st-1", challenge: challenge}.values()
	resp := ob.get("/authorize?" + params.Encode())
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" {
		t.Fatalf("an account outside the linked groups: status %d, location %q; want 403 and no redirect", resp.StatusCode, resp.Header.Get("Location"))
	}
	if body := readBody(t, resp); !strings.Contains(body, "have access to App intranet") {
		t.Errorf("the refusal must say what happened, got %.300s", body)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM authorization_code WHERE account_id = $1`, outsider.ID); n != 0 {
		t.Errorf("%d authorization codes were issued to an account without access", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'authorize.denied' AND actor_account_id = $1`, outsider.ID); n != 1 {
		t.Errorf("%d audit entries for the refusal, want 1", n)
	}

	// an app that asked not to show any page gets a standard error back instead
	params.Set("prompt", "none")
	silent := ob.get("/authorize?" + params.Encode())
	loc, _ := url.Parse(silent.Header.Get("Location"))
	drain(silent)
	if silent.StatusCode != http.StatusFound || loc.Query().Get("error") != "access_denied" || loc.Query().Get("code") != "" {
		t.Errorf("prompt=none without access: status %d, redirect %q", silent.StatusCode, silent.Header.Get("Location"))
	}
	params.Del("prompt")

	// joining the group opens the door at once, on the same session
	testutil.AddMember(t, team, outsider.ID)
	cb := ob.authorizeCallback(params, "outsider")
	if cb.Query().Get("code") == "" {
		t.Fatalf("after joining the linked group sign-in must work, got %s", cb)
	}
	// leaving closes it again
	if err := db.RemoveGroupMember(t.Context(), team, outsider.ID); err != nil {
		t.Fatal(err)
	}
	again := ob.get("/authorize?" + params.Encode())
	drain(again)
	if again.StatusCode != http.StatusForbidden {
		t.Errorf("after leaving the group: status %d, want 403", again.StatusCode)
	}

	// with the "anyone" rule every account may sign in
	if err := db.SetAppAccess(t.Context(), app.ID, "anyone", []string{team}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if cb := ob.authorizeCallback(params, "outsider"); cb.Query().Get("code") == "" {
		t.Errorf("with the anyone rule sign-in must work, got %s", cb)
	}
}

// Covers: M1
func TestE2EEachAppSeesOnlyItsOwnGroupsAndNoProfileInAccessTokens(t *testing.T) {
	testutil.Reset(t)
	user := testutil.CreateAccount(t, "alice")
	testutil.SetProfile(t, user.ID, "Alice A", "alice@example.com")
	a, secA := testutil.CreateApp(t, "appa", testutil.AppOptions{FirstParty: true})
	bApp, secB := testutil.CreateApp(t, "appb", testutil.AppOptions{FirstParty: true})
	ga := testutil.Group(t, "a-group", "")
	gb := testutil.Group(t, "b-group", "")
	unlinked := testutil.Group(t, "hr-sensitive", "")
	if err := db.SetAppAccess(t.Context(), a.ID, "anyone", []string{ga}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := db.SetAppAccess(t.Context(), bApp.ID, "anyone", []string{gb}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{ga, gb, unlinked} {
		testutil.AddMember(t, g, user.ID)
	}
	br := newBrowser(t)
	tokA := br.signIn(a, secA, "alice", "openid profile email groups")
	tokB := br.signIn(bApp, secB, "alice", "openid groups")

	claimsA := verifyAccessToken(t, a, tokA.Access)
	if got := groupList(claimsA); fmt.Sprint(got) != "[a-group]" {
		t.Errorf("app A's access token carries %v, want [a-group]", got)
	}
	if got := groupList(verifyAccessToken(t, bApp, tokB.Access)); fmt.Sprint(got) != "[b-group]" {
		t.Errorf("app B's access token carries %v, want [b-group]", got)
	}
	// an access token is lean: who, for which app, which scopes and groups; no profile data
	for _, k := range []string{"sub", "aud", "client_id", "scope", "sid", "amr", "jti", "iat", "exp"} {
		if claimsA[k] == nil {
			t.Errorf("access token lacks %q: %v", k, claimsA)
		}
	}
	for _, leaked := range []string{"email", "name", "preferred_username", "email_verified"} {
		if _, ok := claimsA[leaked]; ok {
			t.Errorf("access token carries profile data %q", leaked)
		}
	}
	// the ID token carries the profile data instead
	idA := parseJWT(t, tokA.ID).Claims.(jwt.MapClaims)
	if idA["email"] != "alice@example.com" || idA["name"] != "Alice A" || fmt.Sprint(groupList(idA)) != "[a-group]" {
		t.Errorf("ID token claims = %v", idA)
	}
	// an access token for one app is not valid for another
	if _, err := jwt.Parse(tokA.Access, testKeys.Keyfunc, jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithAudience(bApp.ClientID)); err == nil {
		t.Error("app A's access token passes app B's audience check")
	}
	// without the groups scope there is no groups claim at all
	plain := br.signIn(a, secA, "alice", "openid")
	if _, ok := verifyAccessToken(t, a, plain.Access)["groups"]; ok {
		t.Error("a token without the groups scope carries groups")
	}
	if _, ok := parseJWT(t, plain.ID).Claims.(jwt.MapClaims)["groups"]; ok {
		t.Error("an ID token without the groups scope carries groups")
	}

	// client authentication at /token
	status, body := tokenRequest(t, a, "wrong", url.Values{"grant_type": {"authorization_code"}, "code": {"x"}})
	if status != http.StatusUnauthorized || body["error"] != "invalid_client" {
		t.Errorf("/token with a wrong secret: %d %v", status, body)
	}
	if status, _ := refreshRequest(t, a, secB, tokA.Refresh); status != http.StatusUnauthorized {
		t.Errorf("another app's secret: %d", status)
	}

	// the internal endpoints are not on the public listener, nor introspection (an app's own, M9) on the
	// internal one
	for _, path := range []string{"/metrics", "/healthz", "/readyz"} {
		r := br.get(path)
		if r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("public listener answers %s with %d", path, r.StatusCode)
		}
		drain(r)
	}
	if resp, err := http.Post(intSrv.URL+"/introspect", "application/x-www-form-urlencoded", strings.NewReader("token="+tokA.Access)); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Error("POST /introspect on the internal listener must be 404")
	} else {
		drain(resp)
	}
}

// Covers: A20
func TestE2EDisablingAnAppStopsItsRefreshesAndLogins(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	a, secA := testutil.CreateApp(t, "appa", testutil.AppOptions{FirstParty: true})
	b2, secB := testutil.CreateApp(t, "appb", testutil.AppOptions{FirstParty: true})
	br := newBrowser(t)
	tokA := br.signIn(a, secA, "alice", "openid")
	tokB := br.signIn(b2, secB, "alice", "openid")

	testutil.Exec(t, `UPDATE app SET enabled = FALSE WHERE id = $1`, a.ID)
	if status, _ := refreshRequest(t, a, secA, tokA.Refresh); status != http.StatusUnauthorized {
		t.Errorf("a disabled app refreshed tokens: %d", status)
	}
	if status, _ := userinfoStatus(t, tokA.Access); status != http.StatusUnauthorized {
		t.Errorf("userinfo for a disabled app's token = %d", status)
	}
	// other apps are unaffected
	refreshed(t, b2, secB, tokB.Refresh)
	if status, _ := userinfoStatus(t, tokB.Access); status != 200 {
		t.Errorf("userinfo for another app's token = %d", status)
	}
	resp := br.get("/authorize?" + authParams{app: a, state: "s", challenge: strings.Repeat("a", 43)}.values().Encode())
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("authorize for a disabled app = %d", resp.StatusCode)
	}
	drain(resp)
}

func TestE2ELeavingAGroupEndsAccessAndNotifiesTheApp(t *testing.T) {
	testutil.Reset(t)
	testutil.AdminAccount(t, "root")
	user := testutil.CreateAccount(t, "erin")
	team := testutil.Group(t, "team", "")
	endpoint, logouts := startReceiver(t)
	app, secret := testutil.CreateApp(t, "intranet", testutil.AppOptions{FirstParty: true, AccessRule: "groups",
		GroupIDs: []string{team}, BackchannelURI: endpoint})
	testutil.AddMember(t, team, user.ID)

	ub := newBrowser(t)
	tok := ub.signIn(app, secret, "erin", "openid groups")
	refreshed(t, app, secret, tok.Refresh)

	admin := newBrowser(t)
	admin.mustLogin("root")
	admin.call("DELETE", members(team, user.ID), nil, 204)

	// the app is told at once, for the user's session
	lt := parseJWT(t, waitToken(t, logouts), jwt.WithIssuer(testIssuer), jwt.WithAudience(app.ClientID))
	claims := lt.Claims.(jwt.MapClaims)
	if lt.Header["typ"] != "logout+jwt" || claims["sub"] != user.ID || claims["sid"] != verifyAccessToken(t, app, tok.Access)["sid"] {
		t.Errorf("logout token: typ %v, claims %v", lt.Header["typ"], claims)
	}
	// and an app that missed it finds out at its next refresh: the access rule is applied again
	refreshRefused(t, app, secret, tok.Refresh)
	// the user is still signed in to Guardian itself
	me := ub.get("/api/v1/me")
	wantStatus(t, me, 200)
	drain(me)
}

// Covers: V3
func TestE2ESignUpIsOpenButRateLimited(t *testing.T) {
	testutil.Reset(t)
	testutil.AdminAccount(t, "root")
	admin := newBrowser(t)
	admin.mustLogin("root")
	register := func(name string) *http.Response {
		return signUp(t, name, testutil.DefaultPassword)
	}

	for i := 1; i <= 10; i++ {
		resp := register(fmt.Sprintf("user%02d", i))
		wantStatus(t, resp, http.StatusSeeOther)
		drain(resp)
	}
	resp := register("user11")
	wantStatus(t, resp, http.StatusTooManyRequests)
	if resp.Header.Get("Retry-After") != "3600" {
		t.Errorf("Retry-After = %q", resp.Header.Get("Retry-After"))
	}
	drain(resp)
	if testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'user11'`) != 0 {
		t.Error("a rate-limited sign-up must not create the account")
	}
	if n := testutil.Count(t, `SELECT hits FROM rate_limit WHERE key LIKE 'register:ip:%'`); n < 11 {
		t.Errorf("counter = %d", n)
	}

	// administrators can still add accounts
	ar := admin.postJSON("/api/v1/accounts", map[string]any{"username": "added-by-admin", "password": testutil.DefaultPassword})
	wantStatus(t, ar, http.StatusCreated)
	drain(ar)

	// the throttling is visible in the metrics
	m := readBody(t, mustGet(t, intSrv.URL+"/metrics"))
	if !strings.Contains(m, `guardian_rate_limited_total{endpoint="register"}`) {
		t.Error("rate_limited_total{endpoint=register} missing from /metrics")
	}
}

// Covers: V3
func TestE2ESignUpValidation(t *testing.T) {
	testutil.Reset(t)
	post := func(user, pw string) *http.Response {
		return signUp(t, user, pw)
	}
	ok := post("Alice", testutil.DefaultPassword)
	wantStatus(t, ok, http.StatusSeeOther)
	drain(ok)
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'Alice' AND status = 'active'`); n != 1 {
		t.Error("the account was not created as typed, and active")
	}
	for name, resp := range map[string]*http.Response{
		"duplicate, other case": post("ALICE", testutil.DefaultPassword),
		"short password":        post("bob", "short"),
		"bad username":          post("b b", testutil.DefaultPassword),
	} {
		want := http.StatusBadRequest
		if strings.HasPrefix(name, "duplicate") {
			want = http.StatusConflict
		}
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", name, resp.StatusCode, want)
		}
		drain(resp)
	}
	// the new account can log in with the password it signed up with
	br := newBrowser(t)
	br.mustLogin("alice")
}

// Covers: V2
func TestE2ELoginThrottlingAndNoUserEnumeration(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "carol")
	testutil.CreateAccount(t, "dave")
	br := newBrowser(t)
	failures := func(user string) string {
		resp := br.login(user, "wrong-password-123", "")
		wantStatus(t, resp, http.StatusUnauthorized)
		return readBody(t, resp)
	}

	// unknown user and wrong password are indistinguishable
	known, unknown := failures("carol"), failures("no-such-user")
	if !strings.Contains(known, "Wrong username or password.") || !strings.Contains(unknown, "Wrong username or password.") {
		t.Error("login failure message missing")
	}
	for i := 0; i < 3; i++ { // carol now has 4 failures from this address
		failures("carol")
	}
	failures("CAROL") // the 5th, typed differently

	// from now on even the correct password is refused for that account from this address
	resp := br.login("carol", testutil.DefaultPassword, "")
	wantStatus(t, resp, http.StatusTooManyRequests)
	drain(resp)
	// Attempts are counted before they are checked, so the refused one counts too.
	if testutil.Count(t, `SELECT hits FROM rate_limit WHERE key = $1`, "login:name:"+auth.KeyedHash("login-name", "carol")+":ip:127.0.0.1") != 6 {
		t.Error("failed attempts were not counted per account and address")
	}
	// ...but not from another address: the account is not locked
	elsewhere := newBrowser(t)
	elsewhere.ip = "203.0.113.9"
	elsewhere.mustLogin("carol")
	// other users are unaffected (the IP budget is larger)
	br2 := newBrowser(t)
	br2.mustLogin("dave")

	// a successful login clears that user's failure counter
	testutil.CreateAccount(t, "erin")
	failures("erin")
	failures("erin")
	br3 := newBrowser(t)
	br3.mustLogin("erin")
	if testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key LIKE 'login:account:%' AND key LIKE '%' || $1 || '%'`, testutil.AccountID(t, "erin")) != 0 {
		t.Error("a successful login must reset the failure counter")
	}
	if testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'login.failure'`) < 7 {
		t.Error("failed logins must be audited")
	}
}

// Covers: V4
func TestE2ECSRFProtections(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	br := newBrowser(t)

	// HTML forms need the double-submit token
	noToken := br.postForm("/login", url.Values{"username": {"alice"}, "password": {testutil.DefaultPassword}})
	wantStatus(t, noToken, http.StatusForbidden)
	drain(noToken)
	br.csrf() // gets the cookie
	wrong := br.postForm("/login", url.Values{"csrf": {strings.Repeat("z", 43)}, "username": {"alice"}, "password": {testutil.DefaultPassword}})
	wantStatus(t, wrong, http.StatusForbidden)
	drain(wrong)
	if br.cookie("guardian_session") != "" {
		t.Fatal("a rejected login created a session")
	}

	br.mustLogin("alice")
	noLogoutToken := br.postForm("/logout", url.Values{})
	wantStatus(t, noLogoutToken, http.StatusForbidden)
	drain(noLogoutToken)
	if r := br.get("/api/v1/me"); r.StatusCode != 200 {
		t.Error("a CSRF-rejected logout must not end the session")
	} else {
		drain(r)
	}

	// JSON API: cross-site browser requests are blocked, same-origin and non-browser requests work
	body := map[string]any{"display_name": "Alice"}
	evil := br.sendJSON("PATCH", "/api/v1/me", body, "Origin", "https://evil.example")
	wantStatus(t, evil, http.StatusForbidden)
	drain(evil)
	for _, origin := range []string{testIssuer, ""} {
		var resp *http.Response
		if origin == "" {
			resp = br.sendJSON("PATCH", "/api/v1/me", body)
		} else {
			resp = br.sendJSON("PATCH", "/api/v1/me", body, "Origin", origin)
		}
		wantStatus(t, resp, 200)
		drain(resp)
	}
}

func TestE2ELoginRedirectsCannotLeaveGuardian(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	for _, returnTo := range []string{"https://evil.example", "//evil.example", "/\\evil.example", "javascript:alert(1)", "/login"} {
		br := newBrowser(t)
		resp := br.login("alice", testutil.DefaultPassword, returnTo)
		wantStatus(t, resp, http.StatusSeeOther)
		if loc := resp.Header.Get("Location"); loc != "/" {
			t.Errorf("return_to %q redirected to %q", returnTo, loc)
		}
		drain(resp)
	}
}

// Covers: U7, U10
func TestE2EAccountSelfServiceAPI(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	anon := newBrowser(t)
	for _, c := range []struct{ method, path string }{{"GET", "/api/v1/me"}, {"GET", "/api/v1/apps"}, {"PATCH", "/api/v1/me"}, {"PUT", "/api/v1/me/password"}} {
		r := anon.sendJSON(c.method, c.path, map[string]any{})
		wantStatus(t, r, http.StatusUnauthorized)
		drain(r)
	}

	br := newBrowser(t)
	br.mustLogin("alice")
	update := func(body map[string]any) (int, map[string]any) {
		resp := br.sendJSON("PATCH", "/api/v1/me", body)
		return resp.StatusCode, decodeMap(t, resp)
	}
	status, got := update(map[string]any{"display_name": "Alice A", "locale": "sv-SE"})
	if status != 200 || got["display_name"] != "Alice A" || got["locale"] != "sv-SE" {
		t.Fatalf("update: %d %v", status, got)
	}
	if _, got = update(map[string]any{"locale": "en-US"}); got["display_name"] != "Alice A" || got["locale"] != "en-US" {
		t.Errorf("a partial update must leave other fields alone: %v", got)
	}
	if status, _ = update(map[string]any{"picture_url": "http://insecure.example/a.png"}); status != http.StatusBadRequest {
		t.Errorf("non-https picture accepted: %d", status)
	}
	// fields a user may not set are refused outright, not ignored: email (needs verification), status, id
	for _, field := range []string{"email", "status", "id", "email_verified"} {
		if status, body := update(map[string]any{field: "x"}); status != http.StatusBadRequest || !strings.Contains(str(body["detail"]), field) {
			t.Errorf("%s: %d %v", field, status, body)
		}
	}
	me := decodeMap(t, br.get("/api/v1/me"))
	if me["status"] != "active" || me["email"] != nil || me["is_admin"] != false {
		t.Errorf("me = %v", me)
	}

	// username
	testutil.CreateAccount(t, "taken")
	for body, want := range map[string]int{`taken`: 409, `TAKEN`: 409, `x`: 400, `with space`: 400, `alice2`: 200} {
		status, _ := update(map[string]any{"username": body})
		if status != want {
			t.Errorf("rename to %q: %d, want %d", body, status, want)
		}
	}

	// password: enforces the length, takes effect immediately, and ends the user's other sessions but not
	// this one (the session signed in moments ago, so it may make protected changes)
	other := newBrowser(t)
	other.mustLogin("alice2")
	for _, c := range []struct {
		next string
		want int
	}{{"short", 400}, {"brand-new-password", 204}} {
		resp := br.sendJSON("PUT", "/api/v1/me/password", map[string]any{"new_password": c.next})
		if resp.StatusCode != c.want {
			t.Errorf("password change %+v: %d", c, resp.StatusCode)
		}
		drain(resp)
	}
	for name, b := range map[string]*browser{"this session": br, "other session": other} {
		want := 200
		if name == "other session" {
			want = http.StatusUnauthorized
		}
		r := b.get("/api/v1/me")
		if r.StatusCode != want {
			t.Errorf("%s after the password change: %d, want %d", name, r.StatusCode, want)
		}
		drain(r)
	}
	fresh := newBrowser(t)
	if r := fresh.login("alice2", testutil.DefaultPassword, ""); r.StatusCode != http.StatusUnauthorized {
		t.Errorf("the old password still works: %d", r.StatusCode)
	} else {
		drain(r)
	}
	ok := fresh.login("alice2", "brand-new-password", "")
	wantStatus(t, ok, http.StatusSeeOther)
	drain(ok)
}

// Covers: A7
func TestE2EAdminDeletionLocksTheUserOutImmediately(t *testing.T) {
	testutil.Reset(t)
	victim := testutil.CreateAccount(t, "victim")
	testutil.CreateAccount(t, "bystander")
	testutil.AdminAccount(t, "root")
	endpoint, logouts := startReceiver(t)
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true, BackchannelURI: endpoint})

	vb := newBrowser(t)
	tok := vb.signIn(app, secret, "victim", "openid")
	bb := newBrowser(t)
	bb.mustLogin("bystander")
	admin := newBrowser(t)
	admin.mustLogin("root")

	// not for ordinary users, and not with bad input
	r := bb.sendJSON("DELETE", "/api/v1/accounts/"+victim.ID, nil)
	wantStatus(t, r, http.StatusForbidden)
	drain(r)
	r = admin.sendJSON("DELETE", "/api/v1/accounts/not-a-uuid", nil)
	wantStatus(t, r, http.StatusNotFound)
	drain(r)
	refreshed(t, app, secret, tok.Refresh)

	r = admin.sendJSON("DELETE", "/api/v1/accounts/"+victim.ID, nil)
	wantStatus(t, r, http.StatusNoContent)
	drain(r)
	r = admin.sendJSON("DELETE", "/api/v1/accounts/"+victim.ID, nil)
	wantStatus(t, r, http.StatusNotFound) // already gone
	drain(r)

	me := vb.get("/api/v1/me")
	wantStatus(t, me, http.StatusUnauthorized)
	drain(me)
	refreshRefused(t, app, secret, tok.Refresh)
	if status, _ := userinfoStatus(t, tok.Access); status != http.StatusUnauthorized {
		t.Errorf("userinfo after deletion: %d", status)
	}
	if lt := parseJWT(t, waitToken(t, logouts), jwt.WithAudience(app.ClientID)); lt.Claims.(jwt.MapClaims)["sub"] != victim.ID {
		t.Errorf("the app was told about the wrong user: %v", lt.Claims)
	}
	login := newBrowser(t).login("victim", testutil.DefaultPassword, "")
	wantStatus(t, login, http.StatusUnauthorized)
	drain(login)
	// others are untouched
	ok := bb.get("/api/v1/me")
	wantStatus(t, ok, 200)
	drain(ok)
}

// Covers: A15, A16, A21
func TestE2EAppRegistrationAPI(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "plain")
	testutil.AdminAccount(t, "root")
	admin := newBrowser(t)
	admin.mustLogin("root")
	plain := newBrowser(t)
	plain.mustLogin("plain")

	valid := map[string]any{
		"name": "newsvc", "pretty_name": "New service", "description": "d",
		"redirect_uris": []string{"https://newsvc.test/cb"}, "scopes": []string{"openid", "email"},
		"access_token_ttl_seconds": 3600,
	}
	r := plain.postJSON("/api/v1/apps", valid)
	wantStatus(t, r, http.StatusForbidden)
	drain(r)

	resp := admin.postJSON("/api/v1/apps", valid)
	wantStatus(t, resp, http.StatusCreated)
	created := decodeMap(t, resp)
	secret := str(created["client_secret"])
	app, _ := created["app"].(map[string]any)
	if len(secret) != 43 || app["client_id"] == nil || app["access_token_ttl_seconds"] != float64(3600) {
		t.Fatalf("created = %v", created)
	}
	if scopes, _ := app["scopes"].([]any); len(scopes) != 2 {
		t.Errorf("scopes = %v", app["scopes"])
	}
	if strings.Contains(fmt.Sprint(app), secret) || testutil.Count(t, `SELECT count(*) FROM app_secret WHERE secret_hash = $1`, secret) != 0 {
		t.Error("the secret must be shown once and stored only as a hash")
	}
	// the returned credentials really authenticate the app (the bogus refresh token is then refused)
	registered := db.App{ClientID: str(app["client_id"])}
	if status, body := refreshRequest(t, registered, secret, "garbage"); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("the new credentials did not authenticate: %d %v", status, body)
	}

	// validation and conflicts
	dup := admin.postJSON("/api/v1/apps", valid)
	wantStatus(t, dup, http.StatusConflict)
	drain(dup)
	bad := map[string]any{"name": "evilsvc", "pretty_name": "x", "redirect_uris": []string{"http://evil.example/cb"}}
	rb := admin.postJSON("/api/v1/apps", bad)
	wantStatus(t, rb, http.StatusBadRequest)
	drain(rb)
	pub := admin.postJSON("/api/v1/apps", map[string]any{"name": "spa", "pretty_name": "SPA", "client_type": "public",
		"redirect_uris": []string{"https://spa.test/cb"}})
	wantStatus(t, pub, http.StatusCreated)
	if pc := decodeMap(t, pub); pc["client_secret"] != nil {
		t.Error("a public client must not get a secret")
	}

	// a new app is closed until it is opened on purpose
	if app["access_rule"] != "groups" || fmt.Sprint(app["group_ids"]) != "[]" {
		t.Errorf("a new app must default to the groups rule with no linked groups, got %v %v", app["access_rule"], app["group_ids"])
	}

	// listing: administrators only, never any secret material
	list := admin.get("/api/v1/apps")
	wantStatus(t, list, 200)
	body := readBody(t, list)
	if !strings.Contains(body, "newsvc") || strings.Contains(body, `"client_secret":`) || strings.Contains(body, "secret_hash") {
		t.Errorf("list leaks or lacks data: %.300s", body)
	}
	if apps := items(t, plain.call("GET", "/api/v1/apps", nil, 200)); len(apps) != 0 {
		t.Errorf("an ordinary account lists apps: %v", apps) // only an app's admins see it
	}
	one := admin.get("/api/v1/apps/not-a-uuid")
	wantStatus(t, one, http.StatusNotFound)
	drain(one)

	// removal: administrators only; removing an app kills its credentials at once
	rp := plain.sendJSON("DELETE", "/api/v1/apps/"+str(app["id"]), nil)
	wantStatus(t, rp, http.StatusForbidden)
	drain(rp)
	rm := admin.sendJSON("DELETE", "/api/v1/apps/"+str(app["id"]), nil)
	wantStatus(t, rm, http.StatusNoContent)
	drain(rm)
	if status, _ := refreshRequest(t, registered, secret, "garbage"); status != http.StatusUnauthorized {
		t.Errorf("a removed app still authenticates: %d", status)
	}
}

// Covers: P6
func TestE2EInternalListenerProbesAndMetrics(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	br := newBrowser(t)
	tok := br.signIn(app, secret, "alice", "openid")
	refreshed(t, app, secret, tok.Refresh)
	refreshRefused(t, app, secret, "nope")

	for _, p := range []string{"/healthz", "/readyz"} {
		r := mustGet(t, intSrv.URL+p)
		wantStatus(t, r, 200)
		drain(r)
	}
	m := readBody(t, mustGet(t, intSrv.URL+"/metrics"))
	for _, want := range []string{
		`guardian_tokens_issued_total{app="billing",grant="authorization_code"}`,
		`guardian_tokens_issued_total{app="billing",grant="refresh_token"}`,
		`guardian_token_refusals_total{app="billing",grant="refresh_token",reason="unknown_refresh_token"}`,
		`guardian_logins_total{method="password"}`, `guardian_http_request_duration_seconds_bucket`,
		`listener="public"`, `listener="internal"`, `route="/token"`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("/metrics lacks %s", want)
		}
	}
	// route labels use patterns, so ids never explode the label cardinality
	r := br.get("/api/v1/apps/11111111-1111-1111-1111-111111111111")
	drain(r)
	m = readBody(t, mustGet(t, intSrv.URL+"/metrics"))
	if strings.Contains(m, "11111111-1111-1111-1111-111111111111") {
		t.Error("a raw id leaked into a metric label")
	}
}

func mustGet(t *testing.T, u string) *http.Response {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// clientToken gets a token for the app itself with the client_credentials grant.
func clientToken(t *testing.T, app db.App, secret string) string {
	t.Helper()
	status, raw := tokenRequest(t, app, secret, url.Values{"grant_type": {"client_credentials"}})
	if status != http.StatusOK || raw["refresh_token"] != nil || raw["id_token"] != nil {
		t.Fatalf("client_credentials: %d %v", status, raw)
	}
	return str(raw["access_token"])
}

// machineGet calls the machine API with a Bearer token.
func machineGet(t *testing.T, token, path string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", pubSrv.URL+"/api/v1/apps/self"+path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := readBody(t, resp)
	// Each answer has its own trace id; what an answer says is the rest.
	return resp.StatusCode, traceIDRe.ReplaceAllString(body, `"trace_id":"…"`)
}

var traceIDRe = regexp.MustCompile(`"trace_id":"[0-9a-f]{32}"`)

// Covers: A18, M2
func TestE2EMachineAPIShowsAnAppOnlyItsOwnGroupsAndUsers(t *testing.T) {
	testutil.Reset(t)
	testutil.AdminAccount(t, "root")
	staff := testutil.Group(t, "staff", "")
	hr := testutil.Group(t, "hr", "")
	app, secret := testutil.CreateApp(t, "intranet", testutil.AppOptions{FirstParty: true, GroupIDs: []string{staff},
		MachineAPI: true, Scopes: []string{"openid", "profile", "groups"}})
	other, otherSecret := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true, GroupIDs: []string{hr}})
	member := testutil.CreateAccount(t, "member")
	testutil.SetProfile(t, member.ID, "Mem Ber", "member@example.com")
	visitor := testutil.CreateAccount(t, "visitor")
	stranger := testutil.CreateAccount(t, "stranger")
	testutil.AddMember(t, staff, member.ID)
	testutil.AddMember(t, hr, member.ID)

	tok := clientToken(t, app, secret)
	claims := parseJWT(t, tok, jwt.WithIssuer(testIssuer), jwt.WithAudience(testIssuer)).Claims.(jwt.MapClaims)
	if claims["sub"] != app.ClientID || claims["client_id"] != app.ClientID || claims["sid"] != nil {
		t.Errorf("client token claims = %v", claims)
	}

	// who am I
	if status, body := machineGet(t, tok, ""); status != 200 || !strings.Contains(body, `"name":"intranet"`) {
		t.Errorf("self: %d %.200s", status, body)
	}
	// only linked groups
	status, body := machineGet(t, tok, "/groups")
	if status != 200 || !strings.Contains(body, `"key":"staff"`) || strings.Contains(body, `"hr"`) || !strings.Contains(body, `"member_count":1`) {
		t.Errorf("groups: %d %.300s", status, body)
	}
	// members of a linked group, with the claims the app's scopes allow: profile and groups, but no email
	status, body = machineGet(t, tok, "/groups/staff/members")
	if status != 200 || !strings.Contains(body, `"preferred_username":"member"`) || !strings.Contains(body, `"name":"Mem Ber"`) ||
		!strings.Contains(body, `"groups":["staff"]`) || strings.Contains(body, "member@example.com") || strings.Contains(body, `"hr"`) {
		t.Errorf("members: %d %.400s", status, body)
	}
	if status, _ := machineGet(t, tok, "/groups/hr/members"); status != http.StatusNotFound {
		t.Errorf("a group not linked to the app: %d, want 404", status)
	}

	// users: group members and people who signed in to the app, nobody else, and the same 404 for both kinds of refusal
	if status, body := machineGet(t, tok, "/users/"+member.ID); status != 200 || !strings.Contains(body, `"sub":"`+member.ID+`"`) {
		t.Errorf("a member of a linked group: %d %.200s", status, body)
	}
	_, unknown := machineGet(t, tok, "/users/00000000-0000-0000-0000-000000000000")
	for _, id := range []string{visitor.ID, stranger.ID} {
		if status, body := machineGet(t, tok, "/users/"+id); status != http.StatusNotFound || body != unknown {
			t.Errorf("an account the app may not know: %d %.100s (must look like an unknown account)", status, body)
		}
	}
	vb := newBrowser(t)
	vb.signIn(app, secret, "visitor", "openid")
	if status, body := machineGet(t, tok, "/users/"+visitor.ID); status != 200 || !strings.Contains(body, `"groups":[]`) {
		t.Errorf("after signing in to the app, the visitor must be visible: %d %.200s", status, body)
	}
	if status, _ := machineGet(t, tok, "/users/"+stranger.ID); status != http.StatusNotFound {
		t.Error("the stranger became visible")
	}

	// tokens that are not this kind are refused
	userTok := vb.signIn(app, secret, "visitor", "openid").Access
	for name, bad := range map[string]string{"none": "", "garbage": "x.y.z", "a user's access token": userTok} {
		if status, _ := machineGet(t, bad, "/groups"); status != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, status)
		}
	}
	// an app without machine access cannot get such a token
	if status, raw := tokenRequest(t, other, otherSecret, url.Values{"grant_type": {"client_credentials"}}); status != http.StatusBadRequest ||
		raw["error"] != "unsupported_grant_type" {
		t.Errorf("client_credentials without machine access: %d %v", status, raw)
	}

	// turning machine access off, or disabling the app, stops tokens that were already issued
	admin := newBrowser(t)
	admin.mustLogin("root")
	admin.call("PUT", "/api/v1/apps/"+app.ID+"/access", map[string]any{"access_rule": "anyone", "group_ids": []string{staff}, "machine_api": false}, 200)
	if status, _ := machineGet(t, tok, "/groups"); status != http.StatusUnauthorized {
		t.Errorf("after turning machine access off: %d, want 401", status)
	}
	admin.call("PUT", "/api/v1/apps/"+app.ID+"/access", map[string]any{"access_rule": "anyone", "group_ids": []string{staff}, "machine_api": true}, 200)
	tok = clientToken(t, app, secret)
	testutil.Exec(t, `UPDATE app SET enabled = FALSE WHERE id = $1`, app.ID)
	if status, _ := machineGet(t, tok, "/groups"); status != http.StatusUnauthorized {
		t.Errorf("after disabling the app: %d, want 401", status)
	}
	// an app without a secret cannot be given machine access, and the refused request changes nothing
	spa, _ := testutil.CreateApp(t, "spa", testutil.AppOptions{Public: true, AccessRule: "groups"})
	admin.call("PUT", "/api/v1/apps/"+spa.ID+"/access", map[string]any{"access_rule": "anyone", "group_ids": []string{}, "machine_api": true}, 400)
	if fresh, _ := db.GetApp(t.Context(), spa.ID); fresh.AccessRule != "groups" {
		t.Error("a refused request changed the app's access rule")
	}
}

// Every route of /api/v1, called over HTTP: without a session each answers 401 (sign-up aside), and every
// administrators' route refuses a signed-in user who is not one with 403. The routes come from the router,
// so a new one is checked without being listed here.
//
// Covers: A1, A11, A15, U16
func TestE2EEveryAPIRouteRefusesWhoMayNotUseIt(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "plain")
	someone := testutil.CreateAccount(t, "someone")
	// Real ids, so a delegated route gets as far as its permission check (an unknown id stops at 404 before
	// it): a group, an app, a request for access to the app and another account, none of them the user's.
	group := testutil.Group(t, "staff", "")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	var request string
	if err := db.GetDatabaseConnection().QueryRow(`INSERT INTO access_request (app_id, account_id) VALUES ($1, $2) RETURNING id`,
		app.ID, someone.ID).Scan(&request); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{"group": group, "app": app.ID, "request": request, "account": someone.ID}
	anon := newBrowser(t)
	user := newBrowser(t)
	user.mustLogin("plain")
	admin := map[string]bool{}
	var routes [][2]string
	param := regexp.MustCompile(`\{([^}]+)\}`)
	chi.Walk(api.Router().(chi.Routes), func(method, route string, _ http.Handler, mws ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(strings.ReplaceAll(route, "/*/", "/"), "/")
		path := param.ReplaceAllStringFunc(route, func(m string) string {
			if id, ok := ids[strings.Trim(m, "{}")]; ok {
				return id
			}
			return "00000000-0000-4000-8000-000000000000"
		})
		routes = append(routes, [2]string{method, path})
		p := reflect.ValueOf(httpx.AdminOnly).Pointer()
		for _, mw := range mws {
			if reflect.ValueOf(mw).Pointer() == p {
				admin[method+" "+path] = true
			}
		}
		return nil
	})
	if len(routes) < 40 || len(admin) < 15 {
		t.Fatalf("walked %d routes, %d for administrators", len(routes), len(admin))
	}
	delegated := 0
	for _, r := range routes {
		method, path := r[0], r[1]
		resp := anon.sendJSON(method, "/api/v1"+path, map[string]any{})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s %s without a session: %d, want 401", method, path, resp.StatusCode)
		}
		drain(resp)
		switch {
		case admin[method+" "+path]:
			resp := user.sendJSON(method, "/api/v1"+path, map[string]any{})
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s by a user who is not an administrator: %d, want 403", method, path, resp.StatusCode)
			}
			drain(resp)
		case strings.HasPrefix(path, "/me") || strings.HasPrefix(path, "/apps/self") || path == "/scopes" ||
			(method == "GET" && path == "/access-requests"):
			// The user's own, the machine API (its own token), and lists anyone may read (each sees their own).
		case strings.Contains(path, group) || strings.Contains(path, app.ID) || strings.Contains(path, request):
			// A route for those who manage this group, app or request: the user manages none of them.
			delegated++
			resp := user.sendJSON(method, "/api/v1"+path, map[string]any{})
			if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusNotFound {
				t.Errorf("%s %s by a user who manages nothing: %d, want 403 or 404", method, path, resp.StatusCode)
			}
			drain(resp)
		}
	}
	if delegated < 10 {
		t.Errorf("only %d routes were checked as delegated", delegated)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1`, group); n != 0 {
		t.Errorf("the sweep changed the group: %d members", n)
	}
}
