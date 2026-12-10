package e2e

// Fixes from the re-review before 1.0 (2026-12-01).

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/testutil"
)

// A reset form with a made-up link stops before any password is hashed, so a flood of them cannot fill
// the hasher that sign-in shares; and it is not even counted against the address.
//
// Covers: V5
func TestE2EAResetFormWithoutALiveLinkHashesNothing(t *testing.T) {
	newTestEnv(t)
	br := newBrowser(t)
	for i := 0; i < 25; i++ {
		resp := br.postForm("/reset", url.Values{"csrf": {br.csrf()}, "token": {"made-up"},
			"password": {"a-long-and-uncommon-one"}, "password2": {"a-long-and-uncommon-one"}})
		if body := readBody(t, resp); !strings.Contains(body, "This link no longer works") {
			t.Fatalf("attempt %d: %d", i, resp.StatusCode)
		}
	}
	if n := testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key LIKE 'reset:%'`); n != 0 {
		t.Error("made-up links were counted as resets")
	}
}

// A reset link sent before the account changed no longer works afterwards: a new password (the person's or
// an administrator's), a new or removed address, or two-factor reset by an administrator.
//
// Covers: V5, A6, A9
func TestE2EResetLinksEndWhenTheAccountChanges(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	impa := testutil.CreateAccount(t, "impa")
	setEmail(t, "impa", "impa@kakariko.example")
	admin := newBrowser(t)
	admin.mustLogin("root")
	link := func() string {
		t.Helper()
		mailbox.Reset()
		br := newBrowser(t)
		resp := br.postForm("/forgot", url.Values{"csrf": {br.csrf()}, "username": {"impa"}})
		wantStatus(t, resp, http.StatusOK)
		drain(resp)
		return linkIn(t, "impa@kakariko.example", "Reset your password")
	}
	works := func(l string) bool {
		t.Helper()
		body := readBody(t, newBrowser(t).get(strings.TrimPrefix(l, "http://guardian.test")))
		return !strings.Contains(body, "This link no longer works")
	}

	l := link()
	if !works(l) {
		t.Fatal("a fresh link does not work")
	}
	admin.call("PUT", "/api/v1/accounts/"+impa.ID+"/password", map[string]any{"new_password": "temporary-but-long"}, http.StatusNoContent)
	if works(l) {
		t.Error("a link still works after an administrator set a password")
	}

	l = link()
	testutil.EnableTOTP(t, impa.ID)
	if resp := admin.sendJSON("POST", "/api/v1/accounts/"+impa.ID+"/mfa/reset", map[string]any{"reasons": []string{"locked_out"}}); resp.StatusCode >= 300 {
		t.Fatalf("two-factor reset: %d %s", resp.StatusCode, readBody(t, resp))
	} else {
		drain(resp)
	}
	if works(l) {
		t.Error("a link still works after two-factor was reset")
	}

	l = link()
	admin.call("PATCH", "/api/v1/accounts/"+impa.ID, map[string]any{"email": "impa@sheikah.example"}, http.StatusOK)
	if works(l) {
		t.Error("a link to the old address still works after the address changed")
	}
}

// Approving a request to join a group that gives rights asks for a recent sign-in, like adding the member
// directly; so does opening such a group to requests. Requests of a deleted account end with it, and a
// disabled account's request can only be denied.
//
// Covers: O3, A26, A33
func TestE2EJoinRequestsDoNotSkipARecentSignIn(t *testing.T) {
	newTestEnv(t)
	root := testutil.AdminAccount(t, "root")
	owner := testutil.CreateAccount(t, "owner")
	alice := testutil.CreateAccount(t, "alice")
	bob := testutil.CreateAccount(t, "bob")
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	editors := testutil.Group(t, "editors", stewards) // owns an app: its members are app admins
	testutil.CreateApp(t, "wiki", testutil.AppOptions{OwnerGroupID: editors})

	admin := newBrowser(t)
	admin.mustLogin("root")
	ageSessions(t, root.ID)
	if m := admin.call("PATCH", "/api/v1/groups/"+editors, map[string]any{"requestable": true}, http.StatusForbidden); m["error"] != "reauth_required" {
		t.Errorf("opening a group that gives rights from an old sign-in: %v", m)
	}
	admin.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
	admin.call("PATCH", "/api/v1/groups/"+editors, map[string]any{"requestable": true}, http.StatusOK)

	ab := newBrowser(t)
	ab.mustLogin("alice")
	q := ab.call("POST", "/api/v1/me/group-requests", map[string]any{"group_id": editors, "message": "Hi‮there"}, 201)
	ob := newBrowser(t)
	ob.mustLogin("owner")
	ageSessions(t, owner.ID)
	path := "/api/v1/groups/" + editors + "/requests/" + str(q["id"])
	if m := ob.call("POST", path, map[string]any{"approve": true}, http.StatusForbidden); m["error"] != "reauth_required" {
		t.Errorf("approving from an old sign-in: %v", m)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE account_id = $1`, alice.ID); n != 0 {
		t.Fatal("the member was added anyway")
	}
	ob.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
	ob.call("POST", path, map[string]any{"approve": true}, http.StatusOK)

	// bob asks, then is disabled: approving is refused, denying works.
	bb := newBrowser(t)
	bb.mustLogin("bob")
	q2 := bb.call("POST", "/api/v1/me/group-requests", map[string]any{"group_id": editors}, 201)
	testutil.Exec(t, `UPDATE account SET status = 'disabled' WHERE id = $1`, bob.ID)
	p2 := "/api/v1/groups/" + editors + "/requests/" + str(q2["id"])
	if m := ob.call("POST", p2, map[string]any{"approve": true}, http.StatusConflict); m["error"] != "requester_unavailable" {
		t.Errorf("approving a disabled account's request: %v", m)
	}
	ob.call("POST", p2, map[string]any{"approve": false}, http.StatusOK)

	// A deleted account's open request ends with it.
	carol := testutil.CreateAccount(t, "carol")
	cb := newBrowser(t)
	cb.mustLogin("carol")
	cb.call("POST", "/api/v1/me/group-requests", map[string]any{"group_id": editors}, 201)
	if resp := admin.sendJSON("DELETE", "/api/v1/accounts/"+carol.ID, nil); resp.StatusCode >= 300 {
		t.Fatalf("delete: %d %s", resp.StatusCode, readBody(t, resp))
	} else {
		drain(resp)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_request WHERE account_id = $1 AND decision IS NULL`, carol.ID); n != 0 {
		t.Error("a deleted account's request is still open")
	}
}

// Text written by the person asking cannot hide or rearrange what Guardian's emails say, and names cannot
// carry invisible characters.
//
// Covers: U7, A33
func TestE2EUserTextInEmailsIsPlain(t *testing.T) {
	newTestEnv(t)
	alice := testutil.CreateAccount(t, "alice")
	owner := testutil.CreateAccount(t, "owner")
	setEmail(t, "owner", "owner@hyrule.example")
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	wiki := testutil.Group(t, "wiki-users", stewards)
	testutil.Exec(t, `UPDATE user_group SET requestable = TRUE WHERE id = $1`, wiki)
	br := newBrowser(t)
	br.mustLogin("alice")
	if m := br.call("PATCH", "/api/v1/me", map[string]any{"display_name": "Alice‮evil"}, 400); !strings.Contains(str(m["detail"]), "invisible") {
		t.Errorf("a name with a direction override: %v", m)
	}
	testutil.Exec(t, `UPDATE account SET display_name = $2 WHERE id = $1`, alice.ID, "Your‮ admin")
	br.call("POST", "/api/v1/me/group-requests", map[string]any{"group_id": wiki, "message": "Line one\nYour password expired‮"}, 201)
	m, ok := mailbox.WaitFor("owner@hyrule.example", "asks to join")
	if !ok {
		t.Fatal("no email to the owner")
	}
	if !strings.HasPrefix(m.Subject, "alice asks to join") {
		t.Errorf("the subject names someone other than the username: %q", m.Subject)
	}
	for _, part := range []string{m.Subject, m.Text, m.HTML} {
		if strings.ContainsRune(part, '‮') {
			t.Error("a direction override reached the email")
		}
	}
	if !strings.Contains(m.Text, "“Line one Your password expired”") || !strings.Contains(m.Text, "their words, not ours") {
		t.Errorf("the message is not quoted as theirs: %s", m.Text)
	}
}

// API answers are never cached or sniffed; a mistyped sign-in name is not stored as typed.
//
// Covers: U14, V2
func TestE2EAnswersAndCountersKeepPersonalDataIn(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "alice")
	br := newBrowser(t)
	br.mustLogin("alice")
	resp := br.get("/api/v1/me")
	drain(resp)
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("API headers: %v", resp.Header)
	}
	drain(newBrowser(t).login("My-Secret-Password-1", "wrong", ""))
	if n := testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key ILIKE '%my-secret-password-1%'`); n != 0 {
		t.Error("what was typed as a name is stored in the rate limits")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key LIKE 'login:account:name:%'`); n == 0 {
		t.Error("an unknown name is no longer counted")
	}
}
