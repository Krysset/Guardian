package e2e

// OIDC fixes from the fourth review (2026-12-02).

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/testutil"
)

// /userinfo applies the live checks of a refresh: access lost, consent withdrawn or a scope taken from the
// app end what it answers, at once.
//
// Covers: M1, U13
func TestE2EUserinfoChecksLiveAccess(t *testing.T) {
	testutil.Reset(t)
	alice := testutil.CreateAccount(t, "alice")
	setEmail(t, "alice", "alice@example.com")
	staff := testutil.Group(t, "staff", "")
	testutil.AddMember(t, staff, alice.ID)
	app, secret := testutil.CreateApp(t, "crm", testutil.AppOptions{FirstParty: true, AccessRule: "groups", GroupIDs: []string{staff}})
	tok := newBrowser(t).signIn(app, secret, "alice", "openid email groups").Access
	if status, m := userinfoStatus(t, tok); status != http.StatusOK || m["email"] != "alice@example.com" {
		t.Fatalf("userinfo: %d %v", status, m)
	}
	testutil.Exec(t, `DELETE FROM app_scope WHERE app_id = $1 AND scope_name = 'email'`, app.ID)
	if status, m := userinfoStatus(t, tok); status != http.StatusOK || m["email"] != nil {
		t.Errorf("after the app lost the email scope: %d %v", status, m)
	}
	testutil.Exec(t, `UPDATE app SET is_first_party = FALSE WHERE id = $1`, app.ID)
	if status, _ := userinfoStatus(t, tok); status != http.StatusUnauthorized {
		t.Errorf("without consent: %d", status)
	}
	testutil.Exec(t, `UPDATE app SET is_first_party = TRUE WHERE id = $1`, app.ID)
	testutil.Exec(t, `DELETE FROM group_member WHERE account_id = $1`, alice.ID)
	if status, _ := userinfoStatus(t, tok); status != http.StatusUnauthorized {
		t.Errorf("after losing access to the app: %d", status)
	}
}

// A silent request whose id_token_hint names another user than the browser's session answers
// login_required; request objects and other response modes are refused, not ignored; prompt=none stands
// alone; a POSTed request is the same request; discovery says what is not supported.
//
// Covers: M1
func TestE2EAuthorizeRefusesWhatItDoesNotSupport(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	testutil.CreateAccount(t, "bob")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	aliceID := newBrowser(t).signIn(app, secret, "alice", "openid").ID
	bob := newBrowser(t)
	bob.signIn(app, secret, "bob", "openid")
	_, challenge := newPKCE(t)
	errorOf := func(extra url.Values) string {
		t.Helper()
		resp := bob.get("/authorize?" + authParams{app: app, state: "s", challenge: challenge, extra: extra}.values().Encode())
		drain(resp)
		u, _ := url.Parse(resp.Header.Get("Location"))
		if u.Query().Get("code") != "" {
			return "code"
		}
		return u.Query().Get("error")
	}
	for want, extra := range map[string]url.Values{
		"login_required":            {"prompt": {"none"}, "id_token_hint": {aliceID}},
		"request_not_supported":     {"request": {"eyJhbGciOiJub25lIn0.e30."}},
		"request_uri_not_supported": {"request_uri": {"https://billing.test/req"}},
		"invalid_request":           {"prompt": {"none login"}},
	} {
		if got := errorOf(extra); got != want {
			t.Errorf("%v: %s, want %s", extra, got, want)
		}
	}
	if got := errorOf(url.Values{"response_mode": {"fragment"}}); got != "invalid_request" {
		t.Errorf("response_mode=fragment: %s", got)
	}
	if got := errorOf(url.Values{"response_mode": {"query"}, "prompt": {"none"}}); got != "code" {
		t.Errorf("response_mode=query with bob's session: %s", got)
	}

	form := authParams{app: app, state: "s", challenge: challenge}.values()
	req, _ := http.NewRequest("POST", pubSrv.URL+"/authorize", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp := bob.do(req)
	drain(resp)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/authorize?") {
		t.Errorf("POST /authorize: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	disc := decodeMap(t, bob.get("/.well-known/openid-configuration"))
	if disc["request_uri_parameter_supported"] != false || disc["request_parameter_supported"] != false ||
		disc["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("discovery: %v", disc)
	}
}
