package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/account"
	"guardian/internal/testutil"
)

// Account fixes from the fourth review (2026-12-02).

// A session that signed in with the password alone cannot add, replace or remove second factors, or renew
// recovery codes, once the account has a second factor: that would give it two-factor without the factor.
//
// Covers: U11, U16
func TestE2EFactorsChangeOnlyFromATwoFactorSession(t *testing.T) {
	newTestEnv(t)
	acct := testutil.CreateAccount(t, "mipha")
	br := newBrowser(t)
	br.mustLogin("mipha") // password only: the account has no second factor yet
	testutil.EnableTOTP(t, acct.ID)
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/me/mfa/totp"}, {"POST", "/api/v1/me/mfa/keys"},
		{"POST", "/api/v1/me/mfa/recovery-codes"}, {"DELETE", "/api/v1/me/mfa/totp"},
	} {
		if m := br.call(c.method, c.path, nil, http.StatusForbidden); m["error"] != "mfa_required" {
			t.Errorf("%s %s from a password-only session: %v", c.method, c.path, m)
		}
	}
	// After the second factor, they work (with a recent confirm-it's-you).
	other := newBrowser(t)
	other.mustLogin("mipha")
	other.call("POST", "/api/v1/me/mfa/recovery-codes", nil, http.StatusOK)
}

// Signing up in a browser that has another account's session ends that session instead of leaving it
// running unseen.
//
// Covers: V3
func TestE2ESignUpEndsTheBrowsersOldSession(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "riju")
	br := newBrowser(t)
	br.mustLogin("riju")
	old := br.cookie("guardian_session")
	// The sign-up page sends a signed-in browser on, so the puzzle comes from another browser; the form
	// itself can still be sent.
	token, number, ok := newBrowser(t).solvePage("/signup")
	if !ok {
		t.Fatal("no puzzle on the sign-up page")
	}
	resp := br.postForm("/signup", url.Values{"csrf": {br.csrf()}, "username": {"buliara"}, "pow": {token}, "pow_number": {number},
		"password": {"long-enough-pw-1"}, "password2": {"long-enough-pw-1"}})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-up: %d %.2000s", resp.StatusCode, readBody(t, resp))
	}
	drain(resp)
	stale := newBrowser(t)
	stale.setCookie("guardian_session", old)
	if resp := stale.sendJSON("GET", "/api/v1/me", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("the replaced session still answers: %d", resp.StatusCode)
	} else {
		drain(resp)
	}
}

// Removing your own last second factor ends your open reset links; a reset cannot set the username as the
// password.
//
// Covers: U11, V5
func TestE2EResetLinksAndTheLastFactor(t *testing.T) {
	newTestEnv(t)
	acct := testutil.CreateAccount(t, "sidon-of-zora")
	setEmail(t, "sidon-of-zora", "sidon@zora.example")
	testutil.EnableTOTP(t, acct.ID)
	br := newBrowser(t)
	br.mustLogin("sidon-of-zora")
	forgot := newBrowser(t)
	drain(forgot.postForm("/forgot", url.Values{"csrf": {forgot.csrf()}, "username": {"sidon-of-zora"}}))
	link := strings.TrimPrefix(linkIn(t, "sidon@zora.example", "Reset your password"), "http://guardian.test")

	// The username as the new password is refused, as everywhere else.
	page := newBrowser(t)
	body := readBody(t, page.get(link))
	if strings.Contains(body, "This link no longer works") {
		t.Fatal("a fresh link does not work")
	}
	token := strings.TrimPrefix(link, "/reset?token=")
	token, _ = url.QueryUnescape(token)
	resp := page.postForm("/reset", url.Values{"csrf": {page.csrf()}, "token": {token}, "password": {"Sidon-Of-Zora"}, "password2": {"Sidon-Of-Zora"}})
	if b := readBody(t, resp); !strings.Contains(b, "too common") {
		t.Errorf("a reset to a password like the username: %d", resp.StatusCode)
	}

	br.call("DELETE", "/api/v1/me/mfa/totp", nil, http.StatusNoContent)
	if body := readBody(t, newBrowser(t).get(link)); !strings.Contains(body, "This link no longer works") {
		t.Error("a reset link still works after the last second factor was removed")
	}
}

// Restoring an account (which gives back its memberships) asks for a recent sign-in. An owner of a group
// that gives rights is asked for one before anything is looked up, so a made-up name answers the same as a
// real one. An owner's or app admin's lists need two-factor like their other pages.
//
// Covers: A8, O3, O1
func TestE2EOwnersAndAdminsAreAskedFirst(t *testing.T) {
	newTestEnv(t)
	root := testutil.AdminAccount(t, "root")
	gone := testutil.CreateAccount(t, "gone")
	owner := testutil.CreateAccount(t, "owner")
	ob := newBrowser(t)
	ob.mustLogin("owner") // before owning anything: a password-only session
	stewards := testutil.Group(t, "stewards", "")
	testutil.AddMember(t, stewards, owner.ID)
	editors := testutil.Group(t, "editors", stewards)
	testutil.CreateApp(t, "wiki", testutil.AppOptions{OwnerGroupID: editors})
	testutil.EnableTOTP(t, owner.ID)
	if m := ob.call("GET", "/api/v1/groups", nil, http.StatusForbidden); m["error"] != "mfa_required" {
		t.Errorf("an owner's group list without two-factor: %v", m)
	}

	owner2 := newBrowser(t)
	owner2.mustLogin("owner")
	ageSessions(t, owner.ID)
	for _, login := range []string{"gone", "no-such-person"} {
		if m := owner2.call("POST", "/api/v1/groups/"+editors+"/members", map[string]any{"login": login}, http.StatusForbidden); m["error"] != "reauth_required" {
			t.Errorf("adding %q from an old sign-in: %v", login, m)
		}
	}

	admin := newBrowser(t)
	admin.mustLogin("root")
	if resp := admin.sendJSON("DELETE", "/api/v1/accounts/"+gone.ID, nil); resp.StatusCode >= 300 {
		t.Fatalf("delete: %d", resp.StatusCode)
	} else {
		drain(resp)
	}
	ageSessions(t, root.ID)
	if m := admin.call("POST", "/api/v1/accounts/"+gone.ID+"/restore", nil, http.StatusForbidden); m["error"] != "reauth_required" {
		t.Errorf("restoring from an old sign-in: %v", m)
	}
}

// Security key names cannot carry invisible formatting characters.
func TestKeyNamesArePlain(t *testing.T) {
	if _, ok := account.KeyName("Office‮yek"); ok {
		t.Error("a direction override was accepted in a key name")
	}
	if name, ok := account.KeyName(" YubiKey 5 "); !ok || name != "YubiKey 5" {
		t.Errorf("a plain name: %q %v", name, ok)
	}
}
