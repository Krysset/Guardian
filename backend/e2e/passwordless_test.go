package e2e

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

var keyTokenRe = regexp.MustCompile(`name="key_token" value="([^"]+)"`)

// removePassword removes the signed-in account's password by signing in with key, as the account area does.
func removePassword(t *testing.T, br *browser, key *testutil.Authenticator) *http.Response {
	t.Helper()
	begun := br.call("POST", "/api/v1/me/password/remove", nil, http.StatusOK)
	cred, err := key.Get(mustJSON(t, begun["options"]))
	if err != nil {
		t.Fatal(err)
	}
	return br.sendJSON("POST", "/api/v1/me/password/remove/finish", map[string]any{"token": begun["token"], "credential": rawJSON(cred)})
}

// An account can give up its password once one of its passkeys signs in on its own; from then on it signs
// in with a passkey only. Its last passkey cannot be removed, an administrator's two-factor reset is
// refused (a temporary password comes first), and the seeded admin's bootstrap never gives it a password
// back.
//
// Covers: U22, A9, P5
func TestE2EAnAccountCanSignInWithPasskeysOnly(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	alice := testutil.CreateAccount(t, "alice")
	setEmail(t, "alice", "alice@hyrule.example")
	key := testutil.NewAuthenticator(testIssuer)
	other := testutil.NewAuthenticator(testIssuer)

	br := newBrowser(t)
	br.mustLogin("alice")
	addKey(t, br, key, "Phone")

	// A passkey of another account does not count.
	ob := newBrowser(t)
	testutil.CreateAccount(t, "bob")
	ob.mustLogin("bob")
	addKey(t, ob, other, "Bob's phone")
	if resp := removePassword(t, br, other); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("removing the password with someone else's passkey: %d", resp.StatusCode)
	} else {
		drain(resp)
	}

	resp := removePassword(t, br, key)
	wantStatus(t, resp, http.StatusNoContent)
	drain(resp)
	if me := br.call("GET", "/api/v1/me", nil, http.StatusOK); me["has_password"] != false {
		t.Errorf("has_password after removing it: %v", me["has_password"])
	}
	if _, ok := mailbox.WaitFor("alice@hyrule.example", "Your password was removed"); !ok {
		t.Error("no email about the removed password")
	}
	br.call("POST", "/api/v1/me/password/remove", nil, http.StatusConflict)

	// The old password no longer signs in; the passkey does.
	if body := readBody(t, newBrowser(t).login("alice", testutil.DefaultPassword, "")); !strings.Contains(body, "Wrong username or password") {
		t.Error("the removed password still signs in")
	}
	pb := newBrowser(t)
	if r := passkeySignIn(t, pb, key); r.StatusCode != http.StatusSeeOther {
		t.Fatalf("passkey sign-in: %d", r.StatusCode)
	} else {
		drain(r)
	}

	// The last passkey stays.
	keys := pb.call("GET", "/api/v1/me", nil, http.StatusOK)["mfa"].(map[string]any)["security_keys"].([]any)
	if m := pb.call("DELETE", "/api/v1/me/mfa/keys/"+str(keys[0].(map[string]any)["id"]), nil, http.StatusConflict); m["error"] != "last_passkey" {
		t.Errorf("removing the last passkey: %v", m)
	}

	// An administrator cannot reset its two-factor until it has a password again.
	admin := newBrowser(t)
	admin.mustLogin("root")
	if m := admin.call("POST", "/api/v1/accounts/"+alice.ID+"/mfa/reset", map[string]any{"reasons": []string{"locked_out"}}, http.StatusConflict); m["error"] != "passwordless" {
		t.Errorf("two-factor reset of a passkey-only account: %v", m)
	}

	// Setting a password again, after confirming it's you with the passkey, makes it an ordinary account.
	testutil.Exec(t, `UPDATE session SET auth_time = now() - interval '10 minutes', confirmed_at = now() - interval '10 minutes' WHERE account_id = $1`, alice.ID)
	begun := pb.call("POST", "/api/v1/me/reauth/key", nil, http.StatusOK)
	cred, _ := key.Get(mustJSON(t, begun["options"]))
	pb.call("POST", "/api/v1/me/reauth", map[string]any{"key": map[string]any{"token": begun["token"], "credential": rawJSON(cred)}}, http.StatusOK)
	pb.call("PUT", "/api/v1/me/password", map[string]any{"new_password": "a-new-password-1"}, http.StatusNoContent)
	if me := pb.call("GET", "/api/v1/me", nil, http.StatusOK); me["has_password"] != true {
		t.Error("has_password after setting one")
	}
	testutil.Exec(t, `UPDATE account SET password_hash = NULL WHERE id = $1`, alice.ID)

	// The seeded admin without a password, having signed in with a passkey, is not given one at the next start.
	testutil.Exec(t, `UPDATE account SET username = 'admin-old' WHERE username = 'admin'`)
	testutil.Exec(t, `UPDATE account SET username = 'admin' WHERE id = $1`, alice.ID)
	if unset, err := db.AdminPasswordUnset(t.Context()); err != nil || unset {
		t.Errorf("a passkey-only admin looks like it waits for its first password: %v %v", unset, err)
	}
}

// A reset link for an account without a password adds a passkey on this device, after a code from the
// account's authenticator app or a recovery code, so the email alone does not take an account that has
// two-factor. A wrong code uses nothing up; "Set a password instead" leads to the usual form.
//
// Covers: U22, V5
func TestE2EAResetLinkGivesAPasskeyBack(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "zelda")
	setEmail(t, "zelda", "zelda@hyrule.example")
	lost := testutil.NewAuthenticator(testIssuer)
	br := newBrowser(t)
	br.mustLogin("zelda")
	codes := addKey(t, br, lost, "Old phone")
	resp := removePassword(t, br, lost)
	wantStatus(t, resp, http.StatusNoContent)
	drain(resp)

	mailbox.Reset()
	anon := newBrowser(t)
	drain(anon.postForm("/forgot", url.Values{"csrf": {anon.csrf()}, "username": {"zelda"}}))
	link := strings.TrimPrefix(linkIn(t, "zelda@hyrule.example", "Reset your password"), "http://guardian.test")
	token, _ := url.Parse(link)

	page := readBody(t, anon.get(link))
	if !strings.Contains(page, "Add a passkey") || !strings.Contains(page, `name="code"`) || !strings.Contains(page, "Set a password instead") {
		t.Fatalf("the reset page of a passkey-only account: %.400s", page)
	}
	if body := readBody(t, anon.get(link+"&password=1")); !strings.Contains(body, "Choose a new password") {
		t.Error("Set a password instead does not show the password form")
	}

	fresh := testutil.NewAuthenticator(testIssuer)
	submit := func(code string) *http.Response {
		t.Helper()
		body := readBody(t, anon.get(link))
		csrf, options, _ := pageParts(t, body)
		m := keyTokenRe.FindStringSubmatch(body)
		if m == nil {
			t.Fatal("no key token on the page")
		}
		cred, err := fresh.Create([]byte(options))
		if err != nil {
			t.Fatal(err)
		}
		fresh.Forget() // the same authenticator again for the next try
		return anon.postForm("/reset", url.Values{"csrf": {csrf}, "token": {token.Query().Get("token")}, "method": {"passkey"},
			"key_token": {html.UnescapeString(m[1])}, "credential": {string(cred)}, "code": {code}})
	}
	if r := submit("wrong-code"); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("a wrong code: %d", r.StatusCode)
	} else {
		drain(r)
	}
	r := submit(codes[0])
	if r.StatusCode != http.StatusSeeOther || r.Header.Get("Location") != "/login?reset=passkey" {
		t.Fatalf("adding a passkey with the link: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	drain(r)
	if _, ok := mailbox.WaitFor("zelda@hyrule.example", "A passkey was added with a reset link"); !ok {
		t.Error("no email about the passkey added with a link")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account_mfa f JOIN account a ON a.id = f.account_id
		WHERE a.username = 'zelda' AND f.type = 'webauthn'`); n != 2 {
		t.Errorf("%d passkeys after the reset, want 2", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'zelda' AND password_hash IS NULL`); n != 1 {
		t.Error("the reset gave the account a password")
	}
	if body := readBody(t, anon.get(link)); !strings.Contains(body, "This link no longer works") {
		t.Error("the link works twice")
	}
}
