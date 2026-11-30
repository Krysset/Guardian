package e2e

// Batch 4 of the fixes from the second security review (2026-11-30): tokens.

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/testutil"
)

// An authorization code that comes back after it was redeemed means someone else has it: the refresh
// tokens it gave are revoked (RFC 6749 4.1.2), for apps with a secret and without one.
//
// Covers: M1, M3
func TestE2EACodeUsedTwiceRevokesWhatItGave(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	withSecret, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	public, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true})
	b := newBrowser(t)

	for name, sec := range map[string]string{"with a secret": secret, "without one": ""} {
		app := withSecret
		if sec == "" {
			app = public
		}
		verifier, challenge := newPKCE(t)
		cb := b.authorizeCallback(authParams{app: app, state: "s", challenge: challenge}.values(), "alice")
		form := url.Values{"grant_type": {"authorization_code"}, "code": {cb.Query().Get("code")},
			"redirect_uri": {app.RedirectURIs[0]}, "code_verifier": {verifier}}
		status, first := tokenRequest(t, app, sec, cloneValues(form))
		if status != http.StatusOK || str(first["refresh_token"]) == "" {
			t.Fatalf("%s: first exchange: %d %v", name, status, first)
		}
		if status, again := tokenRequest(t, app, sec, cloneValues(form)); status != http.StatusBadRequest || again["error"] != "invalid_grant" {
			t.Fatalf("%s: second exchange: %d %v", name, status, again)
		}
		refreshRefused(t, app, sec, str(first["refresh_token"]))
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'token.code_reuse_detected'`); n != 2 {
		t.Errorf("%d code reuses audited, want 2", n)
	}
	// The browser's session, and other sign-ins, are untouched: a new sign-in works at once.
	refreshed(t, withSecret, secret, b.signIn(withSecret, secret, "alice", "openid").Refresh)
}

// A replaced rotating refresh token is remembered while its session lives, so a copy used much later still
// ends the sign-in's tokens instead of being merely unknown.
//
// Covers: M3
func TestE2EALateCopyOfARotatedTokenStillEndsTheSignIn(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true})
	b := newBrowser(t)
	r1 := b.signIn(app, "", "alice", "openid").Refresh
	r2 := refreshed(t, app, "", r1).Refresh
	r3 := refreshed(t, app, "", r2).Refresh
	// Weeks later, by the database's clock.
	testutil.Exec(t, `UPDATE refresh_token SET replaced_at = replaced_at - interval '20 days' WHERE replaced_at IS NOT NULL`)
	if status, body := refreshRequest(t, app, "", r1); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("a late copy: %d %v", status, body)
	}
	refreshRefused(t, app, "", r3)
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'token.reuse_detected'`); n != 1 {
		t.Errorf("%d reuses audited, want 1", n)
	}
}

// A refresh follows changes made since the sign-in: a scope taken from the app, consent narrowed or
// withdrawn, and "Require two-factor" switched on.
//
// Covers: M1, U5
func TestE2ERefreshFollowsTheAppAndConsent(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	refresh := b.signIn(app, secret, "alice", "openid profile email").Refresh
	scopeOf := func(ts tokenSet) string { return str(ts.Raw["scope"]) }
	if got := scopeOf(refreshed(t, app, secret, refresh)); got != "openid profile email" {
		t.Fatalf("scope before any change: %q", got)
	}

	testutil.Exec(t, `DELETE FROM app_scope WHERE app_id = $1 AND scope_name = 'email'`, app.ID)
	ts := refreshed(t, app, secret, refresh)
	if got := scopeOf(ts); got != "openid profile" {
		t.Errorf("scope after the app lost email: %q", got)
	}
	if idClaims(t, ts.ID)["email"] != nil {
		t.Error("the ID token still carries the email")
	}

	// No longer first-party: only what the person agreed to.
	testutil.Exec(t, `UPDATE app SET is_first_party = FALSE WHERE id = $1`, app.ID)
	testutil.Exec(t, `INSERT INTO account_consent (account_id, app_id, scopes)
		SELECT id, $1, '{openid}' FROM account WHERE username = 'alice'`, app.ID)
	if got := scopeOf(refreshed(t, app, secret, refresh)); got != "openid" {
		t.Errorf("scope with consent to openid only: %q", got)
	}
	testutil.Exec(t, `DELETE FROM account_consent WHERE app_id = $1`, app.ID)
	if status, body := refreshRequest(t, app, secret, refresh); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Errorf("refresh without consent: %d %v", status, body)
	}

	// "Require two-factor" switched on after a sign-in without it.
	testutil.Exec(t, `UPDATE app SET is_first_party = TRUE, require_mfa = TRUE WHERE id = $1`, app.ID)
	refreshRefused(t, app, secret, refresh)
}

// Confirming it's you in the account area opens the window for protected changes, but is not a sign-in:
// the OIDC auth_time stays, so an app that asks for a fresh sign-in (max_age) still gets one.
//
// Covers: U16, M1
func TestE2EConfirmingItsYouIsNotASignIn(t *testing.T) {
	testutil.Reset(t)
	alice := testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	refresh := b.signIn(app, secret, "alice", "openid").Refresh
	ageSessions(t, alice.ID)
	before := idClaims(t, refreshed(t, app, secret, refresh).ID)["auth_time"]

	b.call("PATCH", "/api/v1/me", map[string]any{"username": "alice2"}, http.StatusForbidden)
	b.call("POST", "/api/v1/me/reauth", map[string]any{"password": testutil.DefaultPassword}, http.StatusOK)
	b.call("PATCH", "/api/v1/me", map[string]any{"username": "alice2"}, http.StatusOK)

	if after := idClaims(t, refreshed(t, app, secret, refresh).ID)["auth_time"]; after != before {
		t.Errorf("auth_time moved with the reauth: %v, was %v", after, before)
	}
	_, challenge := newPKCE(t)
	resp := b.get("/authorize?" + authParams{app: app, state: "s", challenge: challenge,
		extra: url.Values{"max_age": {"60"}}}.values().Encode())
	drain(resp)
	if !strings.HasPrefix(resp.Header.Get("Location"), "/login?") {
		t.Errorf("max_age=60 after only a reauth went on without a sign-in: %q", resp.Header.Get("Location"))
	}
}

// idClaims returns the claims of an ID token, after checking its signature.
func idClaims(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	return parseJWT(t, token).Claims.(jwt.MapClaims)
}
