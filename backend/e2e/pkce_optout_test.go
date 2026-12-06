package e2e

import (
	"net/http"
	"net/url"
	"testing"

	"guardian/internal/testutil"
)

// PKCE is required by default. An administrator may turn it off for an app with a secret, which then
// relies on the nonce, as OIDC Core allows; never for an app without one. A code from a sign-in without
// PKCE is refused when a verifier comes with it (someone replaying it into a sign-in that used PKCE), and a
// challenge that is sent is still checked.
//
// Covers: M10
func TestE2EAnAppWithASecretMayGoWithoutPKCE(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "robbie")
	admin := newBrowser(t)
	admin.mustLogin("robbie")
	made := admin.call("POST", "/api/v1/apps", map[string]any{"name": "oven", "pretty_name": "Oven",
		"redirect_uris": []string{"https://oven.example/callback"}}, 201)["app"].(map[string]any)
	if made["require_pkce"] != true {
		t.Errorf("a new app requires PKCE: %v", made["require_pkce"])
	}
	admin.call("POST", "/api/v1/apps", map[string]any{"name": "phone", "pretty_name": "Phone", "client_type": "public",
		"redirect_uris": []string{"com.example.phone:/cb"}, "require_pkce": false}, 400)
	pub := admin.call("POST", "/api/v1/apps", map[string]any{"name": "phone", "pretty_name": "Phone", "client_type": "public",
		"redirect_uris": []string{"com.example.phone:/cb"}}, 201)["app"].(map[string]any)
	admin.call("PATCH", "/api/v1/apps/"+str(pub["id"]), map[string]any{"require_pkce": false}, 400)
	if m := admin.call("PATCH", "/api/v1/apps/"+str(made["id"]), map[string]any{"require_pkce": false}, 200); m["require_pkce"] != false {
		t.Errorf("turned off: %v", m["require_pkce"])
	}

	testutil.CreateAccount(t, "alice")
	strict, strictSecret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	lax, laxSecret := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true, NoPKCE: true})
	b := newBrowser(t)
	cb := b.authorizeCallback(authParams{app: strict, state: "s", nonce: "n"}.values(), "alice")
	if cb.Query().Get("error") != "invalid_request" {
		t.Errorf("an app that requires PKCE, without it: %s", cb)
	}
	code := func() string {
		t.Helper()
		cb := b.authorizeCallback(authParams{app: lax, state: "s", nonce: "n"}.values(), "alice")
		if cb.Query().Get("code") == "" {
			t.Fatalf("an app that may go without PKCE: %s", cb)
		}
		return cb.Query().Get("code")
	}
	redeem := func(code, verifier string) int {
		t.Helper()
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {lax.RedirectURIs[0]}}
		if verifier != "" {
			form.Set("code_verifier", verifier)
		}
		status, _ := tokenRequest(t, lax, laxSecret, form)
		return status
	}
	if status := redeem(code(), ""); status != http.StatusOK {
		t.Errorf("redeeming without PKCE: %d", status)
	}
	verifier, challenge := newPKCE(t)
	if status := redeem(code(), verifier); status != http.StatusBadRequest {
		t.Errorf("a verifier for a sign-in without PKCE: %d", status)
	}
	// Sent anyway, PKCE is checked.
	cb = b.authorizeCallback(authParams{app: lax, state: "s", challenge: challenge}.values(), "alice")
	if status := redeem(cb.Query().Get("code"), ""); status != http.StatusBadRequest {
		t.Errorf("a sign-in with PKCE redeemed without the verifier: %d", status)
	}
	_ = strictSecret
}
