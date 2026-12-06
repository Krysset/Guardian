package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/testutil"
)

// A sign-out request with an ID token hint Guardian cannot verify signs the person out after they confirm,
// but sends them nowhere, even to an address registered for the client_id it names (RP-Initiated Logout
// 1.0, section 4): an altered token proves nothing about which app asked.
//
// Covers: M1
func TestE2EAnAlteredLogoutHintSendsNobodyAnywhere(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	tokens := b.signIn(app, secret, "alice", "openid")
	altered := tokens.ID[:len(tokens.ID)-4] + "AAAA"
	q := url.Values{"id_token_hint": {altered}, "client_id": {app.ClientID},
		"post_logout_redirect_uri": {app.PostLogoutRedirectURIs[0]}, "state": {"s"}}
	page := readBody(t, b.get("/logout?"+q.Encode()))
	if !strings.Contains(page, "Sign out of Guardian?") {
		t.Fatalf("an altered hint should ask first: %.300s", page)
	}
	q.Set("csrf", b.csrf())
	resp := b.postForm("/logout", q)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
		t.Errorf("signed out with an altered hint: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	drain(resp)
}
