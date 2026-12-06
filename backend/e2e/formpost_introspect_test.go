package e2e

import (
	"encoding/base64"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

var hiddenRe = regexp.MustCompile(`<input type="hidden" name="([^"]+)" value="([^"]*)">`)

// With response_mode=form_post the answer is a page that posts code, state and iss to the redirect URI,
// not a redirect with them in the URL; so is an error, also one refusing a request object that asked for
// form_post inside it. The page is not cached.
//
// Covers: M8
func TestE2EFormPostResponseMode(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	b.mustLogin("alice")
	verifier, challenge := newPKCE(t)
	page := func(extra url.Values) (string, map[string]string) {
		t.Helper()
		resp := b.get("/authorize?" + authParams{app: app, state: "st", challenge: challenge, extra: extra}.values().Encode())
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Location") != "" {
			t.Fatalf("form_post answered %d, Location %q", resp.StatusCode, resp.Header.Get("Location"))
		}
		body := readBody(t, resp)
		fields := map[string]string{}
		for _, m := range hiddenRe.FindAllStringSubmatch(body, -1) {
			fields[m[1]] = html.UnescapeString(m[2])
		}
		return body, fields
	}
	body, f := page(url.Values{"response_mode": {"form_post"}})
	if !strings.Contains(body, `action="`+app.RedirectURIs[0]+`"`) || !strings.Contains(body, "data-autosubmit") {
		t.Fatalf("the page does not post to the redirect URI: %.600s", body)
	}
	if f["code"] == "" || f["state"] != "st" || f["iss"] != testIssuer {
		t.Fatalf("posted fields: %v", f)
	}
	if status, raw := tokenRequest(t, app, secret, url.Values{"grant_type": {"authorization_code"}, "code": {f["code"]},
		"redirect_uri": {app.RedirectURIs[0]}, "code_verifier": {verifier}}); status != http.StatusOK {
		t.Errorf("the posted code does not redeem: %d %v", status, raw)
	}
	_, f = page(url.Values{"response_mode": {"form_post"}, "scope": {"openid nope"}})
	if f["error"] != "invalid_scope" || f["state"] != "st" || f["code"] != "" {
		t.Errorf("an error with form_post: %v", f)
	}
	// A request object is refused the way it asked for the answer, though Guardian reads nothing else in it.
	obj := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString([]byte(`{"response_mode":"form_post","state":"ro"}`)) + "."
	_, f = page(url.Values{"request": {obj}})
	if f["error"] != "request_not_supported" || f["state"] != "st" {
		t.Errorf("a request object asking for form_post: %v", f)
	}
}

// An app with a secret asks whether its tokens are still good: active while the sign-in lasts, inactive
// once it ends, for someone else's token, and for anything unknown. Apps without a secret may not ask.
//
// Covers: M9
func TestE2EIntrospection(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true, MachineAPI: true})
	other, otherSecret := testutil.CreateApp(t, "wiki", testutil.AppOptions{FirstParty: true})
	pub, _ := testutil.CreateApp(t, "mobile", testutil.AppOptions{FirstParty: true, Public: true})
	b := newBrowser(t)
	tokens := b.signIn(app, secret, "alice", "openid offline_access")
	introspect := func(a db.App, secret, token string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"token": {token}}
		if secret == "" {
			form.Set("client_id", a.ClientID)
		}
		req, _ := http.NewRequest("POST", pubSrv.URL+"/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if secret != "" {
			req.SetBasicAuth(a.ClientID, secret)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Error("an introspection answer may be cached")
		}
		return resp.StatusCode, decodeMap(t, resp)
	}

	_, m := introspect(app, secret, tokens.Access)
	if m["active"] != true || m["token_type"] != "access_token" || m["client_id"] != app.ClientID || m["sub"] == nil || m["scope"] != "openid offline_access" {
		t.Errorf("a fresh access token: %v", m)
	}
	if tokens.Refresh == "" {
		t.Fatal("no refresh token")
	}
	if _, m = introspect(app, secret, tokens.Refresh); m["active"] != true || m["token_type"] != "refresh_token" {
		t.Errorf("its refresh token: %v", m)
	}
	if _, m = introspect(other, otherSecret, tokens.Access); len(m) != 1 || m["active"] != false {
		t.Errorf("another app's token tells nothing: %v", m)
	}
	if _, m = introspect(app, secret, "not-a-token"); len(m) != 1 || m["active"] != false {
		t.Errorf("an unknown token: %v", m)
	}
	if status, _ := introspect(pub, "", tokens.Access); status != http.StatusUnauthorized {
		t.Errorf("an app without a secret: %d", status)
	}
	if status, _ := introspect(app, "wrong", tokens.Access); status != http.StatusUnauthorized {
		t.Errorf("a wrong secret: %d", status)
	}

	// Its own token, from client_credentials.
	appToken := clientToken(t, app, secret)
	if _, m = introspect(app, secret, appToken); m["active"] != true || m["sub"] != app.ClientID {
		t.Errorf("the app's own token: %v", m)
	}
	testutil.Exec(t, `UPDATE app SET machine_api = FALSE WHERE id = $1`, app.ID)
	if _, m = introspect(app, secret, appToken); m["active"] != false {
		t.Errorf("the app's own token once it may no longer use the machine API: %v", m)
	}

	// Signing out ends the sign-in: the still unexpired access token is no longer good.
	drain(b.logout())
	if _, m = introspect(app, secret, tokens.Access); m["active"] != false {
		t.Errorf("after signing out: %v", m)
	}
	if _, m = introspect(app, secret, tokens.Refresh); m["active"] != false {
		t.Errorf("the refresh token after signing out: %v", m)
	}
}
