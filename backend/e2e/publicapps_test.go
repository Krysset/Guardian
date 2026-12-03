package e2e

// What apps without a secret need, native and in the browser (the Mastro requirements, M3 to M7).

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/oidc"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Every refresh replaces the refresh token. A retry with the old one within the grace period gets the same
// new one; after it, the old one ends the sign-in's whole chain, the copy the app holds included.
//
// Covers: M3
func TestE2ERotatingRefreshTokens(t *testing.T) {
	testutil.Reset(t)
	user := testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true})
	b := newBrowser(t)
	tok := b.signIn(app, "", "alice", "openid profile")
	r1 := tok.Refresh
	if r1 == "" {
		t.Fatalf("an app without a secret got no refresh token: %v", tok.Raw)
	}

	refresh := func(token string) (int, map[string]any) {
		t.Helper()
		return refreshRequest(t, app, "", token)
	}
	status, body := refresh(r1)
	r2 := str(body["refresh_token"])
	if status != http.StatusOK || r2 == "" || r2 == r1 {
		t.Fatalf("first refresh: %d, new token %q", status, r2)
	}
	verifyAccessToken(t, app, str(body["access_token"]))

	// A retry after a lost answer: the same new token, and nothing is ended.
	if status, body := refresh(r1); status != http.StatusOK || str(body["refresh_token"]) != r2 {
		t.Fatalf("retry within the grace period: %d, token %q, want %q", status, str(body["refresh_token"]), r2)
	}
	// Several at once, as an app and its widget might: all get the same new token.
	var wg sync.WaitGroup
	got := make([]string, 6)
	for i := range got {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if status, body := refresh(r2); status == http.StatusOK {
				got[i] = str(body["refresh_token"])
			}
		}(i)
	}
	wg.Wait()
	r3 := got[0]
	for _, g := range got {
		if g == "" || g != r3 {
			t.Fatalf("parallel refreshes with one token: %v", got)
		}
	}

	// Past the grace period, the old token is a copy someone else holds: everything from this sign-in ends.
	saved := oidc.RefreshReuseGrace
	oidc.RefreshReuseGrace = 0
	t.Cleanup(func() { oidc.RefreshReuseGrace = saved })
	time.Sleep(10 * time.Millisecond)
	if status, body := refresh(r1); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("an old token after the grace period: %d %v", status, body)
	}
	if status, _ := refresh(r3); status != http.StatusBadRequest {
		t.Error("the current token still works after its chain was ended")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'token.reuse_detected' AND actor_account_id = $1`, user.ID); n != 1 {
		t.Errorf("%d reuse audit entries, want 1", n)
	}
	// The person's Guardian session is untouched: signing in to the app again works.
	again := b.signIn(app, "", "alice", "openid")
	if status, _ := refresh(again.Refresh); status != http.StatusOK {
		t.Error("a new sign-in after the chain ended cannot refresh")
	}
	// Each sign-in is one row, however often it refreshed: no token is kept per refresh.
	if n := testutil.Count(t, `SELECT count(*) FROM refresh_token WHERE account_id = $1`, user.ID); n != 2 {
		t.Errorf("%d refresh rows for two sign-ins", n)
	}
}

// An app without a secret ends its own sign-in with its client_id alone; any token of the chain ends all
// of it. Another app cannot end it.
//
// Covers: M5
func TestE2EAppsWithoutASecretRevokeTheirOwnTokens(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true})
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{Public: true, FirstParty: true})
	b := newBrowser(t)
	tok := b.signIn(app, "", "alice", "openid")
	_, body := refreshRequest(t, app, "", tok.Refresh)
	current := str(body["refresh_token"])

	revoke := func(clientID, token string) int {
		t.Helper()
		resp, err := http.Post(pubSrv.URL+"/revoke", "application/x-www-form-urlencoded",
			strings.NewReader(url.Values{"client_id": {clientID}, "token": {token}}.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		drain(resp)
		return resp.StatusCode
	}
	if revoke(other.ClientID, current) != http.StatusOK {
		t.Fatal("revocation must answer 200 for any token")
	}
	if status, _ := refreshRequest(t, app, "", current); status != http.StatusOK {
		t.Fatal("another app ended this app's token")
	}
	_, body = refreshRequest(t, app, "", current)
	latest := str(body["refresh_token"])
	if revoke(app.ClientID, tok.Refresh) != http.StatusOK { // the first token of the chain
		t.Fatal("revoke failed")
	}
	if status, _ := refreshRequest(t, app, "", latest); status != http.StatusBadRequest {
		t.Error("revoking one token of the chain left the latest working")
	}
}

// Native apps: a loopback IP address on any port, and a private-use scheme in reverse domain form, only for
// apps without a secret.
//
// Covers: M4
func TestE2ENativeAppRedirectURIs(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	testutil.CreateAccount(t, "alice")
	admin := newBrowser(t)
	admin.mustLogin("root")
	create := func(clientType string, uris ...string) (int, map[string]any) {
		t.Helper()
		resp := admin.sendJSON("POST", "/api/v1/apps", map[string]any{"name": "n" + strings.ReplaceAll(time.Now().Format("150405.000000"), ".", ""),
			"pretty_name": "Native", "client_type": clientType, "redirect_uris": uris, "access_rule": "anyone"})
		return resp.StatusCode, decodeMap(t, resp)
	}
	if status, _ := create("public", "mastro://callback"); status != http.StatusBadRequest {
		t.Error("a private-use scheme without a dot was accepted")
	}
	if status, _ := create("confidential", "com.example.mastro:/callback"); status != http.StatusBadRequest {
		t.Error("an app with a secret registered a private-use scheme")
	}
	status, body := create("public", "http://127.0.0.1/callback", "com.example.mastro:/callback")
	if status != http.StatusCreated {
		t.Fatalf("creating a native app: %d %v", status, body)
	}
	app, err := db.GetApp(str(body["app"].(map[string]any)["id"]))
	if err != nil {
		t.Fatal(err)
	}
	admin.call("PATCH", "/api/v1/apps/"+app.ID, map[string]any{"is_first_party": true}, http.StatusOK) // no consent screen
	app.IsFirstParty = true
	if app.RefreshMode != "rotating" {
		t.Errorf("a new app without a secret has refresh mode %q, want rotating", app.RefreshMode)
	}

	b := newBrowser(t)
	_, challenge := newPKCE(t)
	for _, redirect := range []string{"http://127.0.0.1:53111/callback", "com.example.mastro:/callback"} {
		cb := b.authorizeCallback(authParams{app: app, state: "s", challenge: challenge, redirect: redirect}.values(), "alice")
		if cb.Query().Get("code") == "" || !strings.HasPrefix(cb.String(), redirect) {
			t.Errorf("sign-in to %s came back to %s", redirect, cb)
		}
	}
	resp := b.get("/authorize?" + authParams{app: app, state: "s", challenge: challenge, redirect: "http://127.0.0.1:53111/elsewhere"}.values().Encode())
	if resp.StatusCode == http.StatusFound {
		t.Errorf("an unregistered loopback path was accepted: %s", resp.Header.Get("Location"))
	}
	drain(resp)
}

// A browser app calls Guardian from its own origin; other origins cannot read the answers, and cookies are
// never allowed.
//
// Covers: M6
func TestE2EBrowserAppsCallGuardianDirectly(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true,
		RedirectURIs: []string{"https://mastro.example/callback"}})
	testutil.CreateApp(t, "other", testutil.AppOptions{Public: true, RedirectURIs: []string{"https://other.example/cb"}})

	do := func(method, path, origin string, body url.Values, header map[string]string) *http.Response {
		t.Helper()
		var rd *strings.Reader
		if body != nil {
			rd = strings.NewReader(body.Encode())
		} else {
			rd = strings.NewReader("")
		}
		req, _ := http.NewRequest(method, pubSrv.URL+path, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drain(resp)
		if resp.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s %s allows credentials", method, path)
		}
		return resp
	}
	allow := func(r *http.Response) string { return r.Header.Get("Access-Control-Allow-Origin") }

	for _, p := range []string{"/.well-known/openid-configuration", "/jwks.json"} {
		if got := allow(do("GET", p, "https://anyone.example", nil, nil)); got != "*" {
			t.Errorf("%s: allow origin %q, want *", p, got)
		}
	}
	pre := do("OPTIONS", "/userinfo", "https://mastro.example", nil, map[string]string{
		"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"})
	if pre.StatusCode != http.StatusNoContent || allow(pre) != "https://mastro.example" ||
		!strings.Contains(pre.Header.Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Errorf("preflight from the app's origin: %d %v", pre.StatusCode, pre.Header)
	}
	if got := allow(do("OPTIONS", "/token", "https://evil.example", nil, nil)); got != "" {
		t.Errorf("preflight from an unknown origin allowed %q", got)
	}

	b := newBrowser(t)
	tok := b.signIn(app, "", "alice", "openid profile")
	refresh := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok.Refresh}, "client_id": {app.ClientID}}
	if got := allow(do("POST", "/token", "https://other.example", refresh, nil)); got != "" {
		t.Errorf("another app's origin may read this app's tokens: %q", got)
	}
	tok2 := b.signIn(app, "", "alice", "openid profile")
	refresh.Set("refresh_token", tok2.Refresh)
	if got := allow(do("POST", "/token", "https://mastro.example", refresh, nil)); got != "https://mastro.example" {
		t.Errorf("the app's own origin cannot read its tokens: %q", got)
	}
	info := do("GET", "/userinfo", "https://mastro.example", nil, map[string]string{"Authorization": "Bearer " + tok.Access})
	if info.StatusCode != http.StatusOK || allow(info) != "https://mastro.example" {
		t.Errorf("userinfo from the app's origin: %d %q", info.StatusCode, allow(info))
	}
	if got := allow(do("GET", "/userinfo", "https://other.example", nil, map[string]string{"Authorization": "Bearer " + tok.Access})); got != "" {
		t.Errorf("another app's origin may read this app's userinfo: %q", got)
	}
	revoke := url.Values{"client_id": {app.ClientID}, "token": {tok2.Refresh}}
	if got := allow(do("POST", "/revoke", "https://mastro.example", revoke, nil)); got != "https://mastro.example" {
		t.Errorf("revocation from the app's origin: %q", got)
	}
}

// Several servers sharing one app each get the back-channel logout.
//
// Covers: M7
func TestE2EBackChannelLogoutReachesEveryAddress(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	first, tokens1 := startReceiver(t)
	second, tokens2 := startReceiver(t)
	app, secret := testutil.CreateApp(t, "mastro", testutil.AppOptions{FirstParty: true, BackchannelURI: first,
		MoreBackchannelURIs: []string{second}})
	b := newBrowser(t)
	b.signIn(app, secret, "alice", "openid")
	resp := b.logout()
	drain(resp)
	if waitToken(t, tokens1) == "" || waitToken(t, tokens2) == "" {
		t.Error("a server sharing the app was not told")
	}
}

// A native app's sign-in always waits for the person's Continue, which shows where it goes, and works once;
// prompt=none cannot skip it. An app on a claimed https link, and an app with a secret, are not asked; an
// app with a secret matches loopback addresses exactly.
//
// Covers: M4
func TestE2ENativeSignInsAreConfirmed(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	native, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true, FirstParty: true,
		RedirectURIs: []string{"http://127.0.0.1/callback", "com.example.mastro:/callback", "https://mastro.example/callback"}})
	web, webSecret := testutil.CreateApp(t, "web", testutil.AppOptions{FirstParty: true, RedirectURIs: []string{"http://127.0.0.1:4000/cb"}})
	b := newBrowser(t)
	b.signIn(web, webSecret, "alice", "openid") // signed in, so the native request below would otherwise go straight through
	_, challenge := newPKCE(t)
	params := func(redirect, prompt string) url.Values {
		v := authParams{app: native, state: "s", challenge: challenge, redirect: redirect}.values()
		if prompt != "" {
			v.Set("prompt", prompt)
		}
		return v
	}

	resp := b.get("/authorize?" + params("http://127.0.0.1:53111/callback", "").Encode())
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Continue to App mastro?") ||
		!strings.Contains(body, "listening at 127.0.0.1:53111") {
		t.Fatalf("a native sign-in did not ask: %d %.400s", resp.StatusCode, body)
	}
	resp = b.get("/authorize?" + params("com.example.mastro:/callback", "none").Encode())
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=interaction_required") {
		t.Errorf("prompt=none skipped the confirmation: %s", loc)
	}

	// Continue gives a code, once: the confirmation cannot be replayed.
	m := reqFieldRe.FindStringSubmatch(body)
	resp = b.postForm("/consent", url.Values{"csrf": {b.csrf()}, "req": {html.UnescapeString(m[1])}, "decision": {"allow"}})
	drain(resp)
	back := resp.Header.Get("Location")
	resp = b.get(back)
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "http://127.0.0.1:53111/callback?code=") {
		t.Fatalf("after Continue: %s", loc)
	}
	resp = b.get(back)
	drain(resp)
	if resp.StatusCode != http.StatusOK {
		t.Error("a used confirmation gave another code")
	}

	// A claimed https link belongs to the app's domain: no question.
	resp = b.get("/authorize?" + params("https://mastro.example/callback", "").Encode())
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "https://mastro.example/callback?code=") {
		t.Errorf("an https redirect was asked about: %d %s", resp.StatusCode, loc)
	}

	// An app with a secret: its loopback address matches only with its own port.
	_, webChallenge := newPKCE(t)
	resp = b.get("/authorize?" + authParams{app: web, state: "s", challenge: webChallenge, redirect: "http://127.0.0.1:4001/cb"}.values().Encode())
	drain(resp)
	if resp.StatusCode == http.StatusFound {
		t.Errorf("an app with a secret matched another loopback port: %s", resp.Header.Get("Location"))
	}
}

// login_after is sealed: written by hand, it cannot skip the fresh sign-in an app asked for.
//
// Covers: M1
func TestE2EAHandWrittenLoginAfterCannotSkipAFreshSignIn(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	b.signIn(app, secret, "alice", "openid")
	_, challenge := newPKCE(t)
	v := authParams{app: app, state: "s", challenge: challenge}.values()
	v.Set("prompt", "login")
	v.Set("login_after", "1")
	resp := b.get("/authorize?" + v.Encode())
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/login?") {
		t.Errorf("a hand-written login_after skipped prompt=login: %s", loc)
	}
}

// A real login_after is bound to the request it was made for: after a fresh sign-in for one request,
// copying its value onto another request (another state, so another sign-in the app is waiting for) does not
// skip the fresh sign-in that one asked for.
//
// Covers: M1
func TestE2ELoginAfterCountsOnlyForItsRequest(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	b.mustLogin("alice")
	_, challenge := newPKCE(t)
	first := authParams{app: app, state: "first", challenge: challenge, extra: url.Values{"prompt": {"login"}}}.values()
	resp := b.get("/authorize?" + first.Encode())
	drain(resp)
	u, _ := url.Parse(resp.Header.Get("Location"))
	returnTo, _ := url.Parse(u.Query().Get("return_to"))
	sealed := returnTo.Query().Get("login_after")
	lr := b.login("alice", testutil.DefaultPassword, returnTo.String())
	drain(lr)

	other := authParams{app: app, state: "second", challenge: challenge, extra: url.Values{"prompt": {"login"}}}.values()
	other.Set("login_after", sealed)
	resp = b.get("/authorize?" + other.Encode())
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/login?") {
		t.Errorf("another request reused the first one's login_after: %s", loc)
	}
	if final := b.get(returnTo.String()); !strings.Contains(final.Header.Get("Location"), "code=") {
		t.Errorf("the request it was made for: %q", final.Header.Get("Location"))
	} else {
		drain(final)
	}
}

// state and nonce have a size limit, so codes cannot be made a megabyte each.
//
// Covers: M1
func TestE2EStateAndNonceAreLimited(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	b.signIn(app, secret, "alice", "openid")
	_, challenge := newPKCE(t)
	v := authParams{app: app, state: "s", challenge: challenge}.values()
	v.Set("nonce", strings.Repeat("n", 513))
	resp := b.get("/authorize?" + v.Encode())
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "error=invalid_request") || strings.Contains(loc, "code=") {
		t.Errorf("a long nonce: %s", loc)
	}
}
