package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/api"
	db "guardian/internal/store"
	"guardian/internal/testutil"
	"guardian/sampleapp"
)

// The sample app (package sampleapp), written from docs/INTEGRATION.md alone, against this Guardian: what an
// app has to do works when an app does it.

// sampleEnv is the sample app running against the test Guardian, registered as the local stack registers
// it (guardian apps create, with docker/sampleapp.json's settings).
type sampleEnv struct {
	app      *sampleapp.App
	url      string
	reg      db.App // the registration in Guardian
	secret   string
	readers  string // group ids
	writers  string
	offset   atomic.Int64 // how far the app's clock is ahead, in nanoseconds
	guardian atomic.Bool  // false: the app cannot reach Guardian
}

func (e *sampleEnv) advance(d time.Duration) { e.offset.Add(int64(d)) }

// toGuardian sends the app's calls for the issuer's host to the test server, and fails them while Guardian
// is "down".
type toGuardian struct{ env *sampleEnv }

func (g toGuardian) RoundTrip(r *http.Request) (*http.Response, error) {
	if !g.env.guardian.Load() {
		return nil, errors.New("connection refused (Guardian is down in this test)")
	}
	if r.URL.Host == "guardian.test" {
		u, _ := url.Parse(pubSrv.URL)
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host, r.Host = u.Scheme, u.Host, ""
	}
	return http.DefaultTransport.RoundTrip(r)
}

func startSampleApp(t *testing.T) *sampleEnv {
	t.Helper()
	newTestEnv(t)
	env := &sampleEnv{}
	env.guardian.Store(true)
	var handler atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.Load().(http.Handler).ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	env.url = srv.URL

	reg, err := api.ParseRegistration(t.Context(), []byte(fmt.Sprintf(`{
	  "name": "sampleapp", "pretty_name": "Sample app",
	  "redirect_uris": ["%[1]s/callback"], "post_logout_redirect_uris": ["%[1]s/"],
	  "backchannel_logout_uris": ["%[1]s/backchannel-logout"],
	  "groups": [{"key": "sample-readers", "display_name": "Sample readers"},
	             {"key": "sample-writers", "display_name": "Sample writers"}]}`, srv.URL)))
	if err != nil {
		t.Fatal(err)
	}
	if env.reg, env.secret, err = api.Register(t.Context(), reg); err != nil {
		t.Fatal(err)
	}
	env.readers, env.writers = testutil.GroupID(t, "sample-readers"), testutil.GroupID(t, "sample-writers")

	app, err := sampleapp.New(sampleapp.Config{
		Issuer: testIssuer, ClientID: env.reg.ClientID, ClientSecret: env.secret, URL: srv.URL,
		Permissions: map[string][]string{"sample-readers": {sampleapp.Read}, "sample-writers": {sampleapp.Read, sampleapp.Write}},
		HTTPClient:  &http.Client{Transport: toGuardian{env}, Timeout: 10 * time.Second},
		Now:         func() time.Time { return time.Now().Add(time.Duration(env.offset.Load())) },
	})
	if err != nil {
		t.Fatal(err)
	}
	env.app = app
	handler.Store(http.Handler(app))
	return env
}

// member makes an account in the group.
func (e *sampleEnv) member(t *testing.T, username, groupID string) db.Account {
	t.Helper()
	a := testutil.CreateAccount(t, username)
	if groupID != "" {
		testutil.AddMember(t, groupID, a.ID)
	}
	return a
}

var (
	appCSRFRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	flashRe   = regexp.MustCompile(`role="(?:status|alert)">([^<]*)<`)
)

// visit follows redirects across the app and Guardian like a browser and returns the last page and its URL.
// On the way it signs in as username when Guardian asks, passes two-factor, and allows the consent screen.
func (b *browser) visit(start, username string) (body, at string) {
	b.t.Helper()
	guardian, _ := url.Parse(pubSrv.URL)
	cur, _ := url.Parse(start)
	var lastAuthorize string
	for range 25 {
		if cur.Host == "guardian.test" {
			cur.Scheme, cur.Host = guardian.Scheme, guardian.Host
		}
		onGuardian := cur.Host == guardian.Host
		if onGuardian && cur.Path == "/authorize" {
			lastAuthorize = cur.String()
		}
		resp := b.get(cur.String())
		next := resp.Header.Get("Location")
		switch {
		case resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther:
			drain(resp)
		case onGuardian && resp.StatusCode == http.StatusOK && strings.Contains(cur.Path, "/authorize"):
			page := readBody(b.t, resp)
			m := reqRe.FindStringSubmatch(page)
			if m == nil || !strings.Contains(page, `name="decision"`) {
				return page, cur.String()
			}
			r := b.postForm("/consent", url.Values{"csrf": {b.csrf()}, "req": {html.UnescapeString(m[1])}, "decision": {"allow"}})
			drain(r)
			next = r.Header.Get("Location")
		default:
			return readBody(b.t, resp), cur.String()
		}
		u, err := cur.Parse(next)
		if err != nil {
			b.t.Fatal(err)
		}
		if u.Host == guardian.Host || u.Host == "guardian.test" {
			switch u.Path {
			case "/login":
				b.signIns++
				r := b.login(username, testutil.DefaultPassword, u.Query().Get("return_to"))
				wantStatus(b.t, r, http.StatusSeeOther)
				drain(r)
				if r.Header.Get("Location") == "/mfa" {
					b.passMFA(username)
				}
				u, _ = cur.Parse(u.Query().Get("return_to"))
			case "/mfa":
				b.passMFA(username)
				u, _ = url.Parse(lastAuthorize)
			}
		}
		cur = u
	}
	b.t.Fatalf("too many redirects from %s", start)
	return "", ""
}

// appPost posts one of the app's forms with the CSRF token from its page.
func (b *browser) appPost(e *sampleEnv, path string, v url.Values) *http.Response {
	b.t.Helper()
	page, _ := b.visit(e.url+"/", "")
	m := appCSRFRe.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no CSRF token on the app's page: %.300s", page)
	}
	if v == nil {
		v = url.Values{}
	}
	v.Set("csrf", m[1])
	return b.postForm(e.url+path, v)
}

func flash(page string) string {
	if m := flashRe.FindStringSubmatch(page); m != nil {
		return html.UnescapeString(m[1])
	}
	return ""
}

func signedIn(page string) bool { return strings.Contains(page, "Signed in as") }

// Signing in to the app, and what each group may do there.
//
// Covers: M13, M1
func TestE2ESampleAppSignsInAndMapsGroupsToPermissions(t *testing.T) {
	e := startSampleApp(t)
	e.member(t, "wren", e.writers)
	e.member(t, "rhea", e.readers)
	e.member(t, "otto", "")

	writer := newBrowser(t)
	page, at := writer.visit(e.url+"/login", "wren")
	if at != e.url+"/" || !signedIn(page) || !strings.Contains(page, "You may read and write notes") ||
		!strings.Contains(page, "sample-writers") {
		t.Fatalf("the writer's page at %s: %.600s", at, page)
	}
	drain(writer.appPost(e, "/notes", url.Values{"text": {"Buy milk"}}))
	if page, _ = writer.visit(e.url+"/", ""); !strings.Contains(page, "Buy milk") {
		t.Errorf("the note is not listed: %.600s", page)
	}

	reader := newBrowser(t)
	page, _ = reader.visit(e.url+"/login", "rhea")
	if !strings.Contains(page, "You may read notes") || !strings.Contains(page, "Buy milk") || strings.Contains(page, `action="/notes"`) {
		t.Errorf("the reader's page: %.600s", page)
	}
	drain(reader.appPost(e, "/notes", url.Values{"text": {"Sneaky"}}))
	if page, _ = reader.visit(e.url+"/", ""); flash(page) != "You may not write notes." || len(e.app.Notes()) != 1 {
		t.Errorf("a reader wrote a note: flash %q, notes %v", flash(page), e.app.Notes())
	}

	// Guardian keeps out accounts in neither group (access_rule "groups"): the app never sees them.
	before := e.app.SessionCount()
	outsider := newBrowser(t)
	page, at = outsider.visit(e.url+"/login", "otto")
	if !strings.HasPrefix(at, pubSrv.URL+"/authorize") || e.app.SessionCount() != before {
		t.Errorf("an account in no linked group got in: at %s, %.200s", at, page)
	}

	// The app's forms need its CSRF token.
	resp := writer.postForm(e.url+"/notes", url.Values{"text": {"Forged"}, "csrf": {"nope"}})
	wantStatus(t, resp, http.StatusForbidden)
	drain(resp)
	if len(e.app.Notes()) != 1 {
		t.Error("a form without the app's CSRF token wrote a note")
	}

	// A sign-in the app did not start (no state cookie, or another state) is refused.
	resp = newBrowser(t).get(e.url + "/callback?code=x&state=y")
	wantStatus(t, resp, http.StatusBadRequest)
	drain(resp)
}

// The app's own API checks Guardian's access tokens itself (INTEGRATION.md, section 3).
//
// Covers: M13
func TestE2ESampleAppAPIChecksAccessTokens(t *testing.T) {
	e := startSampleApp(t)
	e.member(t, "wren", e.writers)
	e.member(t, "rhea", e.readers)
	// Signing in to the app once gives the consent the token requests below rely on.
	newBrowser(t).visit(e.url+"/login", "wren")
	newBrowser(t).visit(e.url+"/login", "rhea")
	scope := "openid groups"
	wren := newBrowser(t).signIn(e.reg, e.secret, "wren", scope)
	rhea := newBrowser(t).signIn(e.reg, e.secret, "rhea", scope)

	call := func(method, token, body string) int {
		t.Helper()
		req, _ := http.NewRequest(method, e.url+"/api/notes", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		drain(resp)
		return resp.StatusCode
	}
	if got := call("POST", wren.Access, `{"text": "From the API"}`); got != http.StatusCreated {
		t.Errorf("a writer's POST: %d", got)
	}
	if got := call("GET", rhea.Access, ""); got != http.StatusOK {
		t.Errorf("a reader's GET: %d", got)
	}
	if got := call("POST", rhea.Access, `{"text": "no"}`); got != http.StatusForbidden {
		t.Errorf("a reader's POST: %d, want 403", got)
	}

	// Tokens that must not work.
	other, otherSecret := testutil.CreateApp(t, "other", testutil.AppOptions{FirstParty: true, AccessRule: "anyone"})
	foreign := newBrowser(t).signIn(other, otherSecret, "wren", scope)
	parts := strings.Split(wren.Access, ".")
	forged := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": testIssuer, "aud": e.reg.ClientID,
		"sub": "x", "groups": []string{"sample-writers"}, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()})
	forged.Header["typ"], forged.Header["kid"] = "at+jwt", parseJWT(t, wren.Access).Header["kid"]
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	forgedToken, _ := forged.SignedString(key)
	for name, token := range map[string]string{
		"none":                       "",
		"an ID token":                wren.ID,
		"another app's access token": foreign.Access,
		"a refresh token":            wren.Refresh,
		"an altered payload":         parts[0] + "." + strings.TrimRight(parts[1], "A") + "A." + parts[2],
		"signed by another key":      forgedToken,
	} {
		if got := call("POST", token, `{"text": "no"}`); got != http.StatusUnauthorized {
			t.Errorf("%s: %d, want 401", name, got)
		}
	}
	// An expired one: the app's clock moves past exp (and the leeway).
	e.advance(time.Duration(e.reg.AccessTokenTTL)*time.Second + time.Minute)
	if got := call("GET", wren.Access, ""); got != http.StatusUnauthorized {
		t.Errorf("an expired token: %d, want 401", got)
	}
	if n := len(e.app.Notes()); n != 1 {
		t.Errorf("notes = %d, want 1", n)
	}
}

// Refresh before the access token expires: group changes arrive, invalid_grant ends the session, and
// Guardian being unreachable keeps it for one more token lifetime (INTEGRATION.md, section 4).
//
// Covers: M13
func TestE2ESampleAppRefreshes(t *testing.T) {
	e := startSampleApp(t)
	acct := e.member(t, "rhea", e.readers)
	ttl := time.Duration(e.reg.AccessTokenTTL) * time.Second
	b := newBrowser(t)
	page, _ := b.visit(e.url+"/login", "rhea")
	if !strings.Contains(page, "You may read notes") {
		t.Fatalf("signed in: %.400s", page)
	}

	// Joining a group reaches the app at its next refresh, shortly before the access token expires.
	testutil.AddMember(t, e.writers, acct.ID)
	if page, _ = b.visit(e.url+"/", ""); strings.Contains(page, "read and write") {
		t.Error("the group change arrived before a refresh")
	}
	e.advance(ttl - 20*time.Second)
	if page, _ = b.visit(e.url+"/", ""); !strings.Contains(page, "You may read and write notes") {
		t.Errorf("after the refresh: %.400s", page)
	}

	// Guardian unreachable: still signed in, and told why nothing can be checked; signed out once a whole
	// token lifetime has passed after the token expired.
	e.guardian.Store(false)
	e.advance(ttl)
	if page, _ = b.visit(e.url+"/", ""); !signedIn(page) || !strings.Contains(page, "cannot be reached") {
		t.Errorf("Guardian down for a moment: %.400s", page)
	}
	e.advance(ttl)
	if page, _ = b.visit(e.url+"/", ""); signedIn(page) {
		t.Error("still signed in after Guardian was unreachable for a whole token lifetime")
	}
	e.guardian.Store(true)
	e.offset.Store(0) // Guardian's new tokens would look expired to an app clock this far ahead

	// A refused refresh (the Guardian session ended, without a back-channel logout) ends the app's session.
	b2 := newBrowser(t)
	if page, _ = b2.visit(e.url+"/login", "rhea"); !signedIn(page) {
		t.Fatalf("signed in again: %.300s", page)
	}
	testutil.Exec(t, `UPDATE session SET revoked_at = now() WHERE account_id = $1`, acct.ID)
	e.advance(ttl - 20*time.Second)
	if page, _ = b2.visit(e.url+"/", ""); signedIn(page) {
		t.Error("still signed in after Guardian refused the refresh")
	}
}

// waitSessions waits for back-channel logouts, which Guardian delivers in the background.
func waitSessions(t *testing.T, e *sampleEnv, want int) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if e.app.SessionCount() == want {
			return
		}
	}
	t.Fatalf("app sessions = %d, want %d", e.app.SessionCount(), want)
}

// Back-channel logout ends the app's session at once: when the user signs out at Guardian, and when they
// leave the app's group. The app refuses logout tokens it cannot verify.
//
// Covers: M13, M7
func TestE2ESampleAppTakesBackchannelLogouts(t *testing.T) {
	e := startSampleApp(t)
	acct := e.member(t, "wren", e.writers)
	e.member(t, "rhea", e.readers)
	wren, rhea := newBrowser(t), newBrowser(t)
	wren.visit(e.url+"/login", "wren")
	rhea.visit(e.url+"/login", "rhea")
	waitSessions(t, e, 2)

	drain(wren.logout()) // at Guardian, not in the app
	waitSessions(t, e, 1)
	if page, _ := wren.visit(e.url+"/", ""); signedIn(page) {
		t.Error("still signed in to the app after signing out of Guardian")
	}
	if page, _ := rhea.visit(e.url+"/", ""); !signedIn(page) {
		t.Error("another person's session ended too")
	}

	wren.visit(e.url+"/login", "wren")
	waitSessions(t, e, 2)
	testutil.AdminAccount(t, "boss")
	admin := newBrowser(t)
	admin.mustLogin("boss")
	admin.call("DELETE", members(e.writers, acct.ID), nil, http.StatusNoContent)
	waitSessions(t, e, 1)
	if page, _ := wren.visit(e.url+"/", ""); signedIn(page) {
		t.Error("still signed in to the app after leaving its group")
	}

	// Logout tokens that must be refused.
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	claims := jwt.MapClaims{"iss": testIssuer, "aud": e.reg.ClientID, "iat": time.Now().Unix(), "jti": "j1",
		"sub": acct.ID, "events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}}
	forged := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	forged.Header["typ"] = "logout+jwt"
	forgedToken, _ := forged.SignedString(key)
	idToken := newBrowser(t).signIn(e.reg, e.secret, "rhea", "openid").ID
	for name, token := range map[string]string{"forged": forgedToken, "an ID token": idToken, "none": ""} {
		resp, err := http.PostForm(e.url+"/backchannel-logout", url.Values{"logout_token": {token}})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, resp.StatusCode)
		}
		drain(resp)
	}
	if page, _ := rhea.visit(e.url+"/", ""); !signedIn(page) {
		t.Error("a refused logout token ended a session")
	}
}

// Deleting every note asks for two-factor for that one action (acr_values=mfa), and the app checks acr.
//
// Covers: M13, A31
func TestE2ESampleAppAsksForTwoFactorBeforeDeletingEverything(t *testing.T) {
	e := startSampleApp(t)
	acct := e.member(t, "wren", e.writers)
	testutil.EnableTOTP(t, acct.ID)
	b := newBrowser(t)
	b.mustLogin("wren") // with two-factor: the Guardian session's acr is "mfa"
	// That sign-in was an hour ago: single sign-on into the app must not count it as a fresh confirmation.
	testutil.Exec(t, `UPDATE session SET auth_time = now() - interval '1 hour' WHERE account_id = $1`, acct.ID)
	page, _ := b.visit(e.url+"/login", "wren")
	if !strings.Contains(page, "(asks for two-factor)") || b.signIns != 0 {
		t.Fatalf("after single sign-on the page should say deleting asks for two-factor: %.600s", page)
	}
	drain(b.appPost(e, "/notes", url.Values{"text": {"Keep me?"}}))

	resp := b.appPost(e, "/notes/delete-all", nil)
	wantStatus(t, resp, http.StatusFound)
	drain(resp)
	step := resp.Header.Get("Location")
	if q := mustURL(t, step).Query(); q.Get("acr_values") != "mfa" || q.Get("max_age") != "0" || len(e.app.Notes()) != 1 {
		t.Fatalf("deleting without a fresh two-factor: %q, notes %d", step, len(e.app.Notes()))
	}
	// The step-up: Guardian asks again (password and code, although its session passed two-factor), then
	// the app deletes.
	page, _ = b.visit(step, "wren")
	if b.signIns != 1 || flash(page) != "Deleted every note." || len(e.app.Notes()) != 0 {
		t.Errorf("after two-factor: signed in again %d times, flash %q, notes %d", b.signIns, flash(page), len(e.app.Notes()))
	}

	// Confirmed a moment ago: no second step-up within five minutes; after that, one again.
	drain(b.appPost(e, "/notes", url.Values{"text": {"Again"}}))
	resp = b.appPost(e, "/notes/delete-all", nil)
	drain(resp)
	if resp.Header.Get("Location") != "/" || len(e.app.Notes()) != 0 {
		t.Errorf("a second delete right after: %q", resp.Header.Get("Location"))
	}
	drain(b.appPost(e, "/notes", url.Values{"text": {"Stay"}}))
	e.advance(6 * time.Minute)
	resp = b.appPost(e, "/notes/delete-all", nil)
	drain(resp)
	if q := mustURL(t, resp.Header.Get("Location")).Query(); q.Get("max_age") != "0" {
		t.Errorf("six minutes later: %q, want another step-up", resp.Header.Get("Location"))
	}
	e.offset.Store(0)

	// That step-up is abandoned. A later sign-in, even one a link from another site starts, deletes
	// nothing: the deletion went with the abandoned sign-in alone.
	b.visit(e.url+"/login?step_up=1", "wren")
	if n := len(e.app.Notes()); n != 1 {
		t.Errorf("an abandoned step-up's deletion ran later: notes %d", n)
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// Signing out of the app signs out of Guardian too (end_session_endpoint with id_token_hint), and comes back.
//
// Covers: M13
func TestE2ESampleAppSignsOutThroughGuardian(t *testing.T) {
	e := startSampleApp(t)
	acct := e.member(t, "wren", e.writers)
	b := newBrowser(t)
	b.visit(e.url+"/login", "wren")
	page, at := b.visit(e.url+"/", "")
	if !signedIn(page) {
		t.Fatal("not signed in")
	}
	resp := b.appPost(e, "/logout", nil)
	drain(resp)
	page, at = b.visit(resp.Header.Get("Location"), "")
	if at != e.url+"/" || signedIn(page) || e.app.SessionCount() != 0 {
		t.Errorf("after signing out: at %s, sessions %d: %.300s", at, e.app.SessionCount(), page)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM session WHERE account_id = $1 AND revoked_at IS NULL`, acct.ID); n != 0 {
		t.Errorf("Guardian sessions still open: %d", n)
	}
}
