package e2e

import (
	"html"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"guardian/internal/server"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Every form on the sign-in pages refuses a post without its CSRF token, or with a wrong one, and the post
// changes nothing: no session, account, password, code, consent, request, second factor or email link. Each
// form is reached in the state it needs (signed in, half-way through two-factor, holding an email link), so
// the refusal is the CSRF check's and not an earlier redirect. The list of forms comes from the router: a new
// POST route fails this test until it is added here.
//
// Covers: V4
func TestE2EEveryFormRefusesAPostWithoutItsToken(t *testing.T) {
	// Not forms of Guardian's pages: the OIDC request itself and the endpoints apps call server to server.
	notForms := map[string]bool{"/authorize": true, "/token": true, "/revoke": true, "/introspect": true, "/userinfo": true}
	type form struct {
		// refused is the answer to a post without a valid token: 403, or a redirect back where the form was.
		refused func(resp *http.Response) bool
		// prepare reaches the form's state and returns the browser, the fields (all valid but the token) and a
		// check that nothing happened.
		prepare func(t *testing.T) (*browser, url.Values, func(t *testing.T))
	}
	forbidden := func(resp *http.Response) bool { return resp.StatusCode == http.StatusForbidden }
	backTo := func(prefix string) func(*http.Response) bool {
		return func(resp *http.Response) bool {
			return resp.StatusCode == http.StatusSeeOther && strings.HasPrefix(resp.Header.Get("Location"), prefix)
		}
	}
	noSession := func(br *browser) func(t *testing.T) {
		return func(t *testing.T) {
			if br.cookie("guardian_session") != "" {
				t.Error("a session was started")
			}
		}
	}
	passwordStillWorks := func(username string) func(t *testing.T) {
		return func(t *testing.T) {
			resp := newBrowser(t).login(username, testutil.DefaultPassword, "")
			if resp.StatusCode != http.StatusSeeOther {
				t.Errorf("the old password no longer signs in: %d", resp.StatusCode)
			}
			drain(resp)
		}
	}
	tokens := func() int { return testutil.Count(t, `SELECT count(*) FROM account_token`) }
	twoFactorFlow := func(t *testing.T, username string) *browser {
		acct := testutil.CreateAccount(t, username)
		testutil.EnableTOTP(t, acct.ID)
		br := newBrowser(t)
		resp := br.login(username, testutil.DefaultPassword, "")
		if resp.Header.Get("Location") != "/mfa" {
			t.Fatalf("sign-in did not ask for two-factor: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		drain(resp)
		return br
	}

	forms := map[string]form{
		"/login": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "lena")
			br := newBrowser(t)
			return br, url.Values{"username": {"lena"}, "password": {testutil.DefaultPassword}}, noSession(br)
		}},
		"/login/passkey": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := newBrowser(t)
			return br, url.Values{"token": {"x"}, "credential": {"{}"}}, noSession(br)
		}},
		"/signup": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := newBrowser(t)
			return br, url.Values{"username": {"newcomer"}, "password": {"long-enough-pw-1"}, "password2": {"long-enough-pw-1"}},
				func(t *testing.T) {
					if testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'newcomer'`) != 0 {
						t.Error("an account was created")
					}
				}
		}},
		"/password": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "paula")
			br := newBrowser(t)
			br.mustLogin("paula")
			return br, url.Values{"password": {"another-long-pw-2"}, "password2": {"another-long-pw-2"}}, passwordStillWorks("paula")
		}},
		"/signup/inbox": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := newBrowser(t)
			resp := signupForm(br, "ines", "ines@inbox.example", "")
			if !strings.HasPrefix(resp.Header.Get("Location"), "/signup/inbox") {
				t.Fatalf("sign-up with an address did not wait for it: %d %s", resp.StatusCode, resp.Header.Get("Location"))
			}
			drain(resp)
			before := tokens()
			return br, url.Values{"action": {"change"}, "email": {"other@inbox.example"}}, func(t *testing.T) {
				if tokens() != before {
					t.Error("a new link was made")
				}
			}
		}},
		"/confirm": {backTo("/confirm?token="), func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := newBrowser(t)
			drain(signupForm(br, "conny", "conny@inbox.example", ""))
			link := linkIn(t, "conny@inbox.example", "Confirm")
			u, _ := url.Parse(link)
			return br, url.Values{"token": {u.Query().Get("token")}}, func(t *testing.T) {
				// The link was not used up: confirming it properly still works.
				resp := br.confirm(link)
				if resp.StatusCode != http.StatusSeeOther {
					t.Errorf("the link no longer confirms: %d", resp.StatusCode)
				}
				drain(resp)
			}
		}},
		"/forgot": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "fred")
			setEmail(t, "fred", "fred@inbox.example")
			before := tokens()
			return newBrowser(t), url.Values{"username": {"fred"}}, func(t *testing.T) {
				if tokens() != before {
					t.Error("a reset link was made")
				}
			}
		}},
		"/reset": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "rita")
			setEmail(t, "rita", "rita@inbox.example")
			br := newBrowser(t)
			drain(br.postForm("/forgot", url.Values{"csrf": {br.csrf()}, "username": {"rita"}}))
			u, _ := url.Parse(linkIn(t, "rita@inbox.example", "Reset"))
			return br, url.Values{"token": {u.Query().Get("token")}, "password": {"another-long-pw-2"}, "password2": {"another-long-pw-2"}},
				passwordStillWorks("rita")
		}},
		"/mfa": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := twoFactorFlow(t, "mona")
			return br, url.Values{"code": {testutil.TOTPCode(t, testutil.AccountID(t, "mona"))}}, noSession(br)
		}},
		"/mfa/cancel": {backTo("/login"), func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			br := twoFactorFlow(t, "carl")
			return br, url.Values{}, func(t *testing.T) {
				br.passMFA("carl") // the sign-in was not cancelled: it still completes
			}
		}},
		"/mfa/setup": {backTo("/mfa/setup"), func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			acct := testutil.CreateAccount(t, "sam")
			testutil.AddMember(t, testutil.GroupID(t, db.AdminGroupKey), acct.ID)
			br := newBrowser(t)
			resp := br.login("sam", testutil.DefaultPassword, "")
			if resp.Header.Get("Location") != "/mfa/setup" {
				t.Fatalf("an administrator without two-factor was not sent to set it up: %s", resp.Header.Get("Location"))
			}
			drain(resp)
			page := readBody(t, br.get("/mfa/setup"))
			token := html.UnescapeString(tokenRe.FindStringSubmatch(page)[1])
			return br, url.Values{"step": {"scan"}, "token": {token}, "code": {"123456"}}, func(t *testing.T) {
				if testutil.Count(t, `SELECT count(*) FROM account_mfa WHERE account_id = $1`, acct.ID) != 0 {
					t.Error("a second factor was saved")
				}
			}
		}},
		"/request-access": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "rick")
			app, _ := testutil.CreateApp(t, "askable", testutil.AppOptions{AccessRule: "groups"})
			testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE id = $1`, app.ID)
			br := newBrowser(t)
			br.mustLogin("rick")
			return br, url.Values{"app": {app.ID}, "message": {"please"}}, func(t *testing.T) {
				if testutil.Count(t, `SELECT count(*) FROM access_request`) != 0 {
					t.Error("a request was made")
				}
			}
		}},
		"/consent": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "cora")
			app, _ := testutil.CreateApp(t, "outside", testutil.AppOptions{Scopes: []string{"openid", "email"}})
			br := newBrowser(t)
			br.mustLogin("cora")
			_, ch := newPKCE(t)
			page := readBody(t, br.get("/authorize?"+authParams{app: app, scope: "openid email", state: "s", challenge: ch}.values().Encode()))
			m := reqRe.FindStringSubmatch(page)
			if m == nil {
				t.Fatalf("no consent page: %.300s", page)
			}
			return br, url.Values{"req": {html.UnescapeString(m[1])}, "decision": {"allow"}}, func(t *testing.T) {
				if testutil.Count(t, `SELECT count(*) FROM account_consent`)+testutil.Count(t, `SELECT count(*) FROM authorization_code`) != 0 {
					t.Error("consent was stored or a code issued")
				}
			}
		}},
		"/logout": {forbidden, func(t *testing.T) (*browser, url.Values, func(*testing.T)) {
			testutil.CreateAccount(t, "liam")
			br := newBrowser(t)
			br.mustLogin("liam")
			return br, url.Values{}, func(t *testing.T) {
				resp := br.get("/api/v1/me")
				if resp.StatusCode != http.StatusOK {
					t.Errorf("the session ended: %d", resp.StatusCode)
				}
				drain(resp)
			}
		}},
	}

	var routes []string
	chi.Walk(server.PublicRouter().(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		if method == http.MethodPost && !notForms[route] && !strings.HasPrefix(route, "/api/") {
			routes = append(routes, route)
		}
		return nil
	})
	sort.Strings(routes)
	if len(routes) < len(forms) {
		t.Fatalf("walked only %d form routes: %v", len(routes), routes)
	}
	for _, route := range routes {
		f, ok := forms[route]
		if !ok {
			t.Errorf("POST %s is not checked here: add it to this test", route)
			continue
		}
		for _, token := range []string{"", strings.Repeat("z", 43)} {
			name := strings.TrimPrefix(route, "/") + map[bool]string{true: " without a token", false: " with a wrong token"}[token == ""]
			t.Run(name, func(t *testing.T) {
				newTestEnv(t)
				br, fields, unchanged := f.prepare(t)
				br.csrf() // the browser holds a valid CSRF cookie: only the form's token is missing or wrong
				if token != "" {
					fields.Set("csrf", token)
				}
				resp := br.postForm(route, fields)
				if !f.refused(resp) {
					t.Errorf("POST %s: %d %s", route, resp.StatusCode, resp.Header.Get("Location"))
				}
				drain(resp)
				unchanged(t)
			})
		}
	}
}

// The consent form carries the whole authorization request back, so it is checked again when posted: without
// a session it says the sign-in took too long, a damaged request is a broken link, and a request changed to send the
// answer to an address the app did not register is refused without going there.
//
// Covers: U1
func TestE2EAConsentPostIsCheckedAgain(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "cora")
	app, _ := testutil.CreateApp(t, "outside", testutil.AppOptions{Scopes: []string{"openid", "email"}})
	br := newBrowser(t)
	br.mustLogin("cora")
	_, ch := newPKCE(t)
	page := readBody(t, br.get("/authorize?"+authParams{app: app, scope: "openid email", state: "s", challenge: ch}.values().Encode()))
	req := html.UnescapeString(reqRe.FindStringSubmatch(page)[1])
	post := func(b *browser, req string) *http.Response {
		return b.postForm("/consent", url.Values{"csrf": {b.csrf()}, "req": {req}, "decision": {"allow"}})
	}

	anon := newBrowser(t)
	resp := post(anon, req)
	if body := readBody(t, resp); resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "took too long") {
		t.Errorf("consent without a session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	resp = post(br, "%zz")
	wantStatus(t, resp, http.StatusBadRequest)
	drain(resp)

	q, _ := url.ParseQuery(req)
	q.Set("redirect_uri", "https://evil.example/steal")
	resp = post(br, q.Encode())
	if loc := resp.Header.Get("Location"); strings.Contains(loc, "evil.example") || resp.StatusCode == http.StatusSeeOther {
		t.Errorf("a changed redirect_uri was followed: %d %s", resp.StatusCode, loc)
	}
	drain(resp)
	if testutil.Count(t, `SELECT count(*) FROM account_consent`) != 0 {
		t.Error("consent was stored for a refused request")
	}
}
