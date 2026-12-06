package e2e

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/testutil"
)

// login_hint fills in the sign-in page, alike for an account that exists and one that does not; whoever
// signs in there goes on to the app as themselves. Someone else already signed in is asked whether to
// continue as themselves (the hint is then dropped) or to sign out and sign in as the one expected; the signed-in account itself, named by username or email in any case, goes
// straight on; a silent request answers login_required.
//
// Covers: M11
func TestE2ELoginHint(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	testutil.CreateAccount(t, "bob")
	setEmail(t, "alice", "alice@example.test")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	_, challenge := newPKCE(t)
	authorize := func(b *browser, hint string, extra url.Values) *http.Response {
		t.Helper()
		v := authParams{app: app, state: "s", challenge: challenge, extra: extra}.values()
		v.Set("login_hint", hint)
		return b.get("/authorize?" + v.Encode())
	}

	anon := newBrowser(t)
	for _, hint := range []string{"bob", "nobody-here"} {
		resp := authorize(anon, hint, nil)
		drain(resp)
		page := readBody(t, anon.get(resp.Header.Get("Location")))
		if !strings.Contains(page, `value="`+hint+`"`) {
			t.Errorf("the sign-in page does not fill in %q: %.400s", hint, page)
		}
	}

	// Signing in as someone else on the page the hint filled in is the person's choice: on to the app.
	resp := authorize(anon, "bob", nil)
	drain(resp)
	returnTo, _ := url.Parse(resp.Header.Get("Location"))
	resp = anon.login("alice", testutil.DefaultPassword, returnTo.Query().Get("return_to"))
	drain(resp)
	resp = anon.get(resp.Header.Get("Location"))
	drain(resp)
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "code=") {
		t.Errorf("signed in as alice on the page that asked for bob: %d %s", resp.StatusCode, loc)
	}

	b := newBrowser(t)
	b.mustLogin("alice")
	for _, hint := range []string{"alice", "ALICE@example.test"} {
		resp := authorize(b, hint, nil)
		drain(resp)
		if loc := resp.Header.Get("Location"); !strings.Contains(loc, "code=") {
			t.Errorf("a hint naming the signed-in account (%s): %s", hint, loc)
		}
	}
	resp = authorize(b, "bob", nil)
	page := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "Continue as alice?") || !strings.Contains(page, "Sign out and sign in as bob") {
		t.Fatalf("someone else signed in: %d %.500s", resp.StatusCode, page)
	}
	cont := html.UnescapeString(between(page, `<a class="button" href="`, `"`))
	if strings.Contains(cont, "login_hint") {
		t.Errorf("continuing keeps the hint, and would ask again: %s", cont)
	}
	if resp := b.get(cont); !strings.Contains(resp.Header.Get("Location"), "code=") {
		t.Errorf("continue as alice: %s", resp.Header.Get("Location"))
	} else {
		drain(resp)
	}
	resp = authorize(b, "bob", url.Values{"prompt": {"none"}})
	drain(resp)
	if u, _ := url.Parse(resp.Header.Get("Location")); u == nil || u.Query().Get("error") != "login_required" {
		t.Errorf("a silent request for someone else: %s", resp.Header.Get("Location"))
	}
}

// prompt=create goes to sign-up and on to the app with the new account; someone signed in is asked first;
// create cannot be combined with none; discovery lists it.
//
// Covers: M12
func TestE2EPromptCreate(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	_, challenge := newPKCE(t)
	v := authParams{app: app, state: "s", challenge: challenge, extra: url.Values{"prompt": {"create"}}}.values()

	anon := newBrowser(t)
	resp := anon.get("/authorize?" + v.Encode())
	drain(resp)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if loc.Path != "/signup" || strings.Contains(loc.Query().Get("return_to"), "prompt=create") {
		t.Fatalf("prompt=create: %s", resp.Header.Get("Location"))
	}
	signed := anon.postForm("/signup", url.Values{"csrf": {anon.csrf()}, "username": {"zelda"}, "password": {testutil.DefaultPassword},
		"password2": {testutil.DefaultPassword}, "return_to": {loc.Query().Get("return_to")}})
	drain(signed)
	next := signed.Header.Get("Location")
	for i := 0; i < 3 && next != "" && !strings.Contains(next, "code="); i++ {
		r := anon.get(next)
		drain(r)
		next = r.Header.Get("Location")
	}
	if !strings.Contains(next, "code=") {
		t.Errorf("after sign-up, on to the app: %q", next)
	}

	b := newBrowser(t)
	b.mustLogin("alice")
	page := readBody(t, b.get("/authorize?"+v.Encode()))
	if !strings.Contains(page, "Continue as alice?") || !strings.Contains(page, "Sign out and create an account") {
		t.Errorf("signed in, prompt=create: %.400s", page)
	}

	v.Set("prompt", "create none")
	resp = anon.get("/authorize?" + v.Encode())
	drain(resp)
	if u, _ := url.Parse(resp.Header.Get("Location")); u == nil || u.Query().Get("error") != "invalid_request" {
		t.Errorf("create with none: %s", resp.Header.Get("Location"))
	}
	disc := decodeMap(t, anon.get("/.well-known/openid-configuration"))
	if vals, _ := disc["prompt_values_supported"].([]any); len(vals) != 4 || vals[3] != "create" {
		t.Errorf("prompt_values_supported: %v", disc["prompt_values_supported"])
	}
}

func between(s, start, end string) string {
	_, after, ok := strings.Cut(s, start)
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(after, end)
	return v
}
