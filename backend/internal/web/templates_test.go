package web

import (
	"context"
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"guardian/internal/fault"
	db "guardian/internal/store"
	"guardian/internal/trace"
)

const evil = `<script>alert(1)</script>"'>`

func render(t *testing.T, name string, data Page) string {
	t.Helper()
	rec := httptest.NewRecorder()
	Render(rec, 200, name, data)
	if rec.Code != 200 {
		t.Fatalf("%s: status %d: %s", name, rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

func TestEveryPageRendersAndEscapesUntrustedData(t *testing.T) {
	data := Page{
		Title: evil, Heading: evil, Message: evil, Error: evil, CSRF: "tok", ReturnTo: evil, Login: evil,
		FieldErrors: map[string]string{"username": evil, "password": evil, "password2": evil},
		Username:    evil, App: db.App{PrettyName: evil}, Scopes: []string{evil}, Req: evil,
		IDTokenHint: evil, ClientID: evil, PostLogoutRedirectURI: evil, State: evil,
		Notice: evil, Email: evil, Token: evil,
	}
	for name := range pages {
		body := render(t, name, data)
		if strings.Contains(body, "<script>alert") {
			t.Errorf("%s: unescaped <script> in output", name)
		}
		if !strings.Contains(body, "&lt;script&gt;") {
			t.Errorf("%s: untrusted text was not rendered (escaped)", name)
		}
	}
	for _, want := range []string{"login", "signup", "password", "consent", "noaccess", "signout", "signedout", "signedin", "error",
		"inbox", "result", "forgot", "reset", "continueas", "formpost"} {
		if pages[want] == nil {
			t.Errorf("page %q is missing", want)
		}
	}
}

func TestPagesHaveNoInlineStylesOrScripts(t *testing.T) {
	data := Page{CSRF: "tok", Heading: "h", Message: "m", Link: &Link{"Go", "/login"}, Error: "e", Username: "alice",
		App: db.App{PrettyName: "Billing", LogoURL: "https://x.test/l.png"}, Scopes: []string{"a"},
		FieldErrors: map[string]string{"username": "u", "password": "p", "password2": "p2"}}
	for name := range pages {
		body := render(t, name, data)
		for _, bad := range []string{"style=", "<style", "onclick", "javascript:"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q, which the Content-Security-Policy blocks", name, bad)
			}
		}
		if strings.Count(body, "<script") != 1 || !strings.Contains(body, `<script src="/static/guardian.js?v=`) {
			t.Errorf("%s: the only script must be /static/guardian.js", name)
		}
		if !strings.Contains(body, `href="/static/guardian.css?v=`) {
			t.Errorf("%s does not load the stylesheet", name)
		}
	}
}

func TestPagesSendSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	Fail(rec, httptest.NewRequest("GET", "/nope", nil), fault.PageNotFound)
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d", rec.Code)
	}
	h := rec.Header()
	want := map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for k, v := range want {
		if h.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, h.Get(k), v)
		}
	}
	csp := h.Get("Content-Security-Policy")
	for _, directive := range []string{"default-src 'none'", "style-src 'self'", "script-src 'self'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, directive) {
			t.Errorf("CSP %q lacks %q", csp, directive)
		}
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Error("the CSP must not allow inline styles or scripts")
	}
	if strings.Contains(csp, "form-action") {
		t.Error("form-action must not be set: it would block the redirect back to client apps after POST")
	}
	if !strings.HasPrefix(h.Get("Content-Type"), "text/html") {
		t.Errorf("Content-Type = %q", h.Get("Content-Type"))
	}
}

// The error pages show their heading, message and reference, and nothing technical: a server error's cause
// is logged, never shown. Only the broken-link page shows details, for the app's developers.
//
// Covers: V4
func TestErrorPagesNeverShowDetails(t *testing.T) {
	ctx := trace.With(context.Background(), "4bf92f3577b34da6a3ce929d0e0e4736")
	for _, c := range []struct {
		p       *fault.Problem
		heading string
		detail  bool
	}{
		{fault.BrokenLink.With("redirect_uri is not registered"), "The sign-in link is broken", true},
		{fault.SignInExpired.Problem(), "Sign-in expired", false},
		{fault.PageFormExpired.Problem(), "Form expired", false},
		{fault.PageNotFound.Problem(), "Page not found", false},
		{fault.Internal.From(errors.New("pq: secret table broke")).With("saving a code"), "Something went wrong", false},
	} {
		rec := httptest.NewRecorder()
		Fail(rec, httptest.NewRequest("GET", "/x", nil).WithContext(ctx), c.p)
		body := rec.Body.String()
		if rec.Code != c.p.Status || !strings.Contains(body, c.heading) || !strings.Contains(body, template.HTMLEscapeString(c.p.Message)) {
			t.Errorf("%s: status %d, or the heading or message is missing", c.p.Code, rec.Code)
		}
		// Every error page has the reference, except a wrong address: there is nothing to look up.
		if has := strings.Contains(body, "Reference for an administrator: <code>4bf92f3577b34da6a3ce929d0e0e4736</code>"); has == (c.p.Code == fault.PageNotFound.Code) {
			t.Errorf("%s: reference shown %v", c.p.Code, has)
		}
		if strings.Contains(body, "secret table") || strings.Contains(body, "saving a code") {
			t.Errorf("%s: a server error's cause or detail is shown", c.p.Code)
		}
		if got := strings.Contains(body, "Details for the app's developers"); got != c.detail {
			t.Errorf("%s: developer details shown = %v, want %v", c.p.Code, got, c.detail)
		}
	}
}

// Covers: V1
func TestLoginPageStructure(t *testing.T) {
	body := render(t, "login", Page{Title: "Sign in", CSRF: "csrf-token-value", ReturnTo: "/authorize?x=1", Login: "alice"})
	for _, want := range []string{
		`action="/login"`, `method="post"`, `name="csrf" value="csrf-token-value"`, `name="return_to" value="/authorize?x=1"`,
		`type="password"`, `autocomplete="current-password"`, `autocomplete="username"`, `value="alice"`,
		`href="/signup?return_to=%2fauthorize%3fx%3d1"`, "Username or email",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("login page lacks %s", want)
		}
	}
	// Parts of later releases stay out until they work.
	for _, later := range []string{"Forgot password", "security key"} {
		if strings.Contains(body, later) {
			t.Errorf("login page shows %q, which is not built yet", later)
		}
	}
}

// Covers: V3
func TestSignupPageStructure(t *testing.T) {
	body := render(t, "signup", Page{CSRF: "tok", FieldErrors: map[string]string{"password2": "The passwords don't match."}})
	for _, want := range []string{`action="/signup"`, `name="username"`, `name="password"`, `name="password2"`,
		`name="website"`, `autocomplete="new-password"`, "The passwords don&#39;t match.", `aria-invalid="true"`,
		"nowhere else", "hobby project", "Good to know"} {
		if !strings.Contains(body, want) {
			t.Errorf("sign-up page lacks %q", want)
		}
	}
}

// Covers: U1
func TestConsentPageListsScopesAndEscapesHiddenRequest(t *testing.T) {
	body := render(t, "consent", Page{
		Title: "Allow", CSRF: "tok", Username: "alice", Req: `a=1&b="2"`, ReturnTo: "/authorize?a=1",
		App:    db.App{PrettyName: "Billing"},
		Scopes: ScopeLines("Billing", []db.Scope{{Name: "openid"}, {Name: "groups"}, {Name: "custom", Description: "Your invoices"}}),
	})
	for _, want := range []string{"Billing wants to use your Guardian account", "Who you are (an id that never changes, not your name)",
		"Your groups that are linked to Billing", "Your invoices", "alice", ">B<",
		`action="/consent"`, `value="allow"`, `value="deny"`, `&amp;`, `&#34;`, "Not you? Sign out"} {
		if !strings.Contains(body, want) {
			t.Errorf("consent page lacks %q", want)
		}
	}
	if strings.Contains(body, `value="a=1&b="`) {
		t.Error("hidden request field is not attribute-escaped")
	}
}

func TestScopeLinesPutTheStandardScopesFirst(t *testing.T) {
	got := ScopeLines("Billing", []db.Scope{{Name: "custom", Description: "Your invoices"}, {Name: "groups"},
		{Name: "email"}, {Name: "openid"}, {Name: "offline_access"}, {Name: "profile"}})
	want := []string{"Who you are (an id that never changes, not your name)", "Your name, username, picture, language and time zone",
		"Your email address", "Your groups that are linked to Billing", "Stay signed in while your Guardian session lasts",
		"Your invoices"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q", got)
	}
}

// Covers: U6
func TestSignedInPageOffersLogoutForm(t *testing.T) {
	body := render(t, "signedin", Page{Username: "alice", CSRF: "tok"})
	for _, want := range []string{`action="/logout"`, `name="csrf" value="tok"`, "alice"} {
		if !strings.Contains(body, want) {
			t.Errorf("signed-in page lacks %q", want)
		}
	}
}

func TestFooterLinksAreOptional(t *testing.T) {
	defer func() { footerLinks.HelpURL, footerLinks.PrivacyURL = "", "" }()
	if body := render(t, "signedout", Page{}); strings.Contains(body, ">Help<") || strings.Contains(body, ">Privacy<") {
		t.Error("footer links shown without addresses")
	}
	footerLinks.HelpURL, footerLinks.PrivacyURL = "https://example.com/help", "https://example.com/privacy"
	body := render(t, "signedout", Page{})
	if !strings.Contains(body, `href="https://example.com/help"`) || !strings.Contains(body, `href="https://example.com/privacy"`) {
		t.Error("footer links missing")
	}
}

func TestStaticFiles(t *testing.T) {
	for name, a := range assets {
		rec := httptest.NewRecorder()
		serveStatic(rec, httptest.NewRequest("GET", "/static/"+name+"?v="+a.version, nil))
		if rec.Code != 200 || rec.Body.Len() == 0 {
			t.Errorf("%s: status %d", name, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
			t.Errorf("%s: a versioned file must be cached long", name)
		}
		if rec.Header().Get("Content-Type") == "application/octet-stream" {
			t.Errorf("%s: no content type", name)
		}
	}
	rec := httptest.NewRecorder()
	serveStatic(rec, httptest.NewRequest("GET", "/static/guardian.css", nil))
	if strings.Contains(rec.Header().Get("Cache-Control"), "immutable") {
		t.Error("an unversioned request must not be cached for a year")
	}
	// The stylesheet's own links are versioned, so fonts and images are cached for a year too.
	if css := rec.Body.String(); !strings.Contains(css, "url(/static/background.jpg?v="+assets["background.jpg"].version+")") ||
		!strings.Contains(css, "url(figtree-latin.woff2?v=") {
		t.Error("the stylesheet's links are not versioned")
	}
	// Unchanged: 304. Gzip when the browser accepts it.
	req := httptest.NewRequest("GET", "/static/guardian.css", nil)
	req.Header.Set("If-None-Match", rec.Header().Get("ETag"))
	rec = httptest.NewRecorder()
	serveStatic(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Errorf("If-None-Match with the current ETag: %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/static/guardian.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, br")
	rec = httptest.NewRecorder()
	serveStatic(rec, req)
	if rec.Header().Get("Content-Encoding") != "gzip" || rec.Body.Len() >= len(assets["guardian.js"].body) {
		t.Errorf("guardian.js was not gzipped: %v", rec.Header())
	}
	for _, p := range []string{"/static/../templates.go", "/static/nope.css", "/static/"} {
		rec := httptest.NewRecorder()
		serveStatic(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", p, rec.Code)
		}
	}
	for _, name := range []string{"guardian.css", "guardian.js", "background.jpg", "logo-mask.svg", "favicon.svg",
		"figtree-latin.woff2", "figtree-latin-ext.woff2", "figtree-OFL.txt"} {
		if assets[name] == nil {
			t.Errorf("static file %s is missing", name)
		}
	}
}
