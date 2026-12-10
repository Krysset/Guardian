package web

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"guardian/internal/config"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
	"guardian/internal/theme"
)

//go:embed templates/*.html
var templateFiles embed.FS

//go:embed static
var staticFiles embed.FS

// Page is the data for the sign-in pages. Every field is escaped by html/template.
type Page struct {
	Title   string // the browser tab: "<Title> · Guardian"
	Heading string // error pages
	Message string // error pages
	Link    *Link  // error pages: the one way on, if any
	// Reference is the request's trace id, on error pages: what an administrator looks for in the logs.
	Reference string
	// Detail is, on the broken-link page, what exactly was wrong, for the app's developers.
	Detail   string
	Error    string // a message above the form
	CSRF     string
	ReturnTo string // where to continue after this page (only ever an /authorize URL, see httpx.SafeReturnTo)

	// The answer to an app that asked for response_mode=form_post: the page posts these fields to PostTo,
	// the app's registered redirect URI, at once (or with a button without JavaScript).
	// Continue as someone (S8b): where going on as them leads, and the label of signing out instead.
	ContinueTo  string
	SwitchLabel string

	PostTo     string
	PostFields []Field
	AppName    string

	Login       string            // what was typed as the username, kept after an error
	FieldErrors map[string]string // by input name

	Username string // the signed-in account
	App      db.App
	Scopes   []string // what the app will get, one line per scope
	Req      string   // the authorization request, carried through the consent form
	// Confirm makes the consent page a one-click confirmation for a native app that needs no consent.
	Confirm bool
	// RedirectTarget says where a native app's sign-in continues (the consent page shows it).
	RedirectTarget string

	IDTokenHint, ClientID, PostLogoutRedirectURI, State string // the logout request, carried through its form

	Connected, Available []db.App // Home: the apps the user has signed in to, and the others they may use

	Notice string // a confirmation above the form ("We sent a new link.")
	Email  string // the email address typed at sign-up, or a masked address to show
	Token  string // the one-time link's token, carried through the reset form
	Icon   string // result pages: ok, warn or mail
	Change bool   // the check-inbox page: show the form to change the address
	Sent   bool   // the forgot-password page: the link was (or would have been) sent

	Recovery     bool         // S13: asking for a recovery code instead of an authenticator code
	Key          bool         // S14 / S15: a security key instead of a code
	KeyOptions   string       // S1, S14, S15: the WebAuthn options (JSON) for the page's script
	KeyToken     string       // S12: the key dialog's token, beside the link's own Token
	AskCode      bool         // S12: a passkey-only account with an authenticator app or recovery codes
	HasTOTP      bool         // S13: the account has an authenticator app (offer it)
	HasKeys      bool         // S13: the account has security keys (offer them)
	QRCode       template.URL // S15: the QR code, a data: URI that html/template would otherwise refuse
	SecretGroups string       // S15: the secret in groups of four
	Codes        []string     // S16: the recovery codes, shown once

	AskPassword bool // S15 in a step-up: confirm the password before adding the first second factor

	PoW *PoW // the form's proof-of-work puzzle (always on S2 and S10; on S1 after failures)

	Requestable []db.RequestableGroup // S7: the app's groups the user may ask to join

	Steps  *Steps // where a multi-page setup is: "Step 2 of 3"
	StepUp bool   // S13, S15: a signed-in session adding two-factor ("Not now" leaves it signed in)
	// InFlow: S3 is the first step of a sign-in that sets up two-factor, before any session exists.
	InFlow bool
	// Welcome: Home after a sign-up was confirmed ("Your account is ready").
	Welcome bool
}

// Steps is "Step N of Of".
type Steps struct{ N, Of int }

// Link is a button that leads somewhere.
type Link struct{ Label, Href string }

// field is the data of the "password" template.
type field struct{ ID, Autocomplete, Error, Hint string }

// footerLinks are the optional Help and Privacy links in the footer of every page.
var footerLinks struct{ HelpURL, PrivacyURL string }

// requireEmail makes an email address mandatory at sign-up (REQUIRE_EMAIL).
var requireEmail bool

// Configure must be called once at startup, before serving. The configuration is already validated.
func Configure(cfg config.Config) {
	footerLinks.HelpURL = cfg.HelpURL
	footerLinks.PrivacyURL = cfg.PrivacyURL
	requireEmail = cfg.Mail.RequireEmail
	loginLimits = config.DefaultLoginLimits
	if l := cfg.LoginLimits; l.Window > 0 && l.PerAccountAndIP > 0 && l.PerIP > 0 {
		loginLimits = l
	}
}

// RequireEmail reports whether sign-up needs an email address.
func RequireEmail() bool { return requireEmail && mail.Enabled() }

// asset is a static file as served: its bytes (the stylesheet with its links versioned), a gzipped copy when
// that is smaller (text formats), its version (a hash of the bytes) and its type.
type asset struct {
	body, gz []byte
	version  string
	ctype    string
	svg      bool // a theme's SVG: served with a policy that keeps any script in it from running
}

// assets are the files under static/, prepared once. Pages link to /static/<name>?v=<version>, so a file can
// be cached for a year and a new release still loads the new file; the stylesheet's own links (fonts,
// background, logo) are versioned the same way. Unversioned requests get an ETag and answer 304 when
// nothing changed.
var assets = func() map[string]*asset {
	out := map[string]*asset{}
	err := fs.WalkDir(staticFiles, "static", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := staticFiles.ReadFile(p)
		if err != nil {
			return err
		}
		out[path.Base(p)] = &asset{body: b}
		return nil
	})
	if err != nil {
		panic(err)
	}
	version := func(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:6]) }
	for name, a := range out {
		if path.Ext(name) != ".css" {
			a.version = version(a.body)
		}
	}
	for name, a := range out {
		if path.Ext(name) == ".css" {
			css := string(a.body)
			for other, o := range out {
				css = strings.ReplaceAll(css, "url("+other+")", "url("+other+"?v="+o.version+")")
				css = strings.ReplaceAll(css, "url(/static/"+other+")", "url(/static/"+other+"?v="+o.version+")")
			}
			a.body = []byte(css)
			a.version = version(a.body)
		}
		a.ctype = mime.TypeByExtension(path.Ext(name))
		if path.Ext(name) == ".woff2" { // not in Go's built-in table, and the image has no mime.types
			a.ctype = "font/woff2"
		}
		if a.ctype == "" {
			a.ctype = "application/octet-stream"
		}
		switch path.Ext(name) {
		case ".css", ".js", ".svg", ".txt":
			var buf bytes.Buffer
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
			zw.Write(a.body)
			zw.Close()
			if buf.Len() < len(a.body) {
				a.gz = buf.Bytes()
			}
		}
	}
	return out
}()

// themed is the theme's part of /static/: its stylesheets, images, and "favicon" (the theme's or the
// built-in one). Pages read it at each request, so tests can swap the theme.
type themed struct {
	t     *theme.Theme
	files map[string]*asset
}

var current atomic.Pointer[themed]

func init() { SetTheme(theme.Default()) }

// SetTheme makes t the look of the sign-in pages and of /static/theme*.css (server start, and tests).
func SetTheme(t *theme.Theme) {
	files := map[string]*asset{}
	for name, f := range t.Files {
		files[name] = newAsset(f.Body, f.Type, f.SVG)
	}
	files["theme.css"] = newAsset(t.SignInCSS, "text/css; charset=utf-8", false)
	files["theme-ui.css"] = newAsset(t.UICSS, "text/css; charset=utf-8", false)
	if t.Favicon != "" {
		files["favicon"] = files[t.Favicon]
	} else {
		files["favicon"] = assets["favicon.svg"]
	}
	current.Store(&themed{t: t, files: files})
}

// Title is the name Guardian goes by (THEME_TITLE).
func Title() string { return current.Load().t.Title }

// lookupAsset finds a file under /static/: the theme's first, then the built-in ones.
func lookupAsset(name string) (a *asset, generic bool, ok bool) {
	if a, ok := current.Load().files[name]; ok {
		return a, name == "favicon" || name == "theme-ui.css", true
	}
	a, ok = assets[name]
	return a, false, ok
}

func newAsset(body []byte, ctype string, svg bool) *asset {
	sum := sha256.Sum256(body)
	a := &asset{body: body, ctype: ctype, version: hex.EncodeToString(sum[:6]), svg: svg}
	if strings.HasPrefix(ctype, "text/") || svg {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		zw.Write(body)
		zw.Close()
		if buf.Len() < len(body) {
			a.gz = buf.Bytes()
		}
	}
	return a
}

var funcs = template.FuncMap{
	"asset": func(name string) string {
		a, _, ok := lookupAsset(name)
		if !ok {
			panic("unknown static file " + name)
		}
		return "/static/" + name + "?v=" + a.version
	},
	"title": Title,
	// appleIcon is the address of the favicon's 180-pixel copy for iOS, or "" (an SVG favicon has none).
	"appleIcon": func() string {
		t := current.Load()
		if t.t.AppleIcon == "" {
			return ""
		}
		return "/static/" + t.t.AppleIcon + "?v=" + t.files[t.t.AppleIcon].version
	},
	"footer": func() any { return footerLinks },
	// mail reports whether Guardian sends email: the email field, "Forgot password?" and resets need it.
	"mail":         mail.Enabled,
	"requireEmail": RequireEmail,
	"field": func(id, autocomplete, errText, hint string) field {
		return field{ID: id, Autocomplete: autocomplete, Error: errText, Hint: hint}
	},
	// initial is the letter shown in place of an app's logo.
	"initial": func(name string) string {
		r, _ := utf8.DecodeRuneInString(strings.TrimSpace(name))
		if r == utf8.RuneError {
			return "?"
		}
		return string(unicode.ToUpper(r))
	},
}

// pages holds one template set per page: the shared layout plus the page's own "content" (and "bar").
var pages = func() map[string]*template.Template {
	base := template.Must(template.New("").Funcs(funcs).ParseFS(templateFiles, "templates/layout.html"))
	files, err := fs.Glob(templateFiles, "templates/*.html")
	if err != nil {
		panic(err)
	}
	m := map[string]*template.Template{}
	for _, f := range files {
		name := strings.TrimSuffix(path.Base(f), ".html")
		if name == "layout" {
			continue
		}
		m[name] = template.Must(template.Must(base.Clone()).ParseFS(templateFiles, f))
	}
	return m
}()

// contentSecurityPolicy allows only Guardian's own styles, script and images (app logos are uploaded to
// Guardian, so showing one tells no other host who looked). There is no form-action directive on purpose:
// some browsers apply it to the redirect after a POST, which would block the redirect back to the app.
const contentSecurityPolicy = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; frame-ancestors 'none'; base-uri 'none'"

// Render writes the named page with the headers every sign-in page needs.
func Render(w http.ResponseWriter, status int, name string, data Page) {
	if (name == "signup" || (name == "forgot" && !data.Sent)) && data.PoW == nil {
		if p, err := NewPoW(); err != nil {
			slog.Error("failed to make a proof-of-work puzzle", "error", err)
		} else {
			data.PoW = &p
		}
	}
	t, ok := pages[name]
	var buf bytes.Buffer
	err := errors.New("unknown page template")
	if ok {
		err = t.ExecuteTemplate(&buf, "layout", data)
	}
	if err != nil {
		// No page to show the error on: plain text, with the reference. Render has no request, but the
		// trace id is in the answer's header already (httpx.Trace).
		ref := w.Header().Get(httpx.TraceHeader)
		slog.Error("failed to render a page", "page", name, "error", err, "trace_id", ref)
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		http.Error(w, "Something went wrong on our side. Reference: "+ref, http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// Field is a name and value of a hidden form field.
type Field struct{ Name, Value string }

// The error pages (S9) show a heading, the reason's message, the reference (the request's trace id, which
// an administrator finds in the logs) and, for a broken sign-in link, the details its app's developers need.
// They never show anything else technical. Fail is the only way to show one.

// errorHeadings are the error pages' headings by reason code; a code without one gets "Something went wrong".
var errorHeadings = map[string]string{
	fault.BrokenLink.Code:      "The sign-in link is broken",
	fault.SignInExpired.Code:   "Sign-in expired",
	fault.PageFormExpired.Code: "Form expired",
	fault.PageNotFound.Code:    "Page not found",
}

// errorLinks are the one way on from an error page, by reason code.
var errorLinks = map[string]*Link{
	fault.PageNotFound.Code: {"Go to Home", "/"},
	fault.BrokenLink.Code:   {"Go to Home", "/"},
}

// Fail shows the error page of a problem. A server error is logged first, with its cause and stack, under
// the request's trace id.
func Fail(w http.ResponseWriter, r *http.Request, f fault.Failure) {
	p := f.Problem()
	if p.Status >= 500 {
		httpx.LogProblem(r, p, fault.Stack(1))
	}
	failPage(w, r, p)
}

func failPage(w http.ResponseWriter, r *http.Request, p *fault.Problem) {
	heading, ok := errorHeadings[p.Code]
	if !ok {
		heading = "Something went wrong"
	}
	page := Page{Title: heading, Heading: heading, Message: p.Message, Link: errorLinks[p.Code]}
	if p.Code != fault.PageNotFound.Code { // nothing for an administrator to look up about a wrong address
		page.Reference = httpx.TraceID(r.Context())
	}
	if p.Code == fault.BrokenLink.Code {
		page.Detail = p.Detail // for the app's developers: what exactly was wrong with the request
	}
	Render(w, p.Status, "error", page)
}

// ServerError is Fail for a server error with its cause.
func ServerError(w http.ResponseWriter, r *http.Request, err error) {
	Fail(w, r, fault.Internal.From(err))
}

func init() {
	// A panic outside /api/ shows the error page (the panic is logged already).
	httpx.PanicPage = failPage
}

// NotFoundHandler answers unknown addresses with the "Page not found" page.
func NotFoundHandler(w http.ResponseWriter, r *http.Request) { Fail(w, r, fault.PageNotFound) }

// ScopeLines describes what an app will get for each scope, one line each, in the words of the consent page.
// The standard scopes come first, in a fixed order; others follow in the order given.
func ScopeLines(appName string, scopes []db.Scope) []string {
	order := map[string]int{"openid": 1, "profile": 2, "email": 3, "groups": 4, "offline_access": 5}
	scopes = slices.Clone(scopes)
	slices.SortStableFunc(scopes, func(a, b db.Scope) int {
		ra, rb := order[a.Name], order[b.Name]
		if ra == 0 {
			ra = 99
		}
		if rb == 0 {
			rb = 99
		}
		return ra - rb
	})
	lines := make([]string, 0, len(scopes))
	for _, s := range scopes {
		switch s.Name {
		case "openid":
			lines = append(lines, "Who you are (an id that never changes, not your name)")
		case "profile":
			lines = append(lines, "Your name, username, picture, language and time zone")
		case "email":
			lines = append(lines, "Your email address")
		case "groups":
			lines = append(lines, "Your groups that are linked to "+appName)
		case "offline_access":
			lines = append(lines, "Stay signed in while your "+Title()+" session lasts")
		default:
			lines = append(lines, s.Description)
		}
	}
	return lines
}

// serveStatic serves the files under static/. Requests with the current ?v= are cached for a year; others
// for an hour, with an ETag. Text formats go gzipped to browsers that accept it.
func serveStatic(w http.ResponseWriter, r *http.Request) {
	a, generic, ok := lookupAsset(strings.TrimPrefix(r.URL.Path, "/static/"))
	if !ok {
		Fail(w, r, fault.PageNotFound)
		return
	}
	h := w.Header()
	h.Set("Content-Type", a.ctype)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("ETag", `"`+a.version+`"`)
	if a.svg {
		// Shown through <img>, a mask or an icon link no script runs; opened on its own it would, in
		// Guardian's origin, so the policy forbids it.
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	}
	switch {
	case r.URL.Query().Get("v") == a.version:
		h.Set("Cache-Control", "public, max-age=31536000, immutable")
	case generic:
		// The management UI links these without a version: it checks for a new theme at each load.
		h.Set("Cache-Control", "no-cache")
	default:
		h.Set("Cache-Control", "public, max-age=3600")
	}
	body := a.body
	if a.gz != nil {
		h.Set("Vary", "Accept-Encoding")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h.Set("Content-Encoding", "gzip")
			body = a.gz
		}
	}
	if r.Header.Get("If-None-Match") == `"`+a.version+`"` {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}
