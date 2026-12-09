// Package sampleapp is a minimal app that signs in through Guardian, written from docs/INTEGRATION.md alone
// with the standard library and a JWT library. It imports nothing of Guardian's (a test checks), so it shows
// what any app has to do. The local stack runs it (docker-compose.yml) and the end-to-end tests drive it.
//
// It is a shared list of notes:
//
//   - Sign-in: the authorization code flow with PKCE, state and nonce, and the ID token checked.
//   - Permissions come from groups: Config.Permissions maps group keys to what members may do.
//   - Its own API (/api/notes) checks Guardian's access tokens itself, against the JWKS. The pages use the
//     same check with the session's access token.
//   - Refresh before the access token expires: invalid_grant ends the session; Guardian being unreachable
//     keeps it for one more token lifetime.
//   - Back-channel logout drops the sessions of the Guardian session that ended.
//   - Deleting every note asks for two-factor for that one action (acr_values=mfa), checked in the ID token.
//   - Sign-out ends the Guardian session too (end_session_endpoint with id_token_hint).
//   - Its forms carry its own CSRF token.
package sampleapp

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Permissions.
const (
	Read  = "notes.read"
	Write = "notes.write"
)

// stepUpFor is how long a confirmation with two-factor counts for deleting every note.
const stepUpFor = 5 * time.Minute

// Config is the app's configuration.
type Config struct {
	Issuer       string // Guardian's issuer URL
	ClientID     string
	ClientSecret string
	URL          string              // where browsers reach this app, such as http://localhost:3007
	Permissions  map[string][]string // group key -> permissions of its members
	HTTPClient   *http.Client        // for calls to Guardian; nil means a client with a 10-second timeout
	Now          func() time.Time    // nil means time.Now; tests move the app's clock
	Logger       *slog.Logger        // nil means slog.Default()
}

// Note is one note.
type Note struct {
	ID      int       `json:"id"`
	Text    string    `json:"text"`
	Author  string    `json:"author"` // the author's name when they wrote it
	Created time.Time `json:"created"`
}

// App is the app: an http.Handler.
type App struct {
	cfg  Config
	log  *slog.Logger
	p    *provider
	mux  *http.ServeMux
	base *url.URL

	mu       sync.Mutex
	sessions map[string]*session // by cookie value
	logins   map[string]*login   // sign-ins under way, by cookie value
	notes    []Note
	nextNote int
	seenJTIs map[string]time.Time // logout tokens already used
}

// session is a signed-in browser.
type session struct {
	id, csrf string
	sub      string // who: compare sub, never names (INTEGRATION.md, section 3)
	name     string
	sid      string // the Guardian session, for back-channel logout
	groups   []string

	mu              sync.Mutex // one refresh at a time
	idToken, access string
	refresh         string
	expires         time.Time     // of the access token
	lifetime        time.Duration // of an access token
	mfaAt           time.Time     // when the person last signed in with two-factor (auth_time), for deleting every note
	flash           string
}

// login is a sign-in under way: what the callback checks.
type login struct {
	state, nonce, verifier string
	stepUp                 string // the session asking for two-factor, or ""
	action                 string // what a step-up was started for (actionDeleteAll), or ""
	created                time.Time
}

// New makes the app.
func New(cfg Config) (*App, error) {
	base, err := url.Parse(strings.TrimSuffix(cfg.URL, "/"))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return nil, errors.New("sampleapp: URL must be an http or https address")
	}
	if cfg.Issuer == "" || cfg.ClientID == "" || cfg.ClientSecret == "" {
		return nil, errors.New("sampleapp: Issuer, ClientID and ClientSecret are required")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	a := &App{
		cfg: cfg, log: cfg.Logger, base: base,
		p:        &provider{issuer: cfg.Issuer, clientID: cfg.ClientID, clientSecret: cfg.ClientSecret, client: cfg.HTTPClient, now: cfg.Now},
		sessions: map[string]*session{}, logins: map[string]*login{}, seenJTIs: map[string]time.Time{},
	}
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", a.home)
	m.HandleFunc("GET /login", a.startLogin)
	m.HandleFunc("GET /callback", a.callback)
	m.HandleFunc("POST /notes", a.addNote)
	m.HandleFunc("POST /notes/delete-all", a.deleteAll)
	m.HandleFunc("POST /logout", a.logout)
	m.HandleFunc("POST /backchannel-logout", a.backchannelLogout)
	m.HandleFunc("GET /api/notes", a.apiList)
	m.HandleFunc("POST /api/notes", a.apiAdd)
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	a.mux = m
	return a, nil
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' "+a.p.issuer+"; frame-ancestors 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	a.mux.ServeHTTP(w, r)
}

// ---- Permissions ----------------------------------------------------------------------------------------

// may says whether members of these groups have the permission.
func (a *App) may(groups []string, perm string) bool {
	for _, g := range groups {
		if slices.Contains(a.cfg.Permissions[g], perm) {
			return true
		}
	}
	return false
}

// grant is who an access token is for and what they may do.
type grant struct {
	sub    string
	groups []string
}

// checkAccess checks an access token the way the API does: signature against the JWKS, iss, aud, exp and
// typ at+jwt (INTEGRATION.md, section 3), and the permission from its groups. status is 401 for a bad
// token and 403 for a good one without the permission.
func (a *App) checkAccess(ctx context.Context, token, perm string) (grant, int, error) {
	c, err := a.p.verify(ctx, token, typAccess)
	if err != nil {
		return grant{}, http.StatusUnauthorized, err
	}
	g := grant{sub: claimString(c, "sub"), groups: claimStrings(c, "groups")}
	if g.sub == "" {
		return grant{}, http.StatusUnauthorized, errors.New("no sub")
	}
	if !a.may(g.groups, perm) {
		return g, http.StatusForbidden, errors.New("missing permission " + perm)
	}
	return g, http.StatusOK, nil
}

// ---- The API --------------------------------------------------------------------------------------------

func (a *App) bearer(w http.ResponseWriter, r *http.Request, perm string) (grant, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="notes"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return grant{}, false
	}
	g, status, err := a.checkAccess(r.Context(), token, perm)
	switch status {
	case http.StatusOK:
		return g, true
	case http.StatusForbidden:
		w.Header().Set("WWW-Authenticate", `Bearer realm="notes", error="insufficient_scope"`)
		writeJSON(w, status, map[string]string{"error": "insufficient_scope"})
	default:
		a.log.Info("access token refused", "error", err)
		w.Header().Set("WWW-Authenticate", `Bearer realm="notes", error="invalid_token"`)
		writeJSON(w, status, map[string]string{"error": "invalid_token"})
	}
	return grant{}, false
}

func (a *App) apiList(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.bearer(w, r, Read); ok {
		writeJSON(w, http.StatusOK, map[string]any{"notes": a.listNotes()})
	}
}

func (a *App) apiAdd(w http.ResponseWriter, r *http.Request) {
	g, ok := a.bearer(w, r, Write)
	if !ok {
		return
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&body); err != nil || !validNote(body.Text) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text must be 1-500 characters"})
		return
	}
	writeJSON(w, http.StatusCreated, a.storeNote(body.Text, g.sub))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// ---- Notes ----------------------------------------------------------------------------------------------

func validNote(text string) bool {
	n := len([]rune(strings.TrimSpace(text)))
	return n >= 1 && n <= 500
}

func (a *App) listNotes() []Note {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Note{}, a.notes...)
}

func (a *App) storeNote(text, author string) Note {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.nextNote++
	n := Note{ID: a.nextNote, Text: strings.TrimSpace(text), Author: author, Created: a.cfg.Now().UTC()}
	a.notes = append(a.notes, n)
	return n
}

// ---- Sessions -------------------------------------------------------------------------------------------

const (
	sessionCookie = "sampleapp_session"
	loginCookie   = "sampleapp_login"
)

func (a *App) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true,
		Secure: a.base.Scheme == "https", SameSite: http.SameSiteLaxMode})
}

// current is the browser's session, refreshed first when its access token is about to expire. nil when
// there is none, or when the refresh says the user is signed out.
func (a *App) current(w http.ResponseWriter, r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	s := a.sessions[c.Value]
	a.mu.Unlock()
	if s == nil {
		a.setCookie(w, sessionCookie, "", -1)
		return nil
	}
	if !a.keepFresh(r.Context(), s) {
		a.drop(s)
		a.setCookie(w, sessionCookie, "", -1)
		return nil
	}
	return s
}

// keepFresh refreshes the session's tokens when the access token expires within 30 seconds. It reports
// whether the session goes on.
func (a *App) keepFresh(ctx context.Context, s *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := a.cfg.Now()
	if now.Before(s.expires.Add(-30 * time.Second)) {
		return true
	}
	t, err := a.p.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.refresh}})
	if err == nil {
		err = a.takeTokens(ctx, s, t)
	}
	switch {
	case err == nil:
		return true
	case errors.Is(err, errSignedOut):
		a.log.Info("refresh refused: the session ends", "sub", s.sub)
		return false
	case now.After(s.expires.Add(s.lifetime)):
		// Guardian has been unreachable for a whole token lifetime after the token expired: give up.
		a.log.Warn("refresh failed for too long: the session ends", "sub", s.sub, "error", err)
		return false
	default:
		a.log.Warn("refresh failed; keeping the session and trying again", "sub", s.sub, "error", err)
		return true
	}
}

// takeTokens checks a refresh's ID token (same issuer, audience and sub as before: OIDC Core, section
// 12.2) and stores the new tokens and groups. Called with s.mu held.
func (a *App) takeTokens(ctx context.Context, s *session, t tokens) error {
	c, err := a.p.verify(ctx, t.IDToken, typID)
	if err != nil {
		return err
	}
	if claimString(c, "sub") != s.sub {
		return errSignedOut
	}
	s.idToken, s.access, s.groups = t.IDToken, t.AccessToken, claimStrings(c, "groups")
	if t.RefreshToken != "" {
		s.refresh = t.RefreshToken
	}
	s.lifetime = time.Duration(t.ExpiresIn) * time.Second
	s.expires = a.cfg.Now().Add(s.lifetime)
	return nil
}

func (a *App) drop(s *session) {
	a.mu.Lock()
	delete(a.sessions, s.id)
	a.mu.Unlock()
}

// csrfOK checks the form's token against the session's (the app's own CSRF protection).
func csrfOK(r *http.Request, s *session) bool {
	return subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf)) == 1
}

// formSession is the session of a form post with the right CSRF token, or nil after answering.
func (a *App) formSession(w http.ResponseWriter, r *http.Request) *session {
	s := a.current(w, r)
	if s == nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return nil
	}
	if !csrfOK(r, s) {
		http.Error(w, "The form expired. Go back, reload the page and try again.", http.StatusForbidden)
		return nil
	}
	return s
}

// SessionCount is how many browsers are signed in, for tests.
func (a *App) SessionCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sessions)
}

// Notes are the notes, for tests.
func (a *App) Notes() []Note { return a.listNotes() }
