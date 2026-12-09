package sampleapp

import (
	"crypto/subtle"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The browser side: sign-in, the pages, two-factor for one action, sign-out and back-channel logout.

// startLogin sends the browser to Guardian: code flow with PKCE, state and nonce.
func (a *App) startLogin(w http.ResponseWriter, r *http.Request) {
	a.beginLogin(w, r, &login{})
}

// maxLogins is how many sign-ins may be under way at once; each lasts at most ten minutes.
const maxLogins = 10000

// beginLogin records the sign-in l and sends the browser to Guardian. A step-up (l.stepUp set) asks for a
// fresh sign-in with two-factor: acr_values=mfa alone would come straight back for a Guardian session that
// passed two-factor at any time (INTEGRATION.md section 2), so max_age=0 makes Guardian ask again.
func (a *App) beginLogin(w http.ResponseWriter, r *http.Request, l *login) {
	d, err := a.p.discovery(r.Context())
	if err != nil {
		a.log.Warn("Guardian cannot be reached", "error", err)
		a.page(w, http.StatusServiceUnavailable, pageData{Problem: "Guardian cannot be reached right now. Try again in a moment."})
		return
	}
	now := a.cfg.Now()
	l.state, l.nonce, l.verifier, l.created = random(), random(), random(), now
	key := random()
	a.mu.Lock()
	a.sweep(now)
	full := len(a.logins) >= maxLogins
	if !full {
		a.logins[key] = l
	}
	a.mu.Unlock()
	if full {
		a.page(w, http.StatusServiceUnavailable, pageData{Problem: "Too many sign-ins are under way. Try again in a moment."})
		return
	}
	a.setCookie(w, loginCookie, key, 600)

	q := url.Values{
		"response_type": {"code"}, "client_id": {a.cfg.ClientID}, "redirect_uri": {a.cfg.URL + "/callback"},
		"scope": {"openid profile email groups"}, "state": {l.state}, "nonce": {l.nonce},
		"code_challenge": {pkceChallenge(l.verifier)}, "code_challenge_method": {"S256"},
	}
	if l.stepUp != "" {
		q.Set("acr_values", "mfa")
		q.Set("max_age", "0")
	}
	http.Redirect(w, r, d.AuthorizationEndpoint+"?"+q.Encode(), http.StatusFound)
}

// sweep forgets sign-ins older than ten minutes and sessions past any use: their access token expired a
// whole token lifetime ago, so keepFresh would end them anyway. Called with a.mu held.
func (a *App) sweep(now time.Time) {
	for k, l := range a.logins {
		if now.Sub(l.created) > 10*time.Minute {
			delete(a.logins, k)
		}
	}
	for k, s := range a.sessions {
		if s.mu.TryLock() {
			dead := now.After(s.expires.Add(s.lifetime))
			s.mu.Unlock()
			if dead {
				delete(a.sessions, k)
			}
		}
	}
}

// authTime is the ID token's auth_time: when the person last signed in at Guardian.
func authTime(c map[string]any) time.Time {
	if v, ok := c["auth_time"].(float64); ok {
		return time.Unix(int64(v), 0)
	}
	return time.Time{}
}

// callback finishes a sign-in: state, iss (RFC 9207), the code with the PKCE verifier, then the ID token
// (signature, iss, aud, exp, nonce). A step-up also needs the same sub and acr "mfa".
func (a *App) callback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var l *login
	if c, err := r.Cookie(loginCookie); err == nil {
		a.mu.Lock()
		l = a.logins[c.Value]
		delete(a.logins, c.Value) // one use
		a.mu.Unlock()
	}
	a.setCookie(w, loginCookie, "", -1)
	q := r.URL.Query()
	if l == nil || a.cfg.Now().Sub(l.created) > 10*time.Minute ||
		subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(l.state)) != 1 {
		a.page(w, http.StatusBadRequest, pageData{Problem: "This sign-in expired or was not started here. Sign in again."})
		return
	}
	d, err := a.p.discovery(ctx)
	if err != nil {
		a.page(w, http.StatusServiceUnavailable, pageData{Problem: "Guardian cannot be reached right now. Try again in a moment."})
		return
	}
	if d.IssParameterSupported && q.Get("iss") != a.p.issuer {
		a.page(w, http.StatusBadRequest, pageData{Problem: "The answer did not come from this app's Guardian."})
		return
	}
	if e := q.Get("error"); e != "" {
		if l.stepUp != "" {
			a.finishStepUp(w, r, l, nil, tokens{}, "Two-factor was not confirmed, so nothing was deleted.")
			return
		}
		a.page(w, http.StatusForbidden, pageData{Problem: "Guardian did not sign you in: " + q.Get("error_description") + " (" + e + ")"})
		return
	}
	t, err := a.p.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")},
		"redirect_uri": {a.cfg.URL + "/callback"}, "code_verifier": {l.verifier}})
	if err != nil {
		a.log.Warn("code exchange failed", "error", err)
		a.page(w, http.StatusBadGateway, pageData{Problem: "Signing in failed. Try again."})
		return
	}
	c, err := a.p.verify(ctx, t.IDToken, typID)
	if err == nil && subtle.ConstantTimeCompare([]byte(claimString(c, "nonce")), []byte(l.nonce)) != 1 {
		err = errors.New("wrong nonce")
	}
	if azp := claimString(c, "azp"); err == nil && azp != "" && azp != a.cfg.ClientID {
		err = errors.New("wrong azp")
	}
	if err == nil && claimString(c, "sub") == "" {
		err = errors.New("no sub")
	}
	if err != nil {
		a.log.Warn("ID token refused", "error", err)
		a.page(w, http.StatusBadGateway, pageData{Problem: "Signing in failed. Try again."})
		return
	}
	if l.stepUp != "" {
		a.finishStepUp(w, r, l, c, t, "")
		return
	}

	// A new session with a new cookie, so a session cookie planted before the sign-in is worth nothing.
	if old := a.sessionFromCookie(r); old != nil {
		a.drop(old)
	}
	s := &session{id: random(), csrf: random(), sub: claimString(c, "sub"), sid: claimString(c, "sid"),
		name: claimString(c, "name")}
	if s.name == "" {
		s.name = claimString(c, "preferred_username")
	}
	s.mu.Lock()
	err = a.takeTokens(ctx, s, t)
	if claimString(c, "acr") == "mfa" {
		// When the person signed in, not now: single sign-on brings back a sign-in from long ago.
		s.mfaAt = authTime(c)
	}
	s.mu.Unlock()
	if err != nil {
		a.page(w, http.StatusBadGateway, pageData{Problem: "Signing in failed. Try again."})
		return
	}
	a.mu.Lock()
	a.sessions[s.id] = s
	a.mu.Unlock()
	a.setCookie(w, sessionCookie, s.id, 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// finishStepUp ends a sign-in that asked for two-factor: in the same browser session, for the same person,
// with acr "mfa" in the ID token and an auth_time from this sign-in (INTEGRATION.md: check them rather than
// trust the redirect). Then it does what the sign-in was started for. problem is set when Guardian answered
// with an error.
func (a *App) finishStepUp(w http.ResponseWriter, r *http.Request, l *login, c map[string]any, t tokens, problem string) {
	s := a.sessionFromCookie(r)
	if s == nil || s.id != l.stepUp {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}()
	switch {
	case problem != "":
		s.flash = problem
		return
	case c["sub"] != s.sub:
		s.flash = "You confirmed as someone else, so nothing was deleted."
		return
	case c["acr"] != "mfa":
		s.flash = "Two-factor was not confirmed, so nothing was deleted."
		return
	case authTime(c).Before(l.created.Add(-30 * time.Second)):
		// Guardian did not ask again (max_age=0 was ignored or removed on the way): not a fresh confirmation.
		s.flash = "You were not asked to sign in again, so nothing was deleted."
		return
	}
	if err := a.takeTokens(r.Context(), s, t); err != nil {
		s.flash = "Two-factor could not be checked, so nothing was deleted."
		return
	}
	s.mfaAt = authTime(c)
	if l.action == actionDeleteAll {
		s.flash = a.deleteAllNow(r, s)
	}
}

// sessionFromCookie is the cookie's session, without a refresh.
func (a *App) sessionFromCookie(r *http.Request) *session {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[c.Value]
}

func (a *App) home(w http.ResponseWriter, r *http.Request) {
	s := a.current(w, r)
	if s == nil {
		a.page(w, http.StatusOK, pageData{})
		return
	}
	s.mu.Lock()
	data := pageData{SignedIn: true, Name: s.name, Groups: s.groups, CSRF: s.csrf, Flash: s.flash,
		CanRead: a.may(s.groups, Read), CanWrite: a.may(s.groups, Write),
		Confirmed: a.cfg.Now().Sub(s.mfaAt) < stepUpFor}
	s.flash = ""
	access := s.access
	s.mu.Unlock()
	// The page reads the notes as the API does: with the access token, checked against the JWKS.
	switch _, status, _ := a.checkAccess(r.Context(), access, Read); status {
	case http.StatusOK:
		data.Notes = a.listNotes()
	case http.StatusUnauthorized:
		data.Problem = "Guardian cannot be reached right now, so your access cannot be checked. Try again in a moment."
	}
	a.page(w, http.StatusOK, data)
}

func (a *App) addNote(w http.ResponseWriter, r *http.Request) {
	s := a.formSession(w, r)
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch _, status, _ := a.checkAccess(r.Context(), s.access, Write); {
	case status == http.StatusForbidden:
		s.flash = "You may not write notes."
	case status != http.StatusOK:
		s.flash = "Guardian cannot be reached right now. Try again in a moment."
	case !validNote(r.PostFormValue("text")):
		s.flash = "A note is 1 to 500 characters."
	default:
		a.storeNote(r.PostFormValue("text"), s.name)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// actionDeleteAll is the step-up's action: what its sign-in was started for.
const actionDeleteAll = "delete-all"

// deleteAll deletes every note: an action that needs a sign-in with two-factor within the last five
// minutes. Otherwise it starts one, and the action goes with that sign-in alone (its record lives ten
// minutes): nothing waits on the session for some later sign-in to set off.
func (a *App) deleteAll(w http.ResponseWriter, r *http.Request) {
	s := a.formSession(w, r)
	if s == nil {
		return
	}
	s.mu.Lock()
	if a.cfg.Now().Sub(s.mfaAt) >= stepUpFor {
		s.mu.Unlock()
		a.beginLogin(w, r, &login{stepUp: s.id, action: actionDeleteAll})
		return
	}
	s.flash = a.deleteAllNow(r, s)
	s.mu.Unlock()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// deleteAllNow deletes every note if the session's access token allows writing. Called with s.mu held.
func (a *App) deleteAllNow(r *http.Request, s *session) string {
	if _, status, _ := a.checkAccess(r.Context(), s.access, Write); status != http.StatusOK {
		return "You may not delete notes."
	}
	a.mu.Lock()
	a.notes = nil
	a.mu.Unlock()
	return "Deleted every note."
}

// logout ends the app's session and sends the browser to Guardian's end_session_endpoint, which ends the
// Guardian session and comes back here.
func (a *App) logout(w http.ResponseWriter, r *http.Request) {
	s := a.formSession(w, r)
	if s == nil {
		return
	}
	a.drop(s)
	a.setCookie(w, sessionCookie, "", -1)
	d, err := a.p.discovery(r.Context())
	if err != nil || d.EndSessionEndpoint == "" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.mu.Lock()
	q := url.Values{"id_token_hint": {s.idToken}, "post_logout_redirect_uri": {a.cfg.URL + "/"}, "client_id": {a.cfg.ClientID}}
	s.mu.Unlock()
	http.Redirect(w, r, d.EndSessionEndpoint+"?"+q.Encode(), http.StatusSeeOther)
}

const backchannelEvent = "http://schemas.openid.net/event/backchannel-logout"

// backchannelLogout takes Guardian's logout token (OpenID Connect Back-Channel Logout 1.0, section 2.6) and
// drops the sessions of the Guardian session that ended (sid), or of the person (sub) when it names none.
func (a *App) backchannelLogout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	c, err := a.p.verify(r.Context(), r.PostFormValue("logout_token"), typLogout)
	if err == nil {
		events, _ := c["events"].(map[string]any)
		_, hasEvent := events[backchannelEvent]
		_, hasNonce := c["nonce"]
		iat, _ := c.GetIssuedAt()
		switch {
		case !hasEvent:
			err = errors.New("no back-channel logout event")
		case hasNonce:
			err = errors.New("a logout token has no nonce")
		case claimString(c, "sid") == "" && claimString(c, "sub") == "":
			err = errors.New("neither sid nor sub")
		case claimString(c, "jti") == "":
			err = errors.New("no jti")
		case iat == nil || a.cfg.Now().Sub(iat.Time) > 5*time.Minute:
			err = errors.New("too old")
		}
	}
	if err == nil && !a.firstUse(claimString(c, "jti")) {
		err = errors.New("already used")
	}
	if err != nil {
		a.log.Info("logout token refused", "error", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_request"})
		return
	}
	sid, sub := claimString(c, "sid"), claimString(c, "sub")
	a.mu.Lock()
	n := 0
	for id, s := range a.sessions {
		if (sid != "" && s.sid == sid) || (sid == "" && s.sub == sub) {
			delete(a.sessions, id)
			n++
		}
	}
	a.mu.Unlock()
	// Guardian sends the trace of the request that ended the session (traceparent): logged, it finds
	// Guardian's lines for the same logout.
	trace := ""
	if parts := strings.Split(r.Header.Get("traceparent"), "-"); len(parts) == 4 {
		trace = parts[1]
	}
	a.log.Info("back-channel logout", "sessions", n, "guardian_trace", trace)
	w.WriteHeader(http.StatusOK)
}

// firstUse records a logout token's jti, and says whether it was new.
func (a *App) firstUse(jti string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.cfg.Now()
	for k, at := range a.seenJTIs {
		if now.Sub(at) > 10*time.Minute {
			delete(a.seenJTIs, k)
		}
	}
	if _, seen := a.seenJTIs[jti]; seen {
		return false
	}
	a.seenJTIs[jti] = now
	return true
}

// ---- The page -------------------------------------------------------------------------------------------

type pageData struct {
	SignedIn, CanRead, CanWrite, Confirmed bool
	Name, CSRF, Flash, Problem             string
	Groups                                 []string
	Notes                                  []Note
}

func (a *App) page(w http.ResponseWriter, status int, d pageData) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := pageTmpl.Execute(w, d); err != nil {
		a.log.Error("page", "error", err)
	}
}

var pageTmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Notes — Guardian sample app</title>
<style>
  body { background: #15171c; color: #e6e6e6; font: 16px/1.5 system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem; }
  h1 { font-size: 1.4rem; } a, button { color: #9cc4ff; }
  button { background: #262a33; border: 1px solid #3a3f4b; border-radius: 6px; padding: .4rem .9rem; font: inherit; cursor: pointer; }
  textarea { width: 100%; background: #1d2027; color: inherit; border: 1px solid #3a3f4b; border-radius: 6px; font: inherit; }
  .note { border-top: 1px solid #2c3039; padding: .5rem 0; } .meta { color: #9aa0ab; font-size: .85rem; }
  .flash { background: #22303f; padding: .5rem .8rem; border-radius: 6px; } .problem { background: #3f2424; padding: .5rem .8rem; border-radius: 6px; }
  .row { display: flex; gap: .5rem; flex-wrap: wrap; margin-top: 1rem; }
</style>
</head>
<body>
<h1>Notes</h1>
{{if .Problem}}<p class="problem" role="alert">{{.Problem}}</p>{{end}}
{{if .Flash}}<p class="flash" role="status">{{.Flash}}</p>{{end}}
{{if .SignedIn}}
  <p>Signed in as <strong>{{.Name}}</strong>.
     Groups: {{range $i, $g := .Groups}}{{if $i}}, {{end}}{{$g}}{{else}}none{{end}}.
     You may {{if .CanWrite}}read and write{{else if .CanRead}}read{{else}}not read{{end}} notes.</p>
  {{if .CanRead}}
    {{range .Notes}}<div class="note"><div>{{.Text}}</div><div class="meta">{{.Author}}, {{.Created.Format "2 Jan 15:04"}}</div></div>
    {{else}}<p>No notes yet.</p>{{end}}
  {{end}}
  {{if .CanWrite}}
    <form method="post" action="/notes">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <label for="text">New note</label><textarea id="text" name="text" rows="3" maxlength="500" required></textarea>
      <button>Add</button>
    </form>
  {{end}}
  <div class="row">
  {{if .CanWrite}}
    <form method="post" action="/notes/delete-all">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <button>Delete every note{{if not .Confirmed}} (asks for two-factor){{end}}</button>
    </form>
  {{end}}
    <form method="post" action="/logout">
      <input type="hidden" name="csrf" value="{{.CSRF}}">
      <button>Sign out</button>
    </form>
  </div>
{{else}}
  <p>A sample app that signs in through Guardian. Members of its groups can read or write notes.</p>
  <p><a href="/login">Sign in with Guardian</a></p>
{{end}}
</body>
</html>
`))
