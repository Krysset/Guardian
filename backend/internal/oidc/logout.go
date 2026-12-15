package oidc

import (
	"context"
	"net/http"
	"net/url"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/logout"
	db "guardian/internal/store"
	"guardian/internal/web"
)

// OIDC RP-initiated logout (/logout) and the back-channel logout fan-out.

// parseIDTokenHint accepts an ID token we issued, even if it has expired (that is what the spec wants).
func parseIDTokenHint(hint string) (jwt.MapClaims, bool) {
	if hint == "" {
		return nil, false
	}
	tok, err := jwt.Parse(hint, signingKeys.Keyfunc, jwt.WithValidMethods(auth.Algorithms), jwt.WithoutClaimsValidation())
	if err != nil || !tok.Valid {
		return nil, false
	}
	if typ, _ := tok.Header["typ"].(string); typ != "" && typ != "JWT" {
		return nil, false // reject access tokens / logout tokens used as hints
	}
	claims, ok := tok.Claims.(jwt.MapClaims)
	if !ok || claims["iss"] != httpx.Issuer() {
		return nil, false
	}
	return claims, true
}

// resolvePostLogoutRedirect returns uri only if it is registered for the client identified by the hint / client_id,
// and the hint, when one is sent, is a valid ID token of Guardian's.
func resolvePostLogoutRedirect(ctx context.Context, hint, clientID, uri string) string {
	if uri == "" {
		return ""
	}
	cid := clientID
	claims, ok := parseIDTokenHint(hint)
	if hint != "" && !ok {
		// A hint Guardian cannot verify (altered, or from elsewhere) sends nobody anywhere (RP-Initiated
		// Logout 1.0, section 4): the person stays on Guardian's signed-out page.
		return ""
	}
	if ok {
		if aud, err := claims.GetAudience(); err == nil && len(aud) > 0 {
			if cid != "" && cid != aud[0] {
				return ""
			}
			cid = aud[0]
		}
	}
	if cid == "" {
		return ""
	}
	app, err := db.GetAppByClientID(ctx, cid)
	if err != nil || !httpx.RedirectURIMatches(app.PostLogoutRedirectURIs, uri, app.ClientType == "public") {
		return ""
	}
	return uri
}

func finishLogout(w http.ResponseWriter, r *http.Request, redirectURI, state string) {
	u, err := url.Parse(redirectURI)
	if redirectURI == "" || err != nil {
		web.Render(w, http.StatusOK, "signedout", web.Page{Title: "Signed out"})
		return
	}
	if state != "" {
		q := u.Query()
		q.Set("state", state)
		u.RawQuery = q.Encode()
	}
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// performLogout ends the session and tells its apps. If the session could not be ended, it shows the error
// page (with its reference) and reports false: saying "Signed out" then would be wrong, as the session and
// its apps' refresh tokens would go on.
func performLogout(w http.ResponseWriter, r *http.Request, sess db.Session) bool {
	notices, err := db.RevokeSession(r.Context(), sess.ID)
	if err != nil {
		web.Fail(w, r, fault.Internal.From(err).With("ending the session"))
		return false
	}
	httpx.ClearSessionCookie(w)
	logout.Send(r.Context(), notices)
	db.Audit(r.Context(), "logout", sess.AccountID, "", httpx.ClientIP(r), map[string]any{"apps_notified": len(notices)})
	return true
}

func logoutPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	hint, clientID, uri, state := q.Get("id_token_hint"), q.Get("client_id"), q.Get("post_logout_redirect_uri"), q.Get("state")
	redirectURI := resolvePostLogoutRedirect(r.Context(), hint, clientID, uri)

	sess, loggedIn := httpx.SessionFromRequest(r)
	if !loggedIn {
		finishLogout(w, r, redirectURI, state)
		return
	}
	// An ID token from this very session proves the request comes from an app signed in with it: skip the
	// confirmation. Any other (an old one, or one another app holds from an earlier sign-in) only fills in
	// the page, so a page elsewhere cannot sign the person out silently.
	if claims, ok := parseIDTokenHint(hint); ok {
		if sub, _ := claims["sub"].(string); sub == sess.AccountID && claims["sid"] == sess.ID {
			if performLogout(w, r, sess) {
				finishLogout(w, r, redirectURI, state)
			}
			return
		}
	}
	web.Render(w, http.StatusOK, "signout", web.Page{
		Title: "Sign out?", Username: sess.Username,
		CSRF: httpx.CSRFToken(w, r), IDTokenHint: hint, ClientID: clientID, PostLogoutRedirectURI: uri, State: state,
	})
}

func logoutSubmit(w http.ResponseWriter, r *http.Request) {
	if !httpx.CSRFValid(r) {
		web.Fail(w, r, fault.PageFormExpired)
		return
	}
	if sess, ok := httpx.SessionFromRequest(r); ok && !performLogout(w, r, sess) {
		return
	}
	// "Not you? Sign out" and "Sign out to switch account" continue the app's sign-in as someone else.
	if returnTo := httpx.SafeReturnTo(r.PostFormValue("return_to")); returnTo != "" {
		http.Redirect(w, r, "/login?return_to="+url.QueryEscape(returnTo), http.StatusSeeOther)
		return
	}
	redirectURI := resolvePostLogoutRedirect(r.Context(), r.PostFormValue("id_token_hint"), r.PostFormValue("client_id"),
		r.PostFormValue("post_logout_redirect_uri"))
	finishLogout(w, r, redirectURI, r.PostFormValue("state"))
}
