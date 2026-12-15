package oidc

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// userinfo returns the user's claims for a valid access token. Unlike an app, which checks the token's
// signature and expiry by itself, Guardian also checks live data here, as at every refresh: the session
// must still be alive, the account active, the app's access rule met, two-factor passed if the app requires
// it, and the scopes are narrowed to what the app still has and, unless it is first-party, what the person
// still agrees to. So this is also where an app can ask "is this user still signed in, and still allowed?".
func userinfo(w http.ResponseWriter, r *http.Request) {
	unauthorized := func() {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		httpx.Fail(w, r, fault.InvalidToken)
	}
	h := r.Header.Get("Authorization")
	if len(h) < 8 || !strings.EqualFold(h[:7], "bearer ") {
		unauthorized()
		return
	}
	claims, ok := parseAccessToken(strings.TrimSpace(h[7:]))
	if !ok {
		unauthorized()
		return
	}
	sub, _ := claims["sub"].(string)
	sid, _ := claims["sid"].(string)
	clientID, _ := claims["client_id"].(string)
	scope, _ := claims["scope"].(string)

	app, err := db.GetAppByClientID(r.Context(), clientID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		httpx.Fail(w, r, fault.Internal.From(err)) // Guardian's failure: the token may be fine
		return
	}
	if err != nil || !app.Enabled {
		unauthorized()
		return
	}
	g, scopes, reason, err := liveAccess(r.Context(), app, sub, sid, strings.Fields(scope))
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	if reason != "" {
		unauthorized()
		return
	}
	corsForApp(w, r, app)
	out := BuildClaims(g.Account, db.ScopeClaims(r.Context(), scopes))
	if slices.Contains(scopes, "groups") {
		out["groups"] = g.Groups // as they are now, not as they were when the token was issued
	}
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, out)
}

// parseAccessToken verifies an access token that Guardian issued: signature, expiry, issuer and the
// at+jwt type. An ID token is refused, even though it is signed with the same key.
func parseAccessToken(raw string) (jwt.MapClaims, bool) {
	claims := jwt.MapClaims{}
	tok, err := jwt.ParseWithClaims(raw, claims, signingKeys.Keyfunc,
		jwt.WithValidMethods(auth.Algorithms), jwt.WithIssuer(httpx.Issuer()), jwt.WithExpirationRequired())
	if err != nil || !tok.Valid {
		return nil, false
	}
	if typ, _ := tok.Header["typ"].(string); typ != accessTokenType {
		return nil, false
	}
	return claims, true
}
