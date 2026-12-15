package oidc

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// introspectEndpoint answers whether a token is still good (RFC 7662). Access tokens are JWTs that an app
// checks by itself, which cannot tell a token whose sign-in has since ended, whose account was disabled or
// whose access was taken away; this can, from live data, as /userinfo and every refresh do.
//
// Only an app with a secret may ask, and only about tokens issued to it: about any other token, or one
// that is unknown, expired or no longer good, the answer is the same {"active": false}, so the endpoint
// tells nothing about other apps' tokens. Rotating refresh tokens belong to apps without a secret, which
// cannot ask, so they are never active here.
func introspectEndpoint(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		oauthError(w, r, http.StatusBadRequest, "invalid_request", "Malformed request body")
		return
	}
	app, ok, _, _, err := authenticateClient(r)
	if err != nil {
		oauthFailed(w, r, err)
		return
	}
	if !ok || app.ClientType != "confidential" {
		oauthError(w, r, http.StatusUnauthorized, "invalid_client", "Only apps with a secret may introspect tokens")
		return
	}
	token := r.PostFormValue("token")
	if token == "" {
		oauthError(w, r, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	// token_type_hint is only a hint (RFC 7662 2.1): both kinds are tried, refresh tokens only if the token
	// is not a JWT.
	answer, err := introspect(r.Context(), app, token)
	if err != nil {
		oauthFailed(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, answer)
}

var inactive = map[string]any{"active": false}

func introspect(ctx context.Context, app db.App, token string) (map[string]any, error) {
	if strings.Count(token, ".") == 2 && !strings.HasPrefix(token, "rt1.") {
		return introspectAccessToken(ctx, app, token)
	}
	rt, err := db.GetRefreshToken(ctx, auth.HashToken(token), app.ID)
	if errors.Is(err, db.ErrInvalidGrant) {
		return inactive, nil
	} else if err != nil {
		return nil, err
	}
	_, scopes, reason, err := liveAccess(ctx, app, rt.AccountID, rt.SessionID, rt.Scopes)
	if err != nil || reason != "" {
		return inactive, err
	}
	return map[string]any{
		"active": true, "token_type": "refresh_token", "client_id": app.ClientID, "sub": rt.AccountID,
		"scope": strings.Join(scopes, " "), "iss": httpx.Issuer(), "sid": rt.SessionID,
	}, nil
}

func introspectAccessToken(ctx context.Context, app db.App, token string) (map[string]any, error) {
	claims, ok := parseAccessToken(token)
	if !ok {
		return inactive, nil
	}
	if clientID, _ := claims["client_id"].(string); clientID != app.ClientID {
		return inactive, nil
	}
	answer := map[string]any{"active": true, "token_type": "access_token", "client_id": app.ClientID,
		"iss": httpx.Issuer(), "sub": claims["sub"], "aud": claims["aud"], "exp": claims["exp"], "iat": claims["iat"]}
	// The app's own token (client_credentials) holds while it has not expired, the app is enabled (which
	// authenticating it has just shown) and may still use the machine API.
	sid, _ := claims["sid"].(string)
	if sid == "" {
		if !app.MachineAPI {
			return inactive, nil
		}
		return answer, nil
	}
	sub, _ := claims["sub"].(string)
	scope, _ := claims["scope"].(string)
	_, scopes, reason, err := liveAccess(ctx, app, sub, sid, strings.Fields(scope))
	if err != nil || reason != "" {
		return inactive, err
	}
	answer["scope"] = strings.Join(scopes, " ")
	answer["sid"] = sid
	return answer, nil
}
