package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/settings"
	db "guardian/internal/store"
)

func oauthError(w http.ResponseWriter, r *http.Request, status int, code, desc string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="guardian"`)
	}
	body := map[string]string{"error": code, "trace_id": httpx.TraceID(r.Context())}
	if desc != "" {
		body["error_description"] = desc
	}
	httpx.JSON(w, status, body)
}

// serverErrorDescription is the error_description of a server_error: the reference to give Guardian's
// administrators, who find the cause in the log under it.
func serverErrorDescription(r *http.Request) string {
	return "Something went wrong on Guardian's side. Reference for its administrators: " + httpx.TraceID(r.Context())
}

// oauthFailed logs a server error at an OAuth endpoint and answers server_error.
func oauthFailed(w http.ResponseWriter, r *http.Request, err error) {
	httpx.LogProblem(r, fault.Internal.From(err), fault.Stack(1))
	oauthError(w, r, http.StatusInternalServerError, "server_error", serverErrorDescription(r))
}

// tokenFailed is oauthFailed at the token endpoint, counted as a refusal for server_error.
func tokenFailed(w http.ResponseWriter, r *http.Request, app, grant string, err error) {
	tokenRefusals.WithLabelValues(app, grantLabel(grant), "server_error").Inc()
	oauthFailed(w, r, err)
}

// authenticateClient identifies the calling app. Confidential clients must present their secret
// (checked in one query); public clients are identified by client_id only and rely on PKCE.
//
// When it fails, label is the app's name if the client id is a registered app ("unknown" otherwise, so a
// client id someone made up never becomes a label), and reason is unknown_client, app_disabled or
// wrong_secret. err is set when the database failed: that is Guardian's fault, not the app's, and must not
// be answered invalid_client (which tells an app its credentials are wrong).
func authenticateClient(r *http.Request) (app db.App, ok bool, label, reason string, err error) {
	clientID, secret, hasBasic := r.BasicAuth()
	if hasBasic {
		clientID, _ = url.QueryUnescape(clientID)
		secret, _ = url.QueryUnescape(secret)
	} else {
		clientID, secret = r.PostFormValue("client_id"), r.PostFormValue("client_secret")
	}
	if secret != "" {
		app, err = db.GetAppByClientIDAndSecret(r.Context(), clientID, auth.HashToken(secret))
		if err == nil {
			return app, true, app.Name, "", nil
		}
	} else if app, err = db.GetAppByClientID(r.Context(), clientID); err == nil && app.Enabled && app.ClientType == "public" {
		return app, true, app.Name, "", nil
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return db.App{}, false, "unknown", "server_error", err
	}
	known, err := db.GetAppByClientID(r.Context(), clientID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return db.App{}, false, "unknown", "unknown_client", nil
	case err != nil:
		return db.App{}, false, "unknown", "server_error", err
	case !known.Enabled:
		return db.App{}, false, known.Name, "app_disabled", nil
	default: // a confidential app without its secret, or with a wrong or retired one
		return db.App{}, false, known.Name, "wrong_secret", nil
	}
}

func verifyPKCE(verifier, challenge string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	computed := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) == 1
}

// refuse answers a token request with an OAuth error and counts it, for the app (its name, or "unknown")
// with the reason (one of tokenRefusalReasons; "server_error" when it is Guardian's fault).
func refuse(w http.ResponseWriter, r *http.Request, app, grant, reason string, status int, code, desc string) {
	tokenRefusals.WithLabelValues(app, grantLabel(grant), reason).Inc()
	oauthError(w, r, status, code, desc)
}

// grantLabel keeps the metric's label values to a fixed set, whatever a client sends.
func grantLabel(grant string) string {
	if grant == "authorization_code" || grant == "refresh_token" || grant == "client_credentials" {
		return grant
	}
	return "other"
}

func tokenEndpoint(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if err := r.ParseForm(); err != nil {
		refuse(w, r, "unknown", "", "malformed", http.StatusBadRequest, "invalid_request", "Malformed request body")
		return
	}
	grant := r.PostFormValue("grant_type")
	app, ok, label, reason, err := authenticateClient(r)
	if err != nil {
		tokenFailed(w, r, label, grant, err)
		return
	}
	if !ok {
		refuse(w, r, label, grant, reason, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}
	corsForApp(w, r, app)
	if !app.AllowsGrant(grant) {
		refuse(w, r, app.Name, grant, "grant_not_allowed", http.StatusBadRequest, "unsupported_grant_type", "Grant type not allowed for this client")
		return
	}

	switch grant {
	case "authorization_code":
		ac, err := db.ConsumeAuthCode(r.Context(), auth.HashToken(r.PostFormValue("code")), app.ID)
		if errors.Is(err, db.ErrCodeReused) {
			// The code was redeemed before: someone else has it. The refresh tokens it gave are revoked; the
			// access tokens run out within their lifetime.
			db.Audit(r.Context(), "token.code_reuse_detected", ac.AccountID, ac.AppID, httpx.ClientIP(r), nil)
			slog.WarnContext(r.Context(), "an authorization code was used again; the refresh tokens it gave were revoked", "app", app.Name)
			refuse(w, r, app.Name, grant, "code_reused", http.StatusBadRequest, "invalid_grant", "Invalid, expired or already used code")
			return
		}
		if err != nil && !errors.Is(err, db.ErrInvalidGrant) {
			tokenFailed(w, r, app.Name, grant, err)
			return
		}
		if err != nil || ac.AppID != app.ID || ac.RedirectURI != r.PostFormValue("redirect_uri") {
			refuse(w, r, app.Name, grant, "bad_code", http.StatusBadRequest, "invalid_grant", "Invalid, expired or already used code")
			return
		}
		// A code from a sign-in without PKCE (an app that may go without) is refused with a verifier: someone
		// is replaying it into a sign-in that used PKCE (RFC 9700 4.8.2).
		if ac.CodeChallenge == "" && r.PostFormValue("code_verifier") != "" {
			refuse(w, r, app.Name, grant, "pkce_failed", http.StatusBadRequest, "invalid_grant", "The sign-in did not use PKCE")
			return
		}
		if ac.CodeChallenge != "" && !verifyPKCE(r.PostFormValue("code_verifier"), ac.CodeChallenge) {
			refuse(w, r, app.Name, grant, "pkce_failed", http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
			return
		}
		family := ""
		if app.RefreshMode != "none" {
			family = ac.RefreshFamily
		}
		if issueTokens(w, r, grant, app, ac.AccountID, ac.SessionID, ac.Scopes, ac.Nonce, family, "") {
			// Remember that this account has used the app, so the app may look it up later.
			if err := db.RecordAppUser(r.Context(), app.ID, ac.AccountID); err != nil {
				slog.ErrorContext(r.Context(), "failed to record an app user", "error", err)
			}
		}

	case "refresh_token":
		if app.RefreshMode == "rotating" {
			refreshRotating(w, r, app)
			return
		}
		// A stable refresh token never changes. What it returns is decided now, from live data.
		rt, err := db.GetRefreshToken(r.Context(), auth.HashToken(r.PostFormValue("refresh_token")), app.ID)
		if errors.Is(err, db.ErrInvalidGrant) {
			refuse(w, r, app.Name, grant, "unknown_refresh_token", http.StatusBadRequest, "invalid_grant", "Invalid or revoked refresh token")
			return
		}
		if err != nil {
			tokenFailed(w, r, app.Name, grant, err)
			return
		}
		issueTokens(w, r, grant, app, rt.AccountID, rt.SessionID, rt.Scopes, "", "", "")

	case "client_credentials":
		issueClientToken(w, r, app)

	default:
		refuse(w, r, app.Name, grant, "grant_not_allowed", http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

// refreshRotating answers a refresh by an app without a secret: the refresh token is replaced with a new
// one at every refresh (store.RotateRefreshToken), and one used again after the grace period ends its whole
// sign-in's chain, since someone else has a copy. Within the grace period a retry gets the same new token.
func refreshRotating(w http.ResponseWriter, r *http.Request, app db.App) {
	const grant = "refresh_token"
	rot, err := db.RotateRefreshToken(r.Context(), r.PostFormValue("refresh_token"), app.ID, settings.Get().RefreshReuseGrace, refreshKeys)
	switch {
	case errors.Is(err, db.ErrRefreshTokenReused):
		db.Audit(r.Context(), "token.reuse_detected", rot.Token.AccountID, app.ID, httpx.ClientIP(r),
			map[string]any{"session": rot.Token.SessionID})
		slog.WarnContext(r.Context(), "a replaced refresh token was used again; its sign-in's tokens were revoked", "app", app.Name)
		refuse(w, r, app.Name, grant, "refresh_token_reused", http.StatusBadRequest, "invalid_grant", "Invalid or revoked refresh token")
		return
	case errors.Is(err, db.ErrInvalidGrant):
		refuse(w, r, app.Name, grant, "unknown_refresh_token", http.StatusBadRequest, "invalid_grant", "Invalid or revoked refresh token")
		return
	case err != nil:
		tokenFailed(w, r, app.Name, grant, err)
		return
	}
	issueTokens(w, r, grant, app, rot.Token.AccountID, rot.Token.SessionID, rot.Token.Scopes, "", "", rot.Plain)
}

// accessRefusals are the reasons liveAccess refuses, with what the token endpoint says.
var accessRefusals = map[string]string{
	"session_ended":     "The sign-in session has ended",
	"access_lost":       "The account no longer has access to this app",
	"mfa_required":      "This app now requires two-factor; sign in again",
	"consent_withdrawn": "The account no longer allows this app; sign in again",
}

// liveAccess decides from live data, read in one query, whether a sign-in may (still) use the app: the
// session must be alive and the account's (which also means the account is active), the app's access rule
// met, two-factor passed if the app requires it, and openid among the scopes that still hold: those the app
// may still request and, for an app that is not first-party, those the person still agrees to. Every token
// answer and every /userinfo call passes through here, which is why logout, disabling, group changes and
// changes to the app or consent reach an app within one token lifetime. reason is "" when access holds, else
// one of accessRefusals; err is Guardian's own failure.
func liveAccess(ctx context.Context, app db.App, accountID, sessionID string, requested []string) (g db.Grant, scopes []string, reason string, err error) {
	g, err = db.GetGrant(ctx, sessionID, app.ID, settings.Get().SessionIdleTimeout)
	switch {
	case errors.Is(err, sql.ErrNoRows) || (err == nil && g.Session.AccountID != accountID):
		return g, nil, "session_ended", nil
	case err != nil:
		return g, nil, "", err
	case app.AccessRule != "anyone" && len(g.Groups) == 0:
		return g, nil, "access_lost", nil
	case app.RequireMFA && !httpx.TwoFactor(g.Session.AMR): // may have been switched on since this sign-in
		return g, nil, "mfa_required", nil
	}
	allowed := app.Scopes
	if !app.IsFirstParty {
		allowed = slices.DeleteFunc(slices.Clone(allowed), func(s string) bool { return !slices.Contains(g.Consent, s) })
	}
	scopes = slices.DeleteFunc(slices.Clone(requested), func(s string) bool { return !slices.Contains(allowed, s) })
	if !slices.Contains(scopes, "openid") {
		return g, nil, "consent_withdrawn", nil
	}
	return g, scopes, "", nil
}

// refreshKeys seal the keys of rotating sign-ins with the keyring, like every stored secret, so a keyring
// rotation re-encrypts them too.
var refreshKeys = db.RefreshKeys{Seal: auth.Encrypt, Open: auth.Decrypt}

// issueTokens answers a token request. It is the one place that decides whether a user may (still) have
// tokens for an app, and it decides from live data every time: the session must be alive, the account
// active, the app's access rule satisfied, two-factor passed if the app requires it, and the scopes are
// those the app still has and, for an app that is not first-party, the person still agrees to. Every
// refresh passes through here, which is why logout, disabling an account, group changes and changes to the
// app reach it within one token lifetime.
//
// The access token is a signed JWT (RFC 9068) that the app validates by itself, so apps never call
// Guardian per request. It is deliberately lean: who, for which app, which scopes and groups. Profile
// data goes into the ID token, which is issued again at every refresh, and into /userinfo.
//
// newRefreshFamily, when set, makes a refresh token for a new sign-in in that family; refreshToken is one
// already made (a rotation) to hand out with the answer. It reports whether tokens were issued.
func issueTokens(w http.ResponseWriter, r *http.Request, grant string, app db.App, accountID, sessionID string, scopes []string,
	nonce string, newRefreshFamily string, refreshToken string) bool {

	g, scopes, reason, err := liveAccess(r.Context(), app, accountID, sessionID, scopes)
	if err != nil {
		tokenFailed(w, r, app.Name, grant, err)
		return false
	}
	if reason != "" {
		refuse(w, r, app.Name, grant, reason, http.StatusBadRequest, "invalid_grant", accessRefusals[reason])
		return false
	}
	sess, acct, groups := g.Session, g.Account, g.Groups

	now := time.Now()
	ttl := time.Duration(app.AccessTokenTTL) * time.Second
	withGroups := slices.Contains(scopes, "groups")
	jti, err := auth.RandomToken(16)
	if err != nil {
		tokenFailed(w, r, app.Name, grant, err)
		return false
	}

	accessClaims := jwt.MapClaims{
		"iss": httpx.Issuer(), "sub": acct.ID, "aud": app.ClientID, "client_id": app.ClientID,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "jti": jti,
		"scope": strings.Join(scopes, " "), "sid": sess.ID, "amr": sess.AMR, "acr": acrOf(sess.AMR),
	}
	idClaims := jwt.MapClaims{
		"iss": httpx.Issuer(), "sub": acct.ID, "aud": app.ClientID,
		"iat": now.Unix(), "exp": now.Add(ttl).Unix(), "auth_time": sess.AuthTime.Unix(),
		"sid": sess.ID, "amr": sess.AMR, "acr": acrOf(sess.AMR),
	}
	if nonce != "" {
		idClaims["nonce"] = nonce
	}
	if withGroups {
		accessClaims["groups"] = groups
		idClaims["groups"] = groups
	}
	for k, v := range BuildClaims(acct, db.ScopeClaims(r.Context(), scopes)) {
		if _, exists := idClaims[k]; !exists {
			idClaims[k] = v
		}
	}

	accessToken, err := signingKeys.Sign(app.SigningAlg, accessClaims, accessTokenType)
	if err != nil {
		tokenFailed(w, r, app.Name, grant, err)
		return false
	}
	idToken, err := signingKeys.Sign(app.SigningAlg, idClaims, "")
	if err != nil {
		tokenFailed(w, r, app.Name, grant, err)
		return false
	}
	resp := map[string]any{
		"access_token": accessToken, "token_type": "Bearer", "id_token": idToken,
		"expires_in": int(ttl.Seconds()), "scope": strings.Join(scopes, " "),
	}

	if newRefreshFamily != "" {
		var refresh string
		var err error
		if app.RefreshMode == "rotating" {
			refresh, err = db.NewRotatingRefresh(r.Context(), newRefreshFamily, app.ID, acct.ID, sess.ID, scopes, refreshKeys)
		} else if refresh, err = auth.RandomToken(32); err == nil {
			err = db.SaveRefreshToken(r.Context(), auth.HashToken(refresh), newRefreshFamily, app.ID, acct.ID, sess.ID, scopes)
		}
		if err != nil {
			tokenFailed(w, r, app.Name, grant, err)
			return false
		}
		resp["refresh_token"] = refresh
	} else if refreshToken != "" {
		resp["refresh_token"] = refreshToken
	}
	if grant == "authorization_code" {
		// So back-channel logout knows to notify this app. Once per sign-in: refreshes of the same sign-in
		// find it there already.
		db.TrackSessionApp(r.Context(), sess.ID, app.ID)
	}

	tokensIssued.WithLabelValues(app.Name, grantLabel(grant)).Inc()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	httpx.JSON(w, http.StatusOK, resp)
	return true
}

// accessTokenType is the JWT "typ" of access tokens (RFC 9068). It is what keeps an ID token from being
// accepted as an access token, and the other way round.
const accessTokenType = "at+jwt"

// BuildClaims turns an account into OIDC claims, limited to the claim names the granted scopes allow.
func BuildClaims(a db.Account, allowed []string) map[string]any {
	want := map[string]bool{}
	for _, c := range allowed {
		want[c] = true
	}
	c := map[string]any{"sub": a.ID}
	str := func(name, v string) {
		if want[name] && v != "" {
			c[name] = v
		}
	}
	str("name", a.DisplayName)
	str("given_name", a.GivenName)
	str("family_name", a.FamilyName)
	str("preferred_username", a.Username)
	if a.PictureURL != "" {
		str("picture", httpx.Issuer()+a.PictureURL) // uploaded to Guardian: /media/<id>
	}
	str("locale", a.Locale)
	str("zoneinfo", a.Zoneinfo)
	if want["updated_at"] {
		c["updated_at"] = a.UpdatedAt.Unix()
	}
	if want["email"] && a.Email != "" {
		c["email"] = a.Email
		if want["email_verified"] {
			c["email_verified"] = a.EmailVerified
		}
	}
	return c
}

// revokeEndpoint implements RFC 7009 for refresh tokens: an app ends its own refresh token, for example
// when the user signs out of the app only. Apps without a secret identify themselves by client_id alone:
// the token itself is the secret, and only the app it was given to can end it. A rotating token ends its
// whole chain. Access tokens are not stored and cannot be revoked one by one;
// they expire within the app's token lifetime. As the RFC asks, the answer is 200 whether or not the token
// was known, so the endpoint cannot be used to test tokens.
func revokeEndpoint(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
	if !ok {
		oauthError(w, r, http.StatusUnauthorized, "invalid_client", "Client authentication failed")
		return
	}
	corsForApp(w, r, app)
	token := r.PostFormValue("token")
	if token == "" {
		oauthError(w, r, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	revoked, err := db.RevokeRefreshToken(r.Context(), token, auth.HashToken(token), app.ID, refreshKeys)
	if err != nil {
		oauthFailed(w, r, err)
		return
	}
	if revoked {
		db.Audit(r.Context(), "token.revoked", "", app.ID, httpx.ClientIP(r), nil)
	}
	w.WriteHeader(http.StatusOK)
}
