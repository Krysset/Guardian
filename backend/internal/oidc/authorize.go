package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"guardian/internal/account"
	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
	"guardian/internal/web"
)

type authRequest struct {
	App         db.App
	RedirectURI string
	State       string
	Nonce       string
	Challenge   string
	Prompts     []string
	MaxAge      int // -1 when absent
	Scopes      []string
	ACRValues   []string // the classes the app accepts for this sign-in; "mfa" alone makes it need two-factor
	// ResponseMode is how the answer goes back: query (the default) or form_post (a page that posts it, so the
	// code stays out of the browser's history and the app's access logs).
	ResponseMode string
	// LoginHint is the username or email address the app expects (login_hint, OIDC Core 3.1.2.1): it fills
	// in the sign-in page, and a session of someone else asks first. "" without one, or for one that is too
	// long or holds control characters (ignored, as a hint may be).
	LoginHint string
	// HintSub is the sub of a valid id_token_hint ("" without one): a silent request (prompt=none) for
	// another user than the browser's session answers login_required.
	HintSub string
}

// authError with Redirect=false must be shown to the user (client_id / redirect_uri can't be trusted);
// with Redirect=true it is sent back to the client's redirect_uri.
type authError struct {
	Code        string
	Description string
	Redirect    bool
	// Detail is, for a request that cannot go back to the app, what its developers see on the broken-link
	// page. It never repeats what the request sent: anyone can make such a link, and must not be able to
	// put their own words on a Guardian page.
	Detail string
}

func parseAuthRequest(ctx context.Context, q url.Values) (*authRequest, *authError) {
	app, err := db.GetAppByClientID(ctx, q.Get("client_id"))
	if err != nil || !app.Enabled {
		return nil, &authError{"invalid_client", "Unknown application.", false,
			"The client_id does not name a registered, enabled app. Check the client id in the app's configuration, and that the app is not disabled in Guardian."}
	}
	redirectURI := q.Get("redirect_uri")
	// Exact, or for an app without a secret a loopback IP on any port.
	if !httpx.RedirectURIMatches(app.RedirectURIs, redirectURI, app.ClientType == "public") {
		return nil, &authError{"invalid_request", "The redirect_uri is not registered for this application.", false,
			fmt.Sprintf("The redirect_uri the app sent is not registered for the app %q: it must match one of the app's redirect URIs exactly (scheme, host, port and path).", app.Name)}
	}
	req := &authRequest{
		App: app, RedirectURI: redirectURI, State: q.Get("state"), Nonce: q.Get("nonce"),
		Challenge: q.Get("code_challenge"), Prompts: strings.Fields(q.Get("prompt")),
		MaxAge: -1, Scopes: strings.Fields(q.Get("scope")), ACRValues: strings.Fields(q.Get("acr_values")),
	}
	fail := func(code, desc string) (*authRequest, *authError) {
		return req, &authError{code, desc, true, ""}
	}
	// First, so that the errors below go back the way the app asked.
	switch m := q.Get("response_mode"); m {
	case "", "query":
		req.ResponseMode = "query"
	case "form_post":
		req.ResponseMode = "form_post"
	default:
		req.ResponseMode = "query"
		return fail("invalid_request", "response_mode must be query or form_post")
	}
	// A browser can only post a form to a web address: to an app's own scheme (com.example.app:/callback)
	// the form would go nowhere, and the code would end up in Guardian's own address and logs instead.
	if req.ResponseMode == "form_post" && !strings.HasPrefix(req.RedirectURI, "https://") && !strings.HasPrefix(req.RedirectURI, "http://") {
		req.ResponseMode = "query"
		return fail("invalid_request", "response_mode=form_post needs an http or https redirect_uri")
	}

	// state comes back to the app and nonce is stored with the code and put into the ID token: neither needs
	// to be long, and unbounded they would let anyone fill the database with codes of a megabyte each.
	if len(req.State) > maxParamLen || len(req.Nonce) > maxParamLen {
		req.State = "" // not echoed back at that length
		return fail("invalid_request", "state and nonce may be up to 512 characters")
	}
	if v := q.Get("max_age"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fail("invalid_request", "max_age must be a non-negative integer")
		}
		req.MaxAge = n
	}
	if q.Get("response_type") != "code" {
		return fail("unsupported_response_type", "Only response_type=code is supported")
	}
	// Request objects are not supported; say so rather than ignore what they hold (OIDC Core 6.1, 6.2). The
	// refusal goes back the way the object asked (response_mode, state), read without trusting anything
	// else in it: the redirect URI it goes to is the registered one checked above.
	if raw := q.Get("request"); raw != "" {
		mode, state := requestObjectDelivery(raw)
		if q.Get("response_mode") == "" && mode != "" {
			req.ResponseMode = mode
		}
		if req.State == "" {
			req.State = state
		}
		return fail("request_not_supported", "Request objects are not supported")
	}
	if q.Get("request_uri") != "" {
		return fail("request_uri_not_supported", "request_uri is not supported")
	}
	if slices.Contains(req.Prompts, "none") && len(req.Prompts) > 1 {
		return fail("invalid_request", "prompt=none cannot be combined with other values")
	}
	if h := strings.TrimSpace(q.Get("login_hint")); len(h) <= 254 && !strings.ContainsFunc(h, unicode.IsControl) {
		req.LoginHint = h
	}
	// A hint that cannot be checked (another issuer, a retired key) is ignored, as OIDC allows.
	if claims, ok := parseIDTokenHint(q.Get("id_token_hint")); ok {
		req.HintSub, _ = claims["sub"].(string)
	}
	if !slices.Contains(req.Scopes, "openid") {
		return fail("invalid_scope", "The openid scope is required")
	}
	allowed := app.Scopes // loaded with the app in the same query
	for _, sc := range req.Scopes {
		if !slices.Contains(allowed, sc) {
			return fail("invalid_scope", "Scope not allowed for this application: "+sc)
		}
	}
	// PKCE is required of every app unless an administrator turned it off for an app with a secret, which
	// then relies on the ID token's nonce (RFC 9700 2.1.1). Sent anyway, it is checked as usual.
	if req.Challenge == "" {
		if !app.RequirePKCE && q.Get("code_challenge_method") == "" {
			// Without PKCE only the nonce binds the code to the browser that asked for it.
			if req.Nonce == "" {
				return fail("invalid_request", "nonce is required when PKCE is not used")
			}
			return req, nil
		}
		return fail("invalid_request", "PKCE is required: send code_challenge and code_challenge_method=S256")
	}
	if q.Get("code_challenge_method") != "S256" || len(req.Challenge) != 43 {
		return fail("invalid_request", "Only code_challenge_method=S256 is supported")
	}
	return req, nil
}

// authorizePost answers an authorization request sent as a form (OIDC Core 3.1.2.1 allows POST) by sending
// the browser to the same request as a GET, so one handler, and one set of checks, serves both.
func authorizePost(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		web.Fail(w, r, fault.BrokenLink.With("the authorization request's form could not be read: "+err.Error()))
		return
	}
	http.Redirect(w, r, "/authorize?"+r.PostForm.Encode(), http.StatusSeeOther)
}

func redirectWithError(w http.ResponseWriter, r *http.Request, req *authRequest, code, desc string) {
	params := url.Values{"error": {code}}
	if desc != "" {
		params.Set("error_description", desc)
	}
	answerApp(w, r, req, params)
}

// authorizeFailed logs a server error during an authorization request and sends the app server_error, with
// the reference its developers can give Guardian's administrators.
func authorizeFailed(w http.ResponseWriter, r *http.Request, req *authRequest, err error) {
	httpx.LogProblem(r, fault.Internal.From(err), fault.Stack(1))
	redirectWithError(w, r, req, "server_error", serverErrorDescription(r))
}

// answerApp sends the answer to an authorization request (a code, or an error) to the app's redirect URI,
// with state and iss (RFC 9207): in its query, or for response_mode=form_post as a page that posts them.
func answerApp(w http.ResponseWriter, r *http.Request, req *authRequest, params url.Values) {
	if req.State != "" {
		params.Set("state", req.State)
	}
	params.Set("iss", httpx.Issuer())
	w.Header().Set("Cache-Control", "no-store")
	if req.ResponseMode == "form_post" {
		fields := make([]web.Field, 0, len(params))
		for _, k := range slices.Sorted(maps.Keys(params)) {
			fields = append(fields, web.Field{Name: k, Value: params.Get(k)})
		}
		web.Render(w, http.StatusOK, "formpost", web.Page{Title: "Returning to " + req.App.Name,
			PostTo: req.RedirectURI, PostFields: fields, AppName: req.App.Name})
		return
	}
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		web.Fail(w, r, fault.BrokenLink.With("redirect_uri is not a valid URL"))
		return
	}
	q := u.Query()
	for k := range params {
		q.Set(k, params.Get(k))
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

// refuseAuthRequest answers a request that parseAuthRequest refused: back to the app when its redirect
// address can be trusted, otherwise with the "broken sign-in link" page. The page says what was wrong in
// Guardian's own words (authError.Detail), for whoever runs the app, and the reason is logged.
func refuseAuthRequest(w http.ResponseWriter, r *http.Request, req *authRequest, aerr *authError) {
	if aerr.Redirect {
		redirectWithError(w, r, req, aerr.Code, aerr.Description)
		return
	}
	clientID := r.FormValue("client_id") // what the request sent, so possibly anything: cut short
	if len(clientID) > 64 {
		clientID = clientID[:64] + "…"
	}
	slog.InfoContext(r.Context(), "refused an authorization request", "error", aerr.Code, "reason", aerr.Description, "client_id", clientID)
	detail := aerr.Detail
	if detail == "" {
		detail = aerr.Code + ": " + aerr.Description
	}
	web.Fail(w, r, fault.BrokenLink.With(detail))
}

// maxParamLen is the longest state or nonce accepted.
const maxParamLen = 512

// loginAfterParam marks a request that Guardian sent to the sign-in page (for a fresh sign-in: prompt=login,
// or max_age exceeded). It holds when that was, in Unix milliseconds, sealed so that nobody can add it by
// hand to skip the fresh sign-in: a session that signed in since then meets the app's demand when the browser
// comes back, so the request cannot loop, without a leeway that would let a sign-in from a moment before
// count as fresh. Only recent values count, and only for the request that was sent: the value also holds a
// hash of what identifies it (the app, the redirect URI, state, nonce and the PKCE challenge), so a sign-in
// made for one request does not satisfy another that carries the value. Prompt and the native confirmation
// are left out, since the consent page changes them on the way back.
const (
	loginAfterParam = "login_after"
	loginAfterValid = 30 * time.Minute
)

type sealedTime struct {
	T int64  `json:"t"`
	R string `json:"r"` // requestHash
}

// requestHash identifies an authorization request for login_after.
func requestHash(q url.Values) string {
	h := sha256.New()
	for _, k := range []string{"client_id", "redirect_uri", "state", "nonce", "code_challenge"} {
		v := q.Get(k)
		fmt.Fprintf(h, "%d:%s\x00", len(v), v)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func sealLoginAfter(t time.Time, q url.Values) string {
	b, _ := json.Marshal(sealedTime{t.UnixMilli(), requestHash(q)})
	s, err := auth.Seal("login-after", b)
	if err != nil {
		return ""
	}
	return s
}

// loginAfter returns the time a sealed login_after holds, and whether it is one Guardian made for the
// request q.
func loginAfter(sealed string, q url.Values) (time.Time, bool) {
	var v sealedTime
	b, err := auth.Open("login-after", sealed)
	if err != nil || json.Unmarshal(b, &v) != nil || !hmac.Equal([]byte(v.R), []byte(requestHash(q))) {
		return time.Time{}, false
	}
	return time.UnixMilli(v.T), true
}

// confirmParam carries the person's "Continue" from the confirmation page of a native app back into the
// authorization request: sealed, for this session, app and redirect URI only, for confirmValid, and once.
const (
	confirmParam = "confirmed"
	confirmValid = 2 * time.Minute
)

type nativeConfirmation struct {
	Session  string `json:"s"`
	ClientID string `json:"c"`
	Redirect string `json:"r"`
	Expires  int64  `json:"e"`
	Nonce    string `json:"n"` // makes each confirmation unique, so it can be used once
}

func sealConfirmation(sessionID string, req *authRequest) string {
	nonce, _ := auth.RandomToken(12)
	b, _ := json.Marshal(nativeConfirmation{sessionID, req.App.ClientID, req.RedirectURI, time.Now().Add(confirmValid).Unix(), nonce})
	s, err := auth.Seal("native-confirm", b)
	if err != nil {
		return ""
	}
	return s
}

// confirmed reports whether the request carries the person's confirmation for this session, app and
// redirect URI, and uses it up.
func confirmed(ctx context.Context, sealed, sessionID string, req *authRequest) bool {
	var c nativeConfirmation
	b, err := auth.Open("native-confirm", sealed)
	if sealed == "" || err != nil || json.Unmarshal(b, &c) != nil || c.Session != sessionID ||
		c.ClientID != req.App.ClientID || c.Redirect != req.RedirectURI || time.Now().Unix() > c.Expires {
		return false
	}
	fresh, err := db.UseChallenge(ctx, "native-confirm:"+c.Nonce, time.Unix(c.Expires, 0))
	return err == nil && fresh
}

// nativeTarget describes, for the confirmation page, where a native app's redirect URI leads.
func nativeTarget(redirect string) string {
	if httpx.PrivateUseURI(redirect) {
		scheme, _, _ := strings.Cut(redirect, ":")
		return "the app on this device that opens " + scheme + ": links"
	}
	u, _ := url.Parse(redirect)
	return "a program on this computer listening at " + u.Host
}

func authorize(w http.ResponseWriter, r *http.Request) {
	req, aerr := parseAuthRequest(r.Context(), r.URL.Query())
	if aerr != nil {
		refuseAuthRequest(w, r, req, aerr)
		return
	}

	// silent: with prompt=none, every step that would need the person answers the app with an error instead.
	silent := slices.Contains(req.Prompts, "none")
	refuseSilently := func(code, desc string) bool {
		if silent {
			redirectWithError(w, r, req, code, desc)
		}
		return silent
	}

	sess, loggedIn := httpx.SessionFromRequest(r)
	forceLogin := slices.Contains(req.Prompts, "login") ||
		(loggedIn && req.MaxAge >= 0 && time.Since(sess.AuthTime) > time.Duration(req.MaxAge)*time.Second)
	// justSignedIn: Guardian sent this very request to the sign-in page, and the session is from after that.
	justSignedIn := false
	if since, ok := loginAfter(r.URL.Query().Get(loginAfterParam), r.URL.Query()); ok && loggedIn {
		justSignedIn = time.Since(since) < loginAfterValid && !sess.AuthTime.Before(since)
	}
	if justSignedIn {
		forceLogin = false // the fresh sign-in the app wanted
	}
	// A silent renewal for one user must not quietly return another: on a shared browser the session may
	// have changed hands since the app's last sign-in (OIDC Core 3.1.2.1).
	if loggedIn && req.HintSub != "" && req.HintSub != sess.AccountID && refuseSilently("login_required", "") {
		return
	}
	// The app expects someone else (login_hint), or wants a new account (prompt=create, OpenID Connect Prompt
	// Create 1.0) while someone is signed in: ask whether to go on as them or sign out first.
	if loggedIn && !forceLogin {
		create := slices.Contains(req.Prompts, "create")
		// Someone who just signed in on the page the hint filled in chose their account there: no second ask.
		other := req.LoginHint != "" && !justSignedIn && !hintMatches(r.Context(), sess, req.LoginHint)
		if other && refuseSilently("login_required", "") {
			return
		}
		if other || create {
			continueAs(w, r, req, sess, create)
			return
		}
	}
	// A new account: the sign-up page, then on with the same request (without prompt=create, so it does not
	// ask again).
	if !loggedIn && slices.Contains(req.Prompts, "create") {
		q := r.URL.Query()
		if rest := without(req.Prompts, "create"); len(rest) > 0 {
			q.Set("prompt", strings.Join(rest, " "))
		} else {
			q.Del("prompt")
		}
		http.Redirect(w, r, "/signup?return_to="+url.QueryEscape("/authorize?"+q.Encode()), http.StatusFound)
		return
	}
	if !loggedIn || forceLogin {
		if refuseSilently("login_required", "") {
			return
		}
		// Come back to the same request after signing in, marked with when the sign-in was asked for.
		q := r.URL.Query()
		q.Set(loginAfterParam, sealLoginAfter(time.Now(), q))
		target := "/login?return_to=" + url.QueryEscape("/authorize?"+q.Encode())
		if loggedIn {
			target += "&again=1" // the sign-in page shows its form even though a session exists
		}
		if req.LoginHint != "" {
			target += "&hint=" + url.QueryEscape(req.LoginHint)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}

	// An account with a temporary password must choose its own before it may sign in to anything.
	if sess.MustChangePassword {
		if refuseSilently("interaction_required", "") {
			return
		}
		http.Redirect(w, r, web.MustChangePasswordURL("/authorize?"+r.URL.RawQuery), http.StatusFound)
		return
	}

	// An app that requires two-factor, or accepts only it for this sign-in (acr_values lists mfa and not
	// password: the list is of acceptable classes, OIDC Core 3.1.2.1), gets a session that passed it, now or
	// earlier. Other acr values are met by any session, as OIDC allows.
	if (req.App.RequireMFA || req.onlyMFA()) && !httpx.TwoFactor(sess.AMR) {
		if refuseSilently("interaction_required", "") {
			return
		}
		web.StepUp(w, r, sess.AccountID, "/authorize?"+r.URL.RawQuery, req.App.PrettyName)
		return
	}

	// The app's access rule: with "groups", only members of a group linked to the app may sign in to it.
	// Nobody else gets a code, so the app never has to notice and refuse them itself.
	allowed, err := db.AccountMayUseApp(r.Context(), sess.AccountID, req.App)
	if err != nil {
		authorizeFailed(w, r, req, err)
		return
	}
	if !allowed {
		appAccessDenied.WithLabelValues(req.App.Name).Inc()
		// Audited once an hour per account and app: an account could otherwise fill the audit log by asking
		// again and again.
		if first, err := db.RateLimitFirst(r.Context(), "audit-denied:"+sess.AccountID+":"+req.App.ID, time.Hour); err == nil && first {
			db.Audit(r.Context(), "authorize.denied", sess.AccountID, req.App.ID, httpx.ClientIP(r), map[string]any{"reason": "access_rule"})
		}
		if refuseSilently("access_denied", "The account has no access to this app") {
			return
		}
		// Whether the app may be asked for (A33). The notice says what the last "Ask for access" did. If
		// that cannot be read, the page still says what it can: ask an administrator.
		var request *db.RequestableApp
		requestable, err := db.RequestableApps(r.Context(), sess.AccountID, req.App.ID)
		if err != nil && !httpx.Abandoned(r) {
			slog.ErrorContext(r.Context(), "failed to read whether the app may be asked for", "error", err)
		}
		if len(requestable) > 0 {
			request = &requestable[0]
		}
		q := r.URL.Query()
		notice := web.RequestNotice(q.Get("requested"))
		q.Del("requested")
		web.Render(w, http.StatusForbidden, "noaccess", web.Page{
			Title: "No access to " + req.App.PrettyName, App: req.App, Username: sess.Username,
			CSRF: httpx.CSRFToken(w, r), ReturnTo: "/authorize?" + q.Encode(), Request: request, Notice: notice,
			Req: q.Encode(), // "Back to the app" answers it access_denied, as Deny on the consent page does
		})
		return
	}

	// A first-party app is never asked about, so its consent is not read.
	needConsent := false
	if !req.App.IsFirstParty {
		granted, err := db.GetConsent(r.Context(), sess.AccountID, req.App.ID)
		if err != nil {
			authorizeFailed(w, r, req, err)
			return
		}
		needConsent = !subset(req.Scopes, granted) || slices.Contains(req.Prompts, "consent")
	}
	// A native app's code goes to whichever program on the device listens on the loopback port or claims the
	// scheme, and a malicious one can start the sign-in itself (PKCE does not help: it made the challenge).
	// So the person confirms every such sign-in with a click (RFC 8252 section 8.6), and is shown where it
	// goes. A claimed https link belongs to the app's domain, so it is not asked.
	native := req.App.ClientType == "public" && httpx.NativeRedirect(req.RedirectURI)
	needConfirm := native && !confirmed(r.Context(), r.URL.Query().Get(confirmParam), sess.ID, req)
	if needConsent || needConfirm {
		code := "consent_required"
		if !needConsent {
			code = "interaction_required"
		}
		if refuseSilently(code, "") {
			return
		}
		page := web.Page{
			Title: "Allow " + req.App.PrettyName + "?", CSRF: httpx.CSRFToken(w, r),
			App: req.App, Username: sess.Username, Req: r.URL.RawQuery, ReturnTo: "/authorize?" + r.URL.RawQuery,
		}
		if needConsent {
			scopes, _ := db.GetScopes(r.Context(), req.Scopes)
			page.Scopes = account.ScopeLines(req.App.PrettyName, web.Title(), scopes)
		} else {
			page.Title, page.Confirm = "Continue to "+req.App.PrettyName+"?", true
		}
		if native {
			page.RedirectTarget = nativeTarget(req.RedirectURI)
		}
		web.Render(w, http.StatusOK, "consent", page)
		return
	}

	code, err := auth.RandomToken(32)
	if err != nil {
		authorizeFailed(w, r, req, err)
		return
	}
	err = db.SaveAuthCode(r.Context(), auth.HashToken(code), db.AuthCode{
		AppID: req.App.ID, AccountID: sess.AccountID, SessionID: sess.ID, RedirectURI: req.RedirectURI,
		Scopes: req.Scopes, Nonce: req.Nonce, CodeChallenge: req.Challenge, AuthTime: sess.AuthTime,
	}, 60*time.Second)
	if err != nil {
		authorizeFailed(w, r, req, err)
		return
	}

	appSignins.WithLabelValues(req.App.Name).Inc()
	answerApp(w, r, req, url.Values{"code": {code}})
}

func consentSubmit(w http.ResponseWriter, r *http.Request) {
	if !httpx.CSRFValid(r) {
		web.Fail(w, r, fault.PageFormExpired)
		return
	}
	sess, ok := httpx.SessionFromRequest(r)
	if !ok {
		web.Fail(w, r, fault.SignInExpired)
		return
	}
	q, err := url.ParseQuery(r.PostFormValue("req"))
	if err != nil {
		web.Fail(w, r, fault.BrokenLink.With("the consent form's request could not be read"))
		return
	}
	req, aerr := parseAuthRequest(r.Context(), q)
	if aerr != nil {
		refuseAuthRequest(w, r, req, aerr)
		return
	}
	if r.PostFormValue("decision") != "allow" {
		redirectWithError(w, r, req, "access_denied", "The user denied the request")
		return
	}
	// The new consent adds to what was given before; without knowing that, saving would replace it.
	existing, err := db.GetConsent(r.Context(), sess.AccountID, req.App.ID)
	if err != nil {
		authorizeFailed(w, r, req, err)
		return
	}
	if err := db.SaveConsent(r.Context(), sess.AccountID, req.App.ID, union(existing, req.Scopes)); err != nil {
		authorizeFailed(w, r, req, err)
		return
	}
	// Audited when the consent grows, not each time the same one is given again.
	if !subset(req.Scopes, existing) {
		db.Audit(r.Context(), "consent.granted", sess.AccountID, req.App.ID, httpx.ClientIP(r), map[string]any{"scopes": req.Scopes})
	}

	// Continue the flow; drop prompt=consent so we don't ask again, and carry the confirmation of a native
	// app's sign-in.
	if rest := without(req.Prompts, "consent"); len(rest) > 0 {
		q.Set("prompt", strings.Join(rest, " "))
	} else {
		q.Del("prompt")
	}
	if req.App.ClientType == "public" && httpx.NativeRedirect(req.RedirectURI) {
		q.Set(confirmParam, sealConfirmation(sess.ID, req))
	}
	http.Redirect(w, r, "/authorize?"+q.Encode(), http.StatusSeeOther)
}

// hintMatches reports whether a login_hint names the signed-in account: its username or its email
// address, in any case.
func hintMatches(ctx context.Context, sess db.Session, hint string) bool {
	if strings.EqualFold(hint, sess.Username) {
		return true
	}
	acct, err := db.GetAccount(ctx, sess.AccountID)
	return err == nil && acct.Email != "" && strings.EqualFold(hint, acct.Email)
}

// continueAs asks someone signed in whether to go on to the app as themselves or to sign out first: the
// app expects another account (login_hint), or a new one (prompt=create). Going on drops the hint and
// prompt=create; signing out comes back to the request as it is.
func continueAs(w http.ResponseWriter, r *http.Request, req *authRequest, sess db.Session, create bool) {
	q := r.URL.Query()
	q.Del("login_hint")
	if rest := without(req.Prompts, "create"); len(rest) > 0 {
		q.Set("prompt", strings.Join(rest, " "))
	} else {
		q.Del("prompt")
	}
	page := web.Page{Title: "Continue as " + sess.Username + "?", App: req.App, Username: sess.Username,
		CSRF: httpx.CSRFToken(w, r), ReturnTo: "/authorize?" + r.URL.RawQuery, ContinueTo: "/authorize?" + q.Encode(), Req: r.URL.RawQuery}
	if create {
		page.Notice = req.App.PrettyName + " asked to create a new account."
		page.SwitchLabel = "Sign out and create an account"
	} else {
		page.Notice = req.App.PrettyName + " asked for " + req.LoginHint + "."
		page.SwitchLabel = "Sign out and sign in as " + req.LoginHint
	}
	web.Render(w, http.StatusOK, "continueas", page)
}

// onlyMFA reports whether acr_values accepts two-factor and not a password alone.
func (req *authRequest) onlyMFA() bool {
	return slices.Contains(req.ACRValues, acrMFA) && !slices.Contains(req.ACRValues, acrPassword)
}

// requestObjectDelivery reads response_mode and state from a request object's payload, unverified, so that
// refusing it can answer the way the app expects. Anything unexpected gives empty values.
func requestObjectDelivery(raw string) (mode, state string) {
	parts := strings.Split(raw, ".")
	if len(raw) > 64<<10 || len(parts) < 2 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		ResponseMode any `json:"response_mode"`
		State        any `json:"state"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", ""
	}
	if m, _ := claims.ResponseMode.(string); m == "query" || m == "form_post" {
		mode = m
	}
	if st, _ := claims.State.(string); len(st) <= maxParamLen {
		state = st
	}
	return mode, state
}
