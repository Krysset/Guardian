package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

var appNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,62}$`)

// appSettings are the settings an app is created with (POST /apps) and changed by (PATCH /apps/{app}); nil
// is a setting not given. problem checks them the same way for both.
type appSettings struct {
	PrettyName             *string   `json:"pretty_name"`
	Description            *string   `json:"description"`
	HomepageURL            *string   `json:"homepage_url"`
	RedirectURIs           *[]string `json:"redirect_uris"`
	PostLogoutRedirectURIs *[]string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURIs  *[]string `json:"backchannel_logout_uris"` // up to maxBackchannelURIs
	RefreshMode            *string   `json:"refresh_mode"`            // apps without a secret: "rotating" (default) or "none"
	IsFirstParty           *bool     `json:"is_first_party"`
	AccessTokenTTLSeconds  *int      `json:"access_token_ttl_seconds"` // 15-86400, default 300
	Scopes                 *[]string `json:"scopes"`                   // defaults to openid, profile, email, groups
	RequireMFA             *bool     `json:"require_mfa"`              // signing in to the app needs two-factor
	RequirePKCE            *bool     `json:"require_pkce"`             // default true; false only for an app with a secret
	SigningAlg             *string   `json:"signing_alg"`              // "RS256" (default) or "ES256"
	OwnerGroupID           *string   `json:"owner_group_id"`           // its members are the app's admins; "" for none
}

// pkceRule: an app without a secret cannot prove at the token endpoint that it started the sign-in, other
// than with PKCE.
const pkceRule = "require_pkce cannot be turned off for an app without a secret"

// problem says what is wrong with the settings for an app without a secret (public) or with one, or "".
// A new app (creating) must have a pretty name and a redirect URI.
func (s appSettings) problem(public, creating bool) string {
	switch {
	case creating && s.PrettyName == nil, s.PrettyName != nil && (*s.PrettyName == "" || len(*s.PrettyName) > 128):
		return "pretty_name must be 1-128 characters"
	case s.Description != nil && len(*s.Description) > 1024:
		return "description may be up to 1024 characters"
	case creating && s.RedirectURIs == nil, s.RedirectURIs != nil && len(*s.RedirectURIs) == 0:
		return "At least one redirect URI is required"
	case s.AccessTokenTTLSeconds != nil && !validTTL(*s.AccessTokenTTLSeconds):
		return ttlRule
	case s.Scopes != nil && !slices.Contains(*s.Scopes, "openid"):
		return "scopes must include openid"
	case s.SigningAlg != nil && !validSigningAlg(*s.SigningAlg):
		return signingAlgRule
	case s.RefreshMode != nil && (!public || !validPublicRefreshMode(*s.RefreshMode)):
		return refreshModeRule
	}
	return checkURIs(public, deref(s.RedirectURIs), deref(s.PostLogoutRedirectURIs), deref(s.BackchannelLogoutURIs),
		deref(s.HomepageURL))
}

// deref is the value p points to, or the zero value for nil.
func deref[T any](p *T) T {
	var v T
	if p != nil {
		v = *p
	}
	return v
}

type createAppRequest struct {
	Name       string `json:"name"`
	ClientType string `json:"client_type"` // "confidential" (default) or "public"
	appSettings
	AccessRule string   `json:"access_rule"` // "groups" (default) or "anyone"
	GroupIDs   []string `json:"group_ids"`   // groups linked to the app
}

func validAccessRule(rule string) bool { return rule == "groups" || rule == "anyone" }

const signingAlgRule = "signing_alg must be 'RS256', 'ES256' or 'ML-DSA-87'"

func validSigningAlg(alg string) bool { return slices.Contains(db.SigningAlgs, alg) }

func createApp(w http.ResponseWriter, r *http.Request) {
	var req createAppRequest
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if p := req.prepare(r.Context()); p != nil {
		httpx.Fail(w, r, p)
		return
	}
	// A new app can sign anyone in and is handed a secret: confirm it is the administrator.
	if !httpx.RequireReauth(w, r) {
		return
	}
	app, secret, err := req.add(r.Context(), nil, db.Event("app.created", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"name": req.Name}))
	if err != nil {
		appFail(w, r, err)
		return
	}

	resp := map[string]any{"app": app}
	if secret != "" {
		resp["client_secret"] = secret // shown exactly once; only the hash is stored
	}
	httpx.JSON(w, http.StatusCreated, resp)
}

// prepare fills in the defaults of a new app and checks it, as POST /apps and `guardian apps create` do.
func (req *createAppRequest) prepare(ctx context.Context) *fault.Problem {
	if req.ClientType == "" {
		req.ClientType = "confidential"
	}
	if req.ClientType != "confidential" && req.ClientType != "public" {
		return fault.Invalid.With("client_type must be 'confidential' or 'public'")
	}
	if !appNameRe.MatchString(req.Name) {
		return fault.Invalid.With("name must be lowercase letters, digits, '-' or '_'")
	}
	// Defaults: 0 or empty values mean "not given".
	if len(deref(req.Scopes)) == 0 {
		req.Scopes = &[]string{"openid", "profile", "email", "groups"}
	}
	if deref(req.AccessTokenTTLSeconds) == 0 {
		req.AccessTokenTTLSeconds = nil
	}
	if deref(req.SigningAlg) == "" {
		req.SigningAlg = nil
	}
	if deref(req.RefreshMode) == "" {
		req.RefreshMode = nil
	}
	if req.AccessRule == "" {
		req.AccessRule = "groups"
	}
	if req.ClientType == "public" && req.RequirePKCE != nil && !*req.RequirePKCE {
		return fault.Invalid.With(pkceRule)
	}
	if msg := req.problem(req.ClientType == "public", true); msg != "" {
		return fault.Invalid.With(msg)
	}
	if p := ownerGroupProblem(ctx, deref(req.OwnerGroupID)); p != nil {
		return p
	}
	if !validAccessRule(req.AccessRule) || !allUUIDs(req.GroupIDs...) {
		return fault.Invalid.With("access_rule must be 'groups' or 'anyone'; group_ids must be group ids")
	}
	return nil
}

// add creates the prepared app with its single-app groups, all or nothing, and returns its secret for an
// app with one ("" otherwise).
func (req createAppRequest) add(ctx context.Context, groups []db.SingleAppGroup, events ...db.AuditEvent) (db.App, string, error) {
	secret, secretHash := "", ""
	if req.ClientType == "confidential" {
		var err error
		if secret, err = auth.RandomToken(32); err != nil {
			return db.App{}, "", err
		}
		secretHash = auth.HashToken(secret)
	}
	app, err := db.AddApp(ctx, db.App{
		Name: req.Name, PrettyName: deref(req.PrettyName), Description: deref(req.Description),
		HomepageURL: deref(req.HomepageURL), ClientType: req.ClientType,
		RedirectURIs: deref(req.RedirectURIs), PostLogoutRedirectURIs: deref(req.PostLogoutRedirectURIs),
		BackchannelLogoutURIs: deref(req.BackchannelLogoutURIs), RefreshMode: deref(req.RefreshMode),
		IsFirstParty: deref(req.IsFirstParty), AccessTokenTTL: deref(req.AccessTokenTTLSeconds), AccessRule: req.AccessRule,
		GroupIDs: req.GroupIDs, RequireMFA: deref(req.RequireMFA), SigningAlg: deref(req.SigningAlg),
		RequirePKCE:  req.RequirePKCE == nil || *req.RequirePKCE,
		OwnerGroupID: deref(req.OwnerGroupID),
	}, *req.Scopes, secretHash, groups, events...)
	return app, secret, err
}

// setAppAccess sets who may sign in to an app: the access rule and the complete list of linked groups.
// With "groups", only members of a linked group may sign in. With "anyone", every account may; the
// linked groups then only decide which groups the app is told about.
func setAppAccess(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccessRule string   `json:"access_rule"`
		GroupIDs   []string `json:"group_ids"`
		MachineAPI *bool    `json:"machine_api"` // optional: the app's own read-only access to /api/v1/apps/self
		// optional: the machine API gives every listed member's full claims, also of people who never
		// signed in to the app
		MemberDetails *bool `json:"member_details"`
		// optional: people who may not sign in may ask for access; the owners of its linked groups (and
		// Guardian administrators) decide
		Requestable *bool `json:"requestable"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	app, via, ok := appAccess(w, r)
	if !ok {
		return
	}
	if !validAccessRule(req.AccessRule) || !allUUIDs(req.GroupIDs...) {
		httpx.Fail(w, r, fault.Invalid.With("access_rule must be 'groups' or 'anyone'; group_ids must be group ids"))
		return
	}
	id := app.ID
	// Checked first, so a refused request changes nothing.
	if req.MachineAPI != nil {
		if via != "admin" && *req.MachineAPI != app.MachineAPI {
			httpx.Fail(w, r, fault.Forbidden.With("Only administrators turn the machine API on or off"))
			return
		}
		if *req.MachineAPI && app.ClientType != "confidential" {
			httpx.Fail(w, r, fault.MachineNeedsSecret)
			return
		}
	}
	if req.MemberDetails != nil && via != "admin" && *req.MemberDetails != app.MemberDetails {
		httpx.Fail(w, r, fault.Forbidden.With("Only administrators decide whether an app gets its members' details"))
		return
	}
	// Turning on what widens what the app learns about people is a protected change.
	turningOn := (req.MachineAPI != nil && *req.MachineAPI && !app.MachineAPI) ||
		(req.MemberDetails != nil && *req.MemberDetails && !app.MemberDetails)
	if turningOn && !httpx.RequireReauth(w, r) {
		return
	}
	// An app's admins link and unlink only groups they own: a link tells the app who is in the group. When
	// the app gets its members' details, a link tells it everyone's email and profile, so only Guardian
	// administrators change its links (as only they turned the details on).
	if via != "admin" {
		changed := changedGroups(app.GroupIDs, req.GroupIDs)
		if app.MemberDetails && len(changed) > 0 {
			httpx.Fail(w, r, fault.MemberDetailsLinks)
			return
		}
		for _, g := range changed {
			_, owns, err := db.OwnsGroup(r.Context(), httpx.AccountID(r), g)
			if err != nil {
				httpx.Fail(w, r, fault.Internal.From(err).With("failed to update the app"))
				return
			}
			if !owns {
				httpx.Fail(w, r, fault.NotGroupOwner)
				return
			}
		}
	}
	switch err := db.SetAppAccess(r.Context(), id, req.AccessRule, req.GroupIDs, req.MachineAPI, req.MemberDetails, req.Requestable,
		db.Event("app.access_changed", httpx.AccountID(r), id, httpx.ClientIP(r),
			map[string]any{"access_rule": req.AccessRule, "groups": req.GroupIDs, "machine_api": req.MachineAPI,
				"member_details": req.MemberDetails, "requestable": req.Requestable, "via": via})); {
	case errors.Is(err, sql.ErrNoRows):
		httpx.Fail(w, r, fault.AppNotFound)
		return
	case errors.Is(err, db.ErrGroupNotFound), errors.Is(err, db.ErrGroupBound):
		appFail(w, r, err)
		return
	case err != nil:
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to update the app"))
		return
	}
	app, err := db.GetApp(r.Context(), id)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to load the app"))
		return
	}
	httpx.JSON(w, http.StatusOK, app)
}

// changedGroups are the groups in one list but not the other: those a change links or unlinks.
func changedGroups(before, after []string) []string {
	var out []string
	for _, g := range after {
		if !slices.Contains(before, g) {
			out = append(out, g)
		}
	}
	for _, g := range before {
		if !slices.Contains(after, g) {
			out = append(out, g)
		}
	}
	return out
}

func allUUIDs(ids ...string) bool {
	for _, id := range ids {
		if !db.IsUUID(id) {
			return false
		}
	}
	return true
}

// deleteApp removes an app with its secrets, tokens and consents.
func deleteApp(w http.ResponseWriter, r *http.Request) {
	app, err := db.GetApp(r.Context(), chi.URLParam(r, "app"))
	if err != nil {
		appFail(w, r, err)
		return
	}
	if !httpx.RequireReauth(w, r) {
		return
	}
	if err := db.RemoveApp(r.Context(), app.ID, db.Event("app.removed", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"app": app.ID, "name": app.Name})); err != nil {
		appFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

// appAccess decides whether the caller may manage the app in the URL: Guardian admins may, and so may the
// app's admins (the active members of its owner group). Both need a session that passed two-factor. It
// returns how the right was obtained ("admin" or "owner:<owner group key>") for the audit log. When access
// is refused it has already written the response.
func appAccess(w http.ResponseWriter, r *http.Request) (app db.App, via string, ok bool) {
	app, err := db.GetApp(r.Context(), chi.URLParam(r, "app"))
	if err != nil {
		appFail(w, r, err)
		return db.App{}, "", false
	}
	via, ok = delegated(w, r, func(account string) (string, bool, error) { return db.AppAdminVia(r.Context(), account, app.ID) },
		"Only administrators and the app's admins may do this")
	return app, via, ok
}

// validOwnerGroup checks an app's owner group: "" (none) or an existing group that new accounts do not join
// (or every sign-up would become the app's admin). It answers 400 if not.
func validOwnerGroup(w http.ResponseWriter, r *http.Request, id string) bool {
	if p := ownerGroupProblem(r.Context(), id); p != nil {
		httpx.Fail(w, r, p)
		return false
	}
	return true
}

// ownerGroupProblem is what is wrong with an app's owner group, or nil.
func ownerGroupProblem(ctx context.Context, id string) *fault.Problem {
	if id == "" {
		return nil
	}
	g, err := db.GetGroup(ctx, id)
	if err != nil {
		return fault.Invalid.With("owner_group_id must be an existing group")
	}
	if g.JoinByDefault {
		return fault.OwnerJoinsAll.With("owner_group_id: every new account joins that group, so it cannot be an app's admins")
	}
	return nil
}

// listApps returns every app to an administrator, and to anyone else the apps they are an admin of.
func listApps(w http.ResponseWriter, r *http.Request) {
	listDelegated(w, r, db.GetApps, db.AppsAdministeredBy, appFail)
}

// getApp returns the app, with the names of its linked groups (an app admin cannot list every group).
func getApp(w http.ResponseWriter, r *http.Request) {
	app, _, ok := appAccess(w, r)
	if !ok {
		return
	}
	linked, err := db.GroupSummaries(r.Context(), app.GroupIDs)
	if err != nil {
		appFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, struct {
		db.App
		LinkedGroups []db.GroupSummary `json:"linked_groups"`
	}{app, linked})
}

// updateApp changes an app's settings. Only fields present in the body change. The name, client id and
// client type never change; access has its own route.
func updateApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		appSettings
		Enabled *bool `json:"enabled"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	// Checked before the app is read, as for an app without a secret (the more lenient rules), and again
	// below once its type is known.
	if msg := req.problem(true, false); msg != "" {
		httpx.Fail(w, r, fault.Invalid.With(msg))
		return
	}
	current, via, ok := appAccess(w, r)
	if !ok {
		return
	}
	if current.ClientType != "public" {
		if msg := req.problem(false, false); msg != "" {
			httpx.Fail(w, r, fault.Invalid.With(msg))
			return
		}
	} else if req.RequirePKCE != nil && !*req.RequirePKCE {
		httpx.Fail(w, r, fault.Invalid.With(pkceRule))
		return
	}
	// What the people signing in rely on stays with Guardian admins: where their codes go (redirect and
	// sign-out addresses; consent is given per app, not per address, so moving them would carry everyone's
	// consent along), whether the consent screen is skipped, which claims the app may read, whether two-factor
	// is required, and the back-channel logout URIs Guardian's own server sends requests to. App admins may
	// send the current values.
	type guarded struct {
		changed bool
		what    string
	}
	sensitive := []guarded{
		{req.RedirectURIs != nil && !sameSet(*req.RedirectURIs, current.RedirectURIs), "redirect URIs"},
		{req.PostLogoutRedirectURIs != nil && !sameSet(*req.PostLogoutRedirectURIs, current.PostLogoutRedirectURIs), "sign-out redirect URIs"},
		{req.BackchannelLogoutURIs != nil && !sameSet(*req.BackchannelLogoutURIs, current.BackchannelLogoutURIs), "back-channel logout URIs"},
		{req.IsFirstParty != nil && *req.IsFirstParty != current.IsFirstParty, "whether it is first-party"},
		{req.Scopes != nil && !sameSet(*req.Scopes, current.Scopes), "scopes"},
		{req.RequireMFA != nil && *req.RequireMFA != current.RequireMFA, "whether it requires two-factor"},
		{req.RequirePKCE != nil && *req.RequirePKCE != current.RequirePKCE, "whether it requires PKCE"},
		{req.OwnerGroupID != nil && *req.OwnerGroupID != current.OwnerGroupID, "admins"},
	}
	anySensitive := false
	for _, g := range sensitive {
		if !g.changed {
			continue
		}
		anySensitive = true
		if via != "admin" {
			httpx.Fail(w, r, fault.Forbidden.With("Only Guardian administrators change an app's "+g.what))
			return
		}
	}
	// A stolen session must not be enough to redirect an app's sign-ins: confirm it is the administrator.
	if anySensitive && !httpx.RequireReauth(w, r) {
		return
	}
	if req.OwnerGroupID != nil && !validOwnerGroup(w, r, *req.OwnerGroupID) {
		return
	}
	detail := map[string]any{"app": current.ID, "via": via}
	if req.OwnerGroupID != nil {
		detail["owner_group"] = *req.OwnerGroupID
	}
	if req.SigningAlg != nil {
		detail["signing_alg"] = *req.SigningAlg
	}
	if req.Enabled != nil {
		detail["enabled"] = *req.Enabled
	}
	if req.RequireMFA != nil {
		detail["require_mfa"] = *req.RequireMFA
	}
	if req.RequirePKCE != nil {
		detail["require_pkce"] = *req.RequirePKCE
	}
	app, err := db.UpdateApp(r.Context(), current.ID, db.AppUpdate{
		PrettyName: req.PrettyName, Description: req.Description, HomepageURL: req.HomepageURL,
		BackchannelLogoutURIs: req.BackchannelLogoutURIs, RefreshMode: req.RefreshMode, RedirectURIs: req.RedirectURIs,
		PostLogoutRedirectURIs: req.PostLogoutRedirectURIs, Scopes: req.Scopes,
		IsFirstParty: req.IsFirstParty, Enabled: req.Enabled, AccessTokenTTL: req.AccessTokenTTLSeconds,
		RequireMFA: req.RequireMFA, SigningAlg: req.SigningAlg, OwnerGroupID: req.OwnerGroupID,
		RequirePKCE: req.RequirePKCE,
	}, db.Event("app.updated", httpx.AccountID(r), current.ID, httpx.ClientIP(r), detail))
	if err != nil {
		appFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, app)
}

// rotateAppSecret creates a new client secret and returns it once. The app's older secrets keep working
// for grace_seconds (default 0: they stop at once, at most 7 days), so the new one can be rolled out first.
func rotateAppSecret(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GraceSeconds int `json:"grace_seconds"`
	}
	if r.ContentLength != 0 && !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if req.GraceSeconds < 0 || req.GraceSeconds > 7*24*3600 {
		httpx.Fail(w, r, fault.Invalid.With("grace_seconds must be from 0 to 604800 (7 days)"))
		return
	}
	app, via, ok := appAccess(w, r)
	if !ok {
		return
	}
	if app.ClientType != "confidential" {
		httpx.Fail(w, r, fault.NoSecret)
		return
	}
	// Whoever holds the new secret can act as the app: confirm it is the administrator or app admin.
	if !httpx.RequireReauth(w, r) {
		return
	}
	secret, err := auth.RandomToken(32)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	if err := db.RotateAppSecret(r.Context(), app.ID, auth.HashToken(secret), time.Duration(req.GraceSeconds)*time.Second,
		db.Event("app.secret_rotated", httpx.AccountID(r), app.ID, httpx.ClientIP(r), map[string]any{"grace_seconds": req.GraceSeconds, "via": via})); err != nil {
		appFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"client_secret": secret}) // shown once; only the hash is stored
}

// appFail answers a failed app request.
func appFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		httpx.Fail(w, r, fault.AppNotFound)
	case errors.Is(err, db.ErrGroupNotFound):
		httpx.Fail(w, r, fault.UnknownGroup)
	case errors.Is(err, db.ErrGroupBound):
		httpx.Fail(w, r, fault.GroupBound)
	case db.IsUniqueViolation(err):
		httpx.Fail(w, r, fault.AppNameTaken)
	default:
		httpx.Fail(w, r, fault.Internal.From(err))
	}
}

const ttlRule = "access_token_ttl_seconds must be between 15 and 86400"

// validTTL: the token lifetime is how stale an app's view of a user can get. Below 15 seconds apps would
// do little else than refresh; 60 seconds or more is recommended, because clocks differ.
func validTTL(n int) bool { return n >= 15 && n <= 86400 }

// maxBackchannelURIs is how many back-channel logout URIs an app may have: one per server sharing it.
const maxBackchannelURIs = 10

const refreshModeRule = "refresh_mode is for apps without a secret: 'rotating' or 'none'"

func validPublicRefreshMode(m string) bool { return m == "rotating" || m == "none" }

// checkURIs returns what is wrong with an app's URIs, or "". Empty optional URIs are fine. native allows
// redirect and post-logout URIs with a private-use scheme (RFC 8252), for apps without a secret.
func checkURIs(native bool, redirect, postLogout, backchannel []string, homepage string) string {
	if len(backchannel) > maxBackchannelURIs {
		return "An app may have up to 10 back-channel logout URIs"
	}
	for _, u := range append(append([]string{}, redirect...), postLogout...) {
		if len(u) > 2048 || !httpx.ValidAppRedirectURI(u, native) {
			if native {
				return "Invalid URI (must be https, http on localhost, or a private-use scheme such as com.example.app:/callback, without a fragment): " + u
			}
			return "Invalid URI (must be https, or http on localhost, without a fragment; private-use schemes are for apps without a secret): " + u
		}
	}
	for _, u := range append(append([]string{}, backchannel...), homepage) {
		if u != "" && (len(u) > 2048 || !httpx.ValidRedirectURI(u)) {
			return "Invalid URI (must be https, or http on localhost, without a fragment): " + u
		}
	}
	return ""
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}
