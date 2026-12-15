package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"sync"
)

var uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// IsUUID guards queries against invalid input (Postgres errors on malformed uuid literals).
func IsUUID(s string) bool { return uuidRe.MatchString(s) }

// appColumns includes the allowed scopes, so one query loads a complete App.
const appColumns = `id, name, pretty_name, description, COALESCE('/media/' || logo_id, ''), COALESCE(homepage_url, ''),
	client_id, client_type, machine_api, redirect_uris, post_logout_redirect_uris,
	backchannel_logout_uris, is_first_party, access_token_ttl_seconds, refresh_mode, enabled,
	ARRAY(SELECT scope_name FROM app_scope WHERE app_scope.app_id = app.id ORDER BY scope_name),
	access_rule, ARRAY(SELECT group_id::text FROM app_group WHERE app_group.app_id = app.id ORDER BY 1), require_mfa,
	signing_alg, COALESCE(owner_group_id::text, ''), member_details, require_pkce, requestable`

// appFields are the scan destinations for appColumns, in order; a query may select more after them.
func appFields(a *App) []any {
	return []any{&a.ID, &a.Name, &a.PrettyName, &a.Description, &a.LogoURL, &a.HomepageURL,
		&a.ClientID, &a.ClientType, &a.MachineAPI, scanArray(&a.RedirectURIs), scanArray(&a.PostLogoutRedirectURIs),
		scanArray(&a.BackchannelLogoutURIs), &a.IsFirstParty, &a.AccessTokenTTL, &a.RefreshMode, &a.Enabled,
		scanArray(&a.Scopes), &a.AccessRule, scanArray(&a.GroupIDs), &a.RequireMFA, &a.SigningAlg, &a.OwnerGroupID, &a.MemberDetails, &a.RequirePKCE, &a.Requestable}
}

func scanApp(s scanner) (App, error) {
	var a App
	err := s.Scan(appFields(&a)...)
	return a, err
}

// SingleAppGroup is a group AddApp makes for the new app, bound to it.
type SingleAppGroup struct{ Key, DisplayName, Description string }

// AddApp creates an app, its first secret (secretHash, "" for none), its allowed scopes, its linked groups
// and the given single-app groups, bound to it and linked, with events in the same transaction: all or
// nothing. An empty a.AccessRule means "groups": nobody may sign in until a group is linked or the rule is
// changed.
func AddApp(ctx context.Context, a App, scopes []string, secretHash string, groups []SingleAppGroup, events ...AuditEvent) (App, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return App{}, err
	}
	defer tx.Rollback()

	// An app with a secret gets stable refresh tokens: a stolen one is useless without the secret. An app
	// without one (a browser-only or mobile app) gets rotating ones, unless it asked for none.
	refreshMode := "stable"
	if a.ClientType == "public" {
		refreshMode = "rotating"
		if a.RefreshMode == "none" {
			refreshMode = "none"
		}
	}
	var id string
	err = tx.QueryRow(
		`INSERT INTO app (name, pretty_name, description, homepage_url, client_type,
			redirect_uris, post_logout_redirect_uris, backchannel_logout_uris, is_first_party, access_token_ttl_seconds, access_rule,
			refresh_mode, require_mfa, signing_alg, owner_group_id, require_pkce)
		 VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6, $7, $8, $9, COALESCE(NULLIF($10, 0), 300),
		         COALESCE(NULLIF($11, ''), 'groups'), $12, $13, COALESCE(NULLIF($14, ''), 'RS256'), NULLIF($15, '')::uuid,
		         $16 OR $5 = 'public')
		 RETURNING id`,
		a.Name, a.PrettyName, a.Description, a.HomepageURL, a.ClientType,
		strArray(a.RedirectURIs), strArray(a.PostLogoutRedirectURIs), strArray(a.BackchannelLogoutURIs), a.IsFirstParty,
		a.AccessTokenTTL, a.AccessRule, refreshMode, a.RequireMFA, a.SigningAlg, a.OwnerGroupID, a.RequirePKCE).Scan(&id)
	if err != nil {
		slog.Error("failed to create an app", "app", a.Name, "error", err)
		return App{}, err
	}
	if secretHash != "" {
		if _, err := tx.Exec(`INSERT INTO app_secret (app_id, secret_hash) VALUES ($1, $2)`, id, secretHash); err != nil {
			return App{}, err
		}
	}
	if _, err := tx.Exec(
		`INSERT INTO app_scope (app_id, scope_name) SELECT $1::uuid, name FROM scope
		 WHERE name = ANY($2)`, id, strArray(scopes)); err != nil {
		return App{}, err
	}
	if err := linkAppGroups(tx, id, a.GroupIDs); err != nil {
		return App{}, err
	}
	for _, g := range groups {
		var gid string
		if err := tx.QueryRow(`INSERT INTO user_group (key, display_name, description) VALUES ($1, $2, $3) RETURNING id`,
			g.Key, g.DisplayName, g.Description).Scan(&gid); err != nil {
			return App{}, fmt.Errorf("group %q: %w", g.Key, err)
		}
		if err := bindGroup(tx, gid, id); err != nil {
			return App{}, fmt.Errorf("group %q: %w", g.Key, err)
		}
	}
	if err := writeEvents(tx, appEvents(events, id)); err != nil {
		return App{}, err
	}
	if err := tx.Commit(); err != nil {
		return App{}, err
	}
	return GetApp(ctx, id)
}

// RemoveApp deletes an app. Groups bound to it stay, bound to no app, with the time the app was deleted.
func RemoveApp(ctx context.Context, id string, events ...AuditEvent) error {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE user_group SET bound_app_deleted_at = now() WHERE bound_app_id = $1`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM media WHERE id = (SELECT logo_id FROM app WHERE id = $1)`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM app WHERE id = $1`, id); err != nil {
		return err
	}
	if err := writeEvents(tx, events); err != nil {
		return err
	}
	return tx.Commit()
}

func GetApp(ctx context.Context, id string) (App, error) {
	if !IsUUID(id) {
		return App{}, sql.ErrNoRows
	}
	return scanApp(pool(ctx).QueryRow(`SELECT `+appColumns+` FROM app WHERE id = $1`, id))
}

func GetAppByClientID(ctx context.Context, clientID string) (App, error) {
	if !IsUUID(clientID) {
		return App{}, sql.ErrNoRows
	}
	return scanApp(pool(ctx).QueryRow(`SELECT `+appColumns+` FROM app WHERE client_id = $1`, clientID))
}

// GetAppByClientIDAndSecret authenticates a confidential client in ONE query: it returns the app only if it
// is enabled and secretHash matches one of its active secrets.
func GetAppByClientIDAndSecret(ctx context.Context, clientID, secretHash string) (App, error) {
	if !IsUUID(clientID) {
		return App{}, sql.ErrNoRows
	}
	return scanApp(pool(ctx).QueryRow(
		`SELECT `+appColumns+` FROM app
		 WHERE client_id = $1 AND enabled
		   AND EXISTS (SELECT 1 FROM app_secret s WHERE s.app_id = app.id AND s.secret_hash = $2
		               AND (s.expires_at IS NULL OR s.expires_at > now()))`,
		clientID, secretHash))
}

func GetApps(ctx context.Context) ([]App, error) {
	rows, err := pool(ctx).Query(`SELECT ` + appColumns + ` FROM app ORDER BY pretty_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []App{}
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		apps = append(apps, a)
	}
	return apps, rows.Err()
}

// GetScopes returns scope details (for the consent screen).
func GetScopes(ctx context.Context, names []string) ([]Scope, error) {
	rows, err := pool(ctx).Query(
		`SELECT name, description, claims FROM scope WHERE name = ANY($1) ORDER BY name`, strArray(names))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scope
	for rows.Next() {
		var s Scope
		if err := rows.Scan(&s.Name, &s.Description, scanArray(&s.Claims)); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// ListScopes returns every standard scope (the ones not belonging to one app), for the app settings.
func ListScopes(ctx context.Context) ([]Scope, error) {
	rows, err := pool(ctx).Query(`SELECT name, description, claims FROM scope ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scope{}
	for rows.Next() {
		var s Scope
		if err := rows.Scan(&s.Name, &s.Description, scanArray(&s.Claims)); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// scopeClaims caches the claims of each scope. Scopes are seed data that nothing changes while Guardian
// runs, so every token and /userinfo answer reads them from memory; a scope not in the cache reloads it.
var scopeClaims struct {
	sync.RWMutex
	byName map[string][]string
}

// ScopeClaims returns the claim names the scopes grant, each once.
func ScopeClaims(ctx context.Context, scopes []string) []string {
	scopeClaims.RLock()
	m := scopeClaims.byName
	scopeClaims.RUnlock()
	for _, s := range scopes {
		if _, ok := m[s]; !ok {
			m = reloadScopeClaims(ctx)
			break
		}
	}
	var out []string
	for _, s := range scopes {
		for _, c := range m[s] {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

func reloadScopeClaims(ctx context.Context) map[string][]string {
	m := map[string][]string{}
	rows, err := pool(ctx).Query(`SELECT name, claims FROM scope`)
	if err != nil {
		slog.Error("failed to read the scopes", "error", err)
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var claims []string
		if rows.Scan(&name, scanArray(&claims)) == nil {
			m[name] = claims
		}
	}
	scopeClaims.Lock()
	scopeClaims.byName = m
	scopeClaims.Unlock()
	return m
}

// HomeApp is an app on a user's home page (H0).
type HomeApp struct {
	App       App
	Connected bool // the user has signed in to it
}

// AppsForHome returns the enabled apps with a homepage that the account may sign in to, by name, each
// marked connected when the account has signed in to it before. The access rule is the same as at sign-in
// (AccountMayUseApp).
func AppsForHome(ctx context.Context, accountID string) ([]HomeApp, error) {
	rows, err := pool(ctx).Query(
		`SELECT `+appColumns+`,
		        EXISTS (SELECT 1 FROM app_user u WHERE u.app_id = app.id AND u.account_id = $1)
		 FROM app
		 WHERE enabled AND COALESCE(homepage_url, '') <> ''
		   AND (access_rule = 'anyone' OR EXISTS (
		        SELECT 1 FROM group_member m JOIN app_group ag ON ag.group_id = m.group_id
		        WHERE ag.app_id = app.id AND m.account_id = $1 AND `+activeMember+`))
		 ORDER BY lower(pretty_name), name`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []HomeApp{}
	for rows.Next() {
		var a App
		var connected bool
		err := rows.Scan(append(appFields(&a), &connected)...)
		if err != nil {
			return nil, err
		}
		apps = append(apps, HomeApp{App: a, Connected: connected})
	}
	return apps, rows.Err()
}

// AppAdminVia reports whether the account is one of the app's admins (an active member of its owner group),
// and the owner group's key for the audit log.
func AppAdminVia(ctx context.Context, accountID, appID string) (ownerKey string, ok bool, err error) {
	if !IsUUID(appID) {
		return "", false, nil
	}
	err = pool(ctx).QueryRow(
		`SELECT o.key FROM app a
		 JOIN user_group o ON o.id = a.owner_group_id
		 JOIN group_member m ON m.group_id = o.id AND m.account_id = $1 AND `+activeMember+`
		 WHERE a.id = $2`, accountID, appID).Scan(&ownerKey)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return ownerKey, err == nil, err
}

// AppsAdministeredBy returns the apps the account is an admin of, by name.
func AppsAdministeredBy(ctx context.Context, accountID string) ([]App, error) {
	rows, err := pool(ctx).Query(`SELECT `+appColumns+` FROM app
		WHERE EXISTS (SELECT 1 FROM group_member m WHERE m.group_id = app.owner_group_id AND m.account_id = $1 AND `+activeMember+`)
		ORDER BY pretty_name`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EnabledAppRedirectURIs returns the redirect URIs of every enabled app, for CORS: the browser origins that
// may call the token, userinfo and revocation endpoints.
func EnabledAppRedirectURIs(ctx context.Context) ([]string, error) {
	var uris []string
	err := pool(ctx).QueryRow(
		`SELECT COALESCE(array_agg(DISTINCT u), '{}') FROM app, unnest(redirect_uris) AS u WHERE enabled`).Scan(scanArray(&uris))
	return uris, err
}
