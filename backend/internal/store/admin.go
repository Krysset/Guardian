package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// revokeAccountSessions ends every live session of an account except keepSessionID (may be ""), and
// their refresh tokens. It returns the back-channel logouts to send, collected before the sessions end.
func revokeAccountSessions(tx *txn, accountID, keepSessionID string) ([]LogoutNotice, error) {
	keep := keepSessionID
	if keep == "" {
		keep = "00000000-0000-0000-0000-000000000000"
	}
	notices, err := logoutNotices(tx,
		`SELECT a.client_id, bc.uri, a.signing_alg, s.account_id, s.id
		 FROM session s JOIN session_app sa ON sa.session_id = s.id JOIN app a ON a.id = sa.app_id
		 CROSS JOIN LATERAL unnest(a.backchannel_logout_uris) AS bc(uri)
		 WHERE s.account_id = $1 AND s.id <> $2 AND s.revoked_at IS NULL AND s.expires_at > now()`, accountID, keep)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`UPDATE refresh_token SET revoked_at = now()
		 WHERE account_id = $1 AND session_id <> $2 AND revoked_at IS NULL`, accountID, keep); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(
		`UPDATE session SET revoked_at = now() WHERE account_id = $1 AND id <> $2 AND revoked_at IS NULL`, accountID, keep); err != nil {
		return nil, err
	}
	return notices, nil
}

// RevokeOtherSessions ends every session of the account except keepSessionID, for example after the
// user changed their password.
func RevokeOtherSessions(ctx context.Context, accountID, keepSessionID string) ([]LogoutNotice, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	notices, err := revokeAccountSessions(tx, accountID, keepSessionID)
	if err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

// AccountUpdate lists the account fields to change; nil fields are left alone. An empty string clears an
// optional field.
type AccountUpdate struct {
	Username, DisplayName, GivenName, FamilyName, Locale, Zoneinfo *string
	// Email is only for administrators: an address an administrator sets counts as verified. Users set
	// their own address through email verification (release 0.3).
	Email *string
	// Status is "active" or "disabled". Disabling ends every session, and is refused for the last
	// administrator (ErrLastAdmin).
	Status *string
}

// UpdateAccount applies u in one transaction. It returns the updated account and, when the account was
// disabled, the back-channel logouts to send. A missing account is sql.ErrNoRows; a taken username or
// email is a unique violation.
func UpdateAccount(ctx context.Context, id string, u AccountUpdate, events ...AuditEvent) (Account, []LogoutNotice, error) {
	if !IsUUID(id) {
		return Account{}, nil, sql.ErrNoRows
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return Account{}, nil, err
	}
	defer tx.Rollback()

	disabling := u.Status != nil && *u.Status == "disabled"
	if disabling {
		// Lock first, so a concurrent change cannot remove the last administrator in between.
		adminGroupID, err := lockAdminGroup(tx)
		if err != nil {
			return Account{}, nil, err
		}
		var isAdmin bool
		if err := tx.QueryRow(
			`SELECT EXISTS (SELECT 1 FROM group_member m WHERE m.group_id = $1 AND m.account_id = $2 AND `+activeMember+`)`,
			adminGroupID, id).Scan(&isAdmin); err != nil {
			return Account{}, nil, err
		}
		if isAdmin {
			if n, err := otherPermanentAdmins(tx, adminGroupID, id); err != nil {
				return Account{}, nil, err
			} else if n == 0 {
				return Account{}, nil, ErrLastAdmin
			}
		}
	}

	// A nil field keeps its value (SQL NULL); "" clears an optional one.
	res, err := tx.Exec(`UPDATE account SET updated_at = now(),
			username     = COALESCE($2, username),
			display_name = CASE WHEN $3::text IS NULL THEN display_name ELSE NULLIF($3, '') END,
			given_name   = CASE WHEN $4::text IS NULL THEN given_name ELSE NULLIF($4, '') END,
			family_name  = CASE WHEN $5::text IS NULL THEN family_name ELSE NULLIF($5, '') END,
			locale       = CASE WHEN $6::text IS NULL THEN locale ELSE NULLIF($6, '') END,
			zoneinfo     = CASE WHEN $7::text IS NULL THEN zoneinfo ELSE NULLIF($7, '') END,
			email        = CASE WHEN $8::text IS NULL THEN email ELSE NULLIF($8, '') END,
			status       = COALESCE($9, status)
		 WHERE id = $1 AND deleted_at IS NULL`,
		id, u.Username, u.DisplayName, u.GivenName, u.FamilyName, u.Locale, u.Zoneinfo, u.Email, u.Status)
	if err != nil {
		return Account{}, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Account{}, nil, sql.ErrNoRows
	}
	if u.Email != nil {
		if _, err := tx.Exec(voidResetLinks, id); err != nil {
			return Account{}, nil, err
		}
	}
	var notices []LogoutNotice
	if disabling {
		if notices, err = revokeAccountSessions(tx, id, ""); err != nil {
			return Account{}, nil, err
		}
	}
	acct, err := scanAccount(tx.QueryRow(`SELECT `+accountColumns+` FROM account WHERE id = $1`, id))
	if err != nil {
		return Account{}, nil, err
	}
	if err := writeEvents(tx, events); err != nil {
		return Account{}, nil, err
	}
	return acct, notices, tx.Commit()
}

// CreateAccountWithEmail creates an account for an administrator. A non-empty email counts as verified. The
// password is the administrator's choice, so the user must choose their own at the first sign-in (A3, U3).
func CreateAccountWithEmail(ctx context.Context, username, passwordHash, email string, events ...AuditEvent) (Account, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return Account{}, err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRow(withDefaultGroups(
		`INSERT INTO account (username, password_hash, email, must_change_password)
		 VALUES ($1, $2, NULLIF($3, ''), true) RETURNING id`),
		username, passwordHash, email).Scan(&id)
	if err != nil {
		return Account{}, err
	}
	if err := writeEvents(tx, events, "target", id); err != nil {
		return Account{}, err
	}
	if err := tx.Commit(); err != nil {
		return Account{}, err
	}
	return GetAccount(ctx, id)
}

// SetPasswordByAdmin replaces an account's password, makes the user choose a new one at their next
// sign-in, and ends all of the account's sessions. It returns the back-channel logouts to send.
func SetPasswordByAdmin(ctx context.Context, id, hash string, events ...AuditEvent) ([]LogoutNotice, error) {
	if !IsUUID(id) {
		return nil, sql.ErrNoRows
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(
		`UPDATE account SET password_hash = $2, must_change_password = TRUE, updated_at = now()
		 WHERE id = $1 AND deleted_at IS NULL`, id, hash)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	notices, err := revokeAccountSessions(tx, id, "")
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(voidResetLinks, id); err != nil {
		return nil, err
	}
	if err := writeEvents(tx, events); err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

// AccountFilter selects accounts for ListAccounts.
type AccountFilter struct {
	Query  string // matched case-insensitively against username, display name and email
	Status string // "active", "disabled", "pending" (a sign-up not confirmed yet), "must_change_password" (active, with a temporary password), or "" for any
	After  string // cursor: list accounts whose lower-case username sorts after this
	Limit  int
}

// accountWhere is the WHERE clause (and its arguments) for the filter's query and status, without the cursor.
func accountWhere(f AccountFilter, args []any) ([]string, []any) {
	where := []string{"deleted_at IS NULL"}
	if f.Query != "" {
		args = append(args, "%"+likeEscape(strings.ToLower(f.Query))+"%")
		p := "$" + strconv.Itoa(len(args))
		where = append(where, "(lower(username) LIKE "+p+" OR lower(COALESCE(display_name, '')) LIKE "+p+
			" OR lower(COALESCE(email, '')) LIKE "+p+")")
	}
	switch f.Status {
	case "":
	case "must_change_password":
		where = append(where, "status = 'active' AND must_change_password")
	default:
		args = append(args, f.Status)
		where = append(where, "status = $"+strconv.Itoa(len(args)))
	}
	return where, args
}

// CountAccounts returns how many accounts match the filter's query and status, on every page.
func CountAccounts(ctx context.Context, f AccountFilter) (int, error) {
	where, args := accountWhere(f, nil)
	var n int
	err := pool(ctx).QueryRow(`SELECT count(*) FROM account WHERE `+strings.Join(where, " AND "), args...).Scan(&n)
	return n, err
}

// ListAccounts returns accounts ordered by lower-case username (byte order), at most f.Limit of them.
func ListAccounts(ctx context.Context, f AccountFilter) ([]Account, error) {
	// Byte order ("C"), so paging does not depend on the database's locale.
	where, args := accountWhere(f, []any{strings.ToLower(f.After)})
	where = append(where, `lower(username) COLLATE "C" > $1`)
	args = append(args, f.Limit)
	rows, err := pool(ctx).Query(
		`SELECT `+accountColumns+` FROM account WHERE `+strings.Join(where, " AND ")+
			` ORDER BY lower(username) COLLATE "C" LIMIT $`+strconv.Itoa(len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Account{}
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// likeEscape makes % and _ in user input match themselves in a LIKE pattern (the default escape is \).
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// Membership is one group an account is in.
type Membership struct {
	GroupID     string     `json:"group_id"`
	Key         string     `json:"key"`
	DisplayName string     `json:"display_name"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
}

// AccountGroups lists the groups an account is an active member of, by key.
func AccountGroups(ctx context.Context, accountID string) ([]Membership, error) {
	rows, err := pool(ctx).Query(
		`SELECT g.id, g.key, g.display_name, m.expires_at FROM group_member m JOIN user_group g ON g.id = m.group_id
		 WHERE m.account_id = $1 AND `+activeMember+` ORDER BY g.key`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Membership{}
	for rows.Next() {
		var m Membership
		var expires sql.NullTime
		if err := rows.Scan(&m.GroupID, &m.Key, &m.DisplayName, &expires); err != nil {
			return nil, err
		}
		if expires.Valid {
			t := expires.Time.UTC()
			m.ExpiresAt = &t
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// AppUpdate lists the app settings to change; nil fields are left alone. The name, client id and client
// type never change, and access (rule, groups, machine API) has its own call.
type AppUpdate struct {
	PrettyName, Description, HomepageURL, SigningAlg, OwnerGroupID, RefreshMode *string
	RedirectURIs, PostLogoutRedirectURIs, BackchannelLogoutURIs, Scopes         *[]string
	IsFirstParty, Enabled, RequireMFA, RequirePKCE                              *bool
	AccessTokenTTL                                                              *int
}

// UpdateApp applies u in one transaction. A missing app is sql.ErrNoRows. A nil field keeps its value (SQL
// NULL, kept by COALESCE); "" clears an optional text field.
func UpdateApp(ctx context.Context, id string, u AppUpdate, events ...AuditEvent) (App, error) {
	if !IsUUID(id) {
		return App{}, sql.ErrNoRows
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return App{}, err
	}
	defer tx.Rollback()

	res, err := tx.Exec(`UPDATE app SET
			pretty_name               = COALESCE($2, pretty_name),
			description               = COALESCE($3, description),
			homepage_url              = CASE WHEN $4::text IS NULL THEN homepage_url ELSE NULLIF($4, '') END,
			backchannel_logout_uris   = COALESCE($5::text[], backchannel_logout_uris),
			refresh_mode              = COALESCE($6, refresh_mode),
			redirect_uris             = COALESCE($7::text[], redirect_uris),
			post_logout_redirect_uris = COALESCE($8::text[], post_logout_redirect_uris),
			is_first_party            = COALESCE($9, is_first_party),
			require_mfa               = COALESCE($10, require_mfa),
			enabled                   = COALESCE($11, enabled),
			access_token_ttl_seconds  = COALESCE($12, access_token_ttl_seconds),
			signing_alg               = COALESCE($13, signing_alg),
			owner_group_id            = CASE WHEN $14::text IS NULL THEN owner_group_id ELSE NULLIF($14, '')::uuid END,
			require_pkce              = COALESCE($15, require_pkce)
		 WHERE id = $1`,
		id, u.PrettyName, u.Description, u.HomepageURL, u.BackchannelLogoutURIs, u.RefreshMode,
		u.RedirectURIs, u.PostLogoutRedirectURIs, u.IsFirstParty, u.RequireMFA, u.Enabled, u.AccessTokenTTL,
		u.SigningAlg, u.OwnerGroupID, u.RequirePKCE)
	if err != nil {
		return App{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return App{}, sql.ErrNoRows
	}
	if u.Scopes != nil {
		if _, err := tx.Exec(`DELETE FROM app_scope WHERE app_id = $1`, id); err != nil {
			return App{}, err
		}
		if _, err := tx.Exec(
			`INSERT INTO app_scope (app_id, scope_name) SELECT $1::uuid, name FROM scope
			 WHERE name = ANY($2)`, id, strArray(*u.Scopes)); err != nil {
			return App{}, err
		}
	}
	if err := writeEvents(tx, events); err != nil {
		return App{}, err
	}
	if err := tx.Commit(); err != nil {
		return App{}, err
	}
	return GetApp(ctx, id)
}

// RotateAppSecret adds a new secret for an app. The app's other secrets stop working after grace (at
// once when grace is 0), so the new secret can be rolled out before the old one ends.
func RotateAppSecret(ctx context.Context, appID, secretHash string, grace time.Duration, events ...AuditEvent) error {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(
		`UPDATE app_secret SET expires_at = now() + make_interval(secs => $2)
		 WHERE app_id = $1 AND (expires_at IS NULL OR expires_at > now() + make_interval(secs => $2))`,
		appID, grace.Seconds()); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO app_secret (app_id, secret_hash) VALUES ($1, $2)`, appID, secretHash); err != nil {
		return err
	}
	if err := writeEvents(tx, events); err != nil {
		return err
	}
	return tx.Commit()
}

// AuditEntry is one row of the audit log.
type AuditEntry struct {
	ID             int64          `json:"id"`
	OccurredAt     time.Time      `json:"occurred_at"`
	EventType      string         `json:"event_type"`
	ActorAccountID string         `json:"actor_account_id,omitempty"`
	ActorAppID     string         `json:"actor_app_id,omitempty"`
	ActorUsername  string         `json:"actor_username,omitempty"`  // "" once the account is erased
	TargetUsername string         `json:"target_username,omitempty"` // the account it was about (metadata "target" or "account"), while it exists
	AppName        string         `json:"app_name,omitempty"`        // the app's display name (actor app or metadata "app"), while it exists
	GroupName      string         `json:"group_name,omitempty"`      // the group's display name (metadata "group"), while it exists
	IPAddress      string         `json:"ip_address,omitempty"`
	Metadata       map[string]any `json:"metadata"`
}

// AuditFilter selects audit entries for ListAudit.
type AuditFilter struct {
	EventType string // exact event type, or "" for all
	AccountID string // entries whose actor is this account, or "" for all
	About     string // entries this account did or that were done to it (metadata "account" or "target"), or "" for all
	App       string // entries about this app (its id as the actor app, or metadata "app"), or "" for all
	Before    int64  // cursor: entries with a smaller id; 0 for the newest
	Limit     int
}

// uuidOrNull casts a text expression to a uuid, or NULL when it is not one, so metadata written by older
// versions can never break the query.
func uuidOrNull(expr string) string {
	return "(CASE WHEN " + expr + " ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN (" + expr + ")::uuid END)"
}

// AccountIDByUsername finds an account by its username, including one in its deletion grace period, for
// filtering the audit log. An erased account has no username.
func AccountIDByUsername(ctx context.Context, username string) (string, error) {
	var id string
	err := pool(ctx).QueryRow(`SELECT id FROM account WHERE lower(username) = lower($1)`, username).Scan(&id)
	return id, err
}

// ListAudit returns audit entries, newest first.
func ListAudit(ctx context.Context, f AuditFilter) ([]AuditEntry, error) {
	where := []string{"TRUE"}
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	if f.Before > 0 {
		where = append(where, "l.id < "+arg(f.Before))
	}
	if f.EventType != "" {
		where = append(where, "l.event_type = "+arg(f.EventType))
	}
	if f.AccountID != "" {
		where = append(where, "l.actor_account_id = "+arg(f.AccountID)+"::uuid")
	}
	// "About an account" and "about an app" each match an id in one of a few places. Each place has its own
	// index, so the entries are found as one branch per place (UNION ALL), each already in order and cut to
	// the page, instead of an OR that would walk the whole log for an account with few entries.
	arms := []string{""}
	cross := func(alternatives ...string) {
		var next []string
		for _, a := range arms {
			for _, b := range alternatives {
				next = append(next, a+" AND "+b)
			}
		}
		arms = next
	}
	if f.About != "" {
		p := arg(f.About) // used as text in every place, so Postgres infers one type for it
		cross("l.actor_account_id = "+p+"::text::uuid", "l.metadata->>'account' = "+p+"::text", "l.metadata->>'target' = "+p+"::text")
	}
	if f.App != "" {
		p := arg(f.App)
		cross("l.actor_app_id = "+p+"::text::uuid", "l.metadata->>'app' = "+p+"::text")
	}
	limit := arg(f.Limit)
	if len(arms) > 1 {
		branches := make([]string, len(arms))
		for i, a := range arms {
			branches[i] = "(SELECT l.id FROM audit_log l WHERE " + strings.Join(where, " AND ") + a + " ORDER BY l.id DESC LIMIT " + limit + ")"
		}
		where = []string{"l.id IN (" + strings.Join(branches, " UNION ALL ") + ")"}
	}
	rows, err := pool(ctx).Query(
		`SELECT l.id, l.occurred_at, l.event_type, COALESCE(l.actor_account_id::text, ''), COALESCE(l.actor_app_id::text, ''),
		        COALESCE(host(l.ip_address), ''), l.metadata, COALESCE(a.username, ''),
		        COALESCE(t.username, ''), COALESCE(p.pretty_name, ''), COALESCE(g.display_name, '')
		 FROM audit_log l
		 LEFT JOIN account a ON a.id = l.actor_account_id
		 LEFT JOIN account t ON t.id = `+uuidOrNull("COALESCE(l.metadata->>'target', l.metadata->>'account')")+`
		 LEFT JOIN app p ON p.id = COALESCE(l.actor_app_id, `+uuidOrNull("l.metadata->>'app'")+`)
		 LEFT JOIN user_group g ON g.id = `+uuidOrNull("l.metadata->>'group'")+`
		 WHERE `+strings.Join(where, " AND ")+` ORDER BY l.id DESC LIMIT `+limit, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var meta []byte
		if err := rows.Scan(&e.ID, &e.OccurredAt, &e.EventType, &e.ActorAccountID, &e.ActorAppID, &e.IPAddress, &meta, &e.ActorUsername,
			&e.TargetUsername, &e.AppName, &e.GroupName); err != nil {
			return nil, err
		}
		e.OccurredAt = e.OccurredAt.UTC()
		if err := json.Unmarshal(meta, &e.Metadata); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
