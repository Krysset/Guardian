package store

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"guardian/internal/settings"
)

const accountColumns = `id, username, COALESCE(display_name, ''), COALESCE(given_name, ''), COALESCE(family_name, ''),
	COALESCE('/media/' || picture_id, ''), COALESCE(locale, ''), COALESCE(zoneinfo, ''),
	COALESCE(email, ''), email IS NOT NULL,
	status, must_change_password, created_at, updated_at, last_login_at, password_hash IS NOT NULL`

type scanner interface{ Scan(dest ...any) error }

func scanAccount(s scanner, extra ...any) (Account, error) {
	var a Account
	var lastLogin sql.NullTime
	dest := []any{&a.ID, &a.Username, &a.DisplayName, &a.GivenName, &a.FamilyName, &a.PictureURL, &a.Locale, &a.Zoneinfo,
		&a.Email, &a.EmailVerified, &a.Status, &a.MustChangePassword, &a.CreatedAt, &a.UpdatedAt, &lastLogin, &a.HasPassword}
	dest = append(dest, extra...)
	err := s.Scan(dest...)
	// Times leave the API in UTC, whatever time zone the server runs in.
	a.CreatedAt, a.UpdatedAt = a.CreatedAt.UTC(), a.UpdatedAt.UTC()
	if lastLogin.Valid {
		t := lastLogin.Time.UTC()
		a.LastLoginAt = &t
	}
	return a, err
}

// UniqueViolationOn reports which unique index a duplicate violated ("ux_account_email", say), or "".
func UniqueViolationOn(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return pgErr.ConstraintName
	}
	return ""
}

// IsUniqueViolation reports whether err is a Postgres unique-constraint violation.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func GetAccount(ctx context.Context, id string) (Account, error) {
	if !IsUUID(id) {
		return Account{}, sql.ErrNoRows
	}
	return scanAccount(pool(ctx).QueryRow(
		`SELECT `+accountColumns+` FROM account WHERE id = $1 AND deleted_at IS NULL`, id))
}

// GetAccountByUsername also returns the stored password hash ("" if the account has none).
func GetAccountByUsername(ctx context.Context, username string) (Account, string, error) {
	var hash string
	a, err := scanAccount(pool(ctx).QueryRow(
		`SELECT `+accountColumns+`, COALESCE(password_hash, '') FROM account
		 WHERE lower(username) = lower($1) AND deleted_at IS NULL`, username), &hash)
	return a, hash, err
}

// GetAccountForLogin finds the account to sign in by its username or its (always confirmed) email address.
// Usernames cannot contain "@", so the two never clash.
func GetAccountForLogin(ctx context.Context, login string) (Account, string, error) {
	if !strings.Contains(login, "@") {
		return GetAccountByUsername(ctx, login)
	}
	var hash string
	a, err := scanAccount(pool(ctx).QueryRow(
		`SELECT `+accountColumns+`, COALESCE(password_hash, '') FROM account
		 WHERE lower(email) = lower($1) AND deleted_at IS NULL`, login), &hash)
	return a, hash, err
}

func GetPasswordHash(ctx context.Context, id string) (string, error) {
	var hash string
	err := pool(ctx).QueryRow(
		`SELECT COALESCE(password_hash, '') FROM account WHERE id = $1 AND deleted_at IS NULL`, id).Scan(&hash)
	return hash, err
}

// withDefaultGroups wraps an INSERT INTO account ... RETURNING id so that the new account also joins every
// group marked join_by_default, in the same statement.
func withDefaultGroups(insert string) string {
	return `WITH a AS (` + insert + `), m AS (
		INSERT INTO group_member (group_id, account_id) SELECT g.id, a.id FROM user_group g, a WHERE g.join_by_default)
		SELECT id FROM a`
}

// CreateAccount creates an active account; it joins the default groups.
func CreateAccount(ctx context.Context, username, passwordHash string) (Account, error) {
	var id string
	err := pool(ctx).QueryRow(withDefaultGroups(
		`INSERT INTO account (username, password_hash) VALUES ($1, $2) RETURNING id`), username, passwordHash).Scan(&id)
	if err != nil {
		slog.Error("failed to create an account", "error", err)
		return Account{}, err
	}
	return GetAccount(ctx, id)
}

// UpdatePasswordHash sets the account's own new password, and ends its unused reset links.
func UpdatePasswordHash(ctx context.Context, id, hash string) error {
	_, err := pool(ctx).Exec(
		`WITH void AS (`+voidResetLinks+`)
		 UPDATE account SET password_hash = $2, must_change_password = FALSE, updated_at = now() WHERE id = $1`, id, hash)
	return err
}

// ChangePasswordEndingOtherSessions sets the account's new password hash and ends its other sessions (all
// but keepSessionID) in one transaction, so a changed password is never left with someone else still signed
// in with the old one. It returns the back-channel logouts to send.
func ChangePasswordEndingOtherSessions(ctx context.Context, id, hash, keepSessionID string) ([]LogoutNotice, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`WITH void AS (`+voidResetLinks+`)
		 UPDATE account SET password_hash = $2, must_change_password = FALSE, updated_at = now() WHERE id = $1`, id, hash); err != nil {
		return nil, err
	}
	notices, err := revokeAccountSessions(tx, id, keepSessionID)
	if err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

func TouchLogin(ctx context.Context, id string) {
	pool(ctx).Exec(`UPDATE account SET last_login_at = now() WHERE id = $1`, id)
}

// SoftDeleteAccount deletes an account: it is disabled at once, its sessions and refresh tokens end, and
// it is erased after DELETION_GRACE_PERIOD. Its group memberships are taken away (a deleted account must not
// count as a member, for example as an administrator) and kept with the account, to be given back if it
// is restored. by is who deleted it. It returns the back-channel logouts to send, so apps that support
// them drop the user at once, and refuses to delete the last administrator (ErrLastAdmin).
func SoftDeleteAccount(ctx context.Context, id, by string, events ...AuditEvent) ([]LogoutNotice, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	adminGroupID, err := lockAdminGroup(tx)
	if err != nil {
		return nil, err
	}
	var isAdmin bool
	if err := tx.QueryRow(
		`SELECT EXISTS (SELECT 1 FROM group_member WHERE group_id = $1 AND account_id = $2)`, adminGroupID, id).Scan(&isAdmin); err != nil {
		return nil, err
	}
	if isAdmin {
		if n, err := otherPermanentAdmins(tx, adminGroupID, id); err != nil {
			return nil, err
		} else if n == 0 {
			return nil, ErrLastAdmin
		}
	}
	notices, err := revokeAccountSessions(tx, id, "")
	if err != nil {
		return nil, err
	}
	res, err := tx.Exec(`UPDATE account SET deleted_at = now(), status = 'disabled', deleted_by = NULLIF($2, '')::uuid,
			erase_after = now() + make_interval(secs => $3),
			held_memberships = (SELECT COALESCE(jsonb_agg(jsonb_build_object('group_id', m.group_id, 'added_by', m.added_by,
				'added_at', m.added_at, 'expires_at', m.expires_at)), '[]') FROM group_member m WHERE m.account_id = $1)
		 WHERE id = $1 AND deleted_at IS NULL`, id, by, settings.Get().DeletionGrace.Seconds())
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, sql.ErrNoRows
	}
	if _, err := tx.Exec(`DELETE FROM group_member WHERE account_id = $1`, id); err != nil {
		return nil, err
	}
	// Its open requests for access end too: approving one would add a member outside held_memberships.
	if _, err := tx.Exec(`UPDATE access_request SET decision = 'withdrawn', decided_at = now()
		WHERE account_id = $1 AND decision IS NULL`, id); err != nil {
		return nil, err
	}
	// Notifications waiting for others' daily summaries that name it (its requests) go: they would mail
	// the name of someone who left.
	if _, err := tx.Exec(`DELETE FROM notification_pending WHERE about = $1`, id); err != nil {
		return nil, err
	}
	var eraseAfter time.Time
	if err := tx.QueryRow(`SELECT erase_after FROM account WHERE id = $1`, id).Scan(&eraseAfter); err != nil {
		return nil, err
	}
	if err := writeEvents(tx, events, "erase_after", eraseAfter); err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

// queryer is the part of the pool and of a transaction that logoutNotices needs.
type queryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// logoutNotices runs a query that returns client_id, one back-channel logout URI, signing_alg, account_id,
// session_id: one row per URI.
func logoutNotices(q queryer, query string, args ...any) ([]LogoutNotice, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogoutNotice
	for rows.Next() {
		var n LogoutNotice
		if err := rows.Scan(&n.ClientID, &n.URI, &n.SigningAlg, &n.AccountID, &n.SessionID); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// seededAdminWaiting finds the seeded admin account while it still waits for its first password: no
// password, never signed in, no security key. An admin that removed its password to sign in with passkeys
// only is not waiting, and is never given one at the next start.
const seededAdminWaiting = `username = 'admin' AND password_hash IS NULL AND last_login_at IS NULL
	AND NOT EXISTS (SELECT 1 FROM account_mfa f WHERE f.account_id = account.id)`

// AdminPasswordUnset reports whether the seeded admin account still waits for its first password.
func AdminPasswordUnset(ctx context.Context) (bool, error) {
	var unset bool
	err := pool(ctx).QueryRow(
		`SELECT EXISTS (SELECT 1 FROM account WHERE ` + seededAdminWaiting + `)`).Scan(&unset)
	return unset, err
}

// SetAdminPasswordIfUnset gives the seeded admin account its first password. Returns true if it changed anything.
func SetAdminPasswordIfUnset(ctx context.Context, hash string) (bool, error) {
	res, err := pool(ctx).Exec(
		`UPDATE account SET password_hash = $1 WHERE `+seededAdminWaiting, hash)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
