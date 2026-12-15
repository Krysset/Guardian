package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// last_seen_at is written sparingly, so that the hot read path is a plain SELECT: only once it is older than
// touchEvery(idle), at most an hour. A session is then idle when last_seen_at is older than the idle timeout
// plus that interval (idleSeconds), so a session in use never ends early, and one left alone may outlive its
// idle timeout by at most half of it, and never by more than an hour.
func touchEvery(idle time.Duration) time.Duration {
	return min(time.Hour, idle/2)
}

// idleSeconds is the age of last_seen_at, in seconds, past which a session is idle (see touchEvery).
func idleSeconds(idle time.Duration) float64 {
	return (idle + touchEvery(idle)).Seconds()
}

// CreateSession stores a new SSO session. sessionHash is the hash of the cookie value. The session ends
// maxLifetime from now at the latest, whatever the activity.
// amr says how the user signed in (RFC 8176): "pwd", and "otp" or "hwk" after two-factor; a passkey is
// {"hwk", "user"}. Without it, {"pwd"}.
func CreateSession(ctx context.Context, accountID, sessionHash, ip, userAgent string, maxLifetime time.Duration, amr ...string) (Session, error) {
	s := Session{AccountID: accountID}
	if len(amr) == 0 {
		amr = []string{"pwd"}
	}
	err := pool(ctx).QueryRow(
		`INSERT INTO session (session_hash, account_id, ip_address, user_agent, expires_at, amr)
		 VALUES ($1, $2, NULLIF($3, '')::inet, NULLIF($4, ''), $5, $6)
		 RETURNING id, auth_time, confirmed_at, amr, expires_at, last_seen_at`,
		sessionHash, accountID, ip, userAgent, time.Now().Add(maxLifetime), strArray(amr)).
		Scan(&s.ID, &s.AuthTime, &s.ConfirmedAt, scanArray(&s.AMR), &s.ExpiresAt, &s.LastSeenAt)
	return s, err
}

// liveSession is the one definition of "this session can still be used": not revoked, before its
// absolute end, used within the idle timeout ($2, in seconds; see idleSeconds), and its account is active.
// It also reads whether the account is a Guardian admin ($3 is the admin group's key).
const liveSession = `SELECT s.id, s.account_id, s.auth_time, s.confirmed_at, s.amr, s.expires_at, s.last_seen_at,
	       a.must_change_password, a.username,
	       EXISTS (SELECT 1 FROM group_member m JOIN user_group g ON g.id = m.group_id
	               WHERE m.account_id = s.account_id AND g.key = $3 AND ` + activeMember + `)
	FROM session s JOIN account a ON a.id = s.account_id
	WHERE %s = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
	  AND s.last_seen_at > now() - make_interval(secs => $2)
	  AND a.status = 'active' AND a.deleted_at IS NULL`

func loadLiveSession(ctx context.Context, column, value string, idleTimeout time.Duration) (Session, error) {
	var s Session
	err := pool(ctx).QueryRow(fmt.Sprintf(liveSession, column), value, idleSeconds(idleTimeout), AdminGroupKey).
		Scan(&s.ID, &s.AccountID, &s.AuthTime, &s.ConfirmedAt, scanArray(&s.AMR), &s.ExpiresAt, &s.LastSeenAt, &s.MustChangePassword, &s.Username, &s.IsAdmin)
	if err != nil {
		return Session{}, err
	}
	touch(ctx, s, idleTimeout)
	return s, nil
}

// touch keeps a session that is used from going idle. The write is skipped when the last one was recent.
func touch(ctx context.Context, s Session, idle time.Duration) {
	if time.Since(s.LastSeenAt) > touchEvery(idle) {
		pool(ctx).Exec(`UPDATE session SET last_seen_at = now() WHERE id = $1`, s.ID)
	}
}

// Grant is a sign-in to an app as it stands now, read in one query for every token and /userinfo answer.
type Grant struct {
	Session Session
	Account Account
	Groups  []string // the keys of the account's active groups linked to the app
	Consent []string // the scopes the account consented to for the app (nil if none)
}

// GetGrant reads the live session (see liveSession), its account, the account's groups linked to the app and
// its consent to the app, in one round trip. sql.ErrNoRows: the session is not live.
func GetGrant(ctx context.Context, sessionID, appID string, idleTimeout time.Duration) (Grant, error) {
	if !IsUUID(sessionID) || !IsUUID(appID) {
		return Grant{}, sql.ErrNoRows
	}
	var g Grant
	s := &g.Session
	acct, err := scanAccount(pool(ctx).QueryRow(
		`SELECT a.*, s.id, s.account_id, s.auth_time, s.confirmed_at, s.amr, s.expires_at, s.last_seen_at,
		        ARRAY(SELECT gr.key FROM group_member m
		              JOIN user_group gr ON gr.id = m.group_id
		              JOIN app_group ag ON ag.group_id = gr.id AND ag.app_id = $3
		              WHERE m.account_id = s.account_id AND `+activeMember+` ORDER BY gr.key),
		        (SELECT c.scopes FROM account_consent c WHERE c.account_id = s.account_id AND c.app_id = $3)
		 FROM session s
		 CROSS JOIN LATERAL (SELECT `+accountColumns+` FROM account
		                     WHERE id = s.account_id AND status = 'active' AND deleted_at IS NULL) a
		 WHERE s.id = $1 AND s.revoked_at IS NULL AND s.expires_at > now()
		   AND s.last_seen_at > now() - make_interval(secs => $2)`, sessionID, idleSeconds(idleTimeout), appID),
		&s.ID, &s.AccountID, &s.AuthTime, &s.ConfirmedAt, scanArray(&s.AMR), &s.ExpiresAt, &s.LastSeenAt,
		scanArray(&g.Groups), scanArray(&g.Consent))
	if err != nil {
		return Grant{}, err
	}
	g.Account, s.MustChangePassword, s.Username = acct, acct.MustChangePassword, acct.Username
	if g.Groups == nil {
		g.Groups = []string{}
	}
	touch(ctx, *s, idleTimeout)
	return g, nil
}

// GetSessionByHash returns the session for a cookie value's hash, only if it is live (see liveSession).
func GetSessionByHash(ctx context.Context, sessionHash string, idleTimeout time.Duration) (Session, error) {
	return loadLiveSession(ctx, "s.session_hash", sessionHash, idleTimeout)
}

// GetLiveSession returns the session with this id, only if it is live (see liveSession). Token refreshes
// and userinfo use it, so an app that keeps refreshing keeps the session from going idle.
func GetLiveSession(ctx context.Context, sessionID string, idleTimeout time.Duration) (Session, error) {
	if !IsUUID(sessionID) {
		return Session{}, sql.ErrNoRows
	}
	return loadLiveSession(ctx, "s.id", sessionID, idleTimeout) // by uuid, so the primary key is used
}

// RevokeSession ends a session and every refresh token issued under it, and returns the apps that
// need a back-channel logout notification. Access tokens already issued under the session cannot be
// refreshed any more and are refused by userinfo; they expire within the app's token lifetime.
// Returns no targets if already revoked.
func RevokeSession(ctx context.Context, sessionID string) ([]LogoutNotice, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var accountID string
	err = tx.QueryRow(`UPDATE session SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING account_id`,
		sessionID).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE refresh_token SET revoked_at = now() WHERE session_id = $1 AND revoked_at IS NULL`, sessionID); err != nil {
		return nil, err
	}

	rows, err := tx.Query(
		`SELECT a.client_id, bc.uri, a.signing_alg FROM session_app sa JOIN app a ON a.id = sa.app_id
		 CROSS JOIN LATERAL unnest(a.backchannel_logout_uris) AS bc(uri)
		 WHERE sa.session_id = $1`, sessionID)
	if err != nil {
		return nil, err
	}
	var notices []LogoutNotice
	for rows.Next() {
		n := LogoutNotice{AccountID: accountID, SessionID: sessionID}
		if err := rows.Scan(&n.ClientID, &n.URI, &n.SigningAlg); err != nil {
			rows.Close()
			return nil, err
		}
		notices = append(notices, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return notices, tx.Commit()
}

// TrackSessionApp records that an app received tokens under this session.
func TrackSessionApp(ctx context.Context, sessionID, appID string) {
	_, err := pool(ctx).Exec(
		`INSERT INTO session_app (session_id, app_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, sessionID, appID)
	if err != nil {
		slog.Error("failed to track a session app", "error", err)
	}
}

// GetConsent returns the scopes the account has granted to the app (empty if none/revoked).
func GetConsent(ctx context.Context, accountID, appID string) ([]string, error) {
	var scopes []string
	err := pool(ctx).QueryRow(
		`SELECT scopes FROM account_consent WHERE account_id = $1 AND app_id = $2`,
		accountID, appID).Scan(scanArray(&scopes))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return scopes, err
}

func SaveConsent(ctx context.Context, accountID, appID string, scopes []string) error {
	_, err := pool(ctx).Exec(
		`INSERT INTO account_consent (account_id, app_id, scopes) VALUES ($1, $2, $3)
		 ON CONFLICT (account_id, app_id)
		 DO UPDATE SET scopes = EXCLUDED.scopes, granted_at = now()`,
		accountID, appID, strArray(scopes))
	return err
}

// Audit appends to audit_log on its own, for events that are not a change to who may sign in or do what:
// sign-ins, refusals, a user's own password, email or second factor. Failures are logged and counted
// (AuditFailures), never returned: such auditing must not break a request. A change to who may sign in or
// do what (A35) writes its entry in the change's own transaction instead (AuditEvent), so the two commit
// together or not at all.
func Audit(ctx context.Context, eventType, accountID, appID, ip string, meta map[string]any) {
	e := AuditEvent{Event: eventType, Actor: accountID, App: appID, IP: ip, Meta: meta}
	if err := e.write(pool(ctx)); err != nil {
		auditFailures.Add(1)
		slog.Error("failed to write the audit log", "event", eventType, "error", err)
	}
}

// Reauthenticate records that the session's user has just confirmed it's them in the management UI: it moves
// the session's confirmed_at to now, which opens the window for protected changes. The OIDC auth_time stays:
// that is a sign-in, and a code typed into the account area is not one.
func Reauthenticate(ctx context.Context, sessionID string) (time.Time, error) {
	var t time.Time
	err := pool(ctx).QueryRow(
		`UPDATE session SET confirmed_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING confirmed_at`, sessionID).Scan(&t)
	return t, err
}

// RenewSessionSignIn records a fresh sign-in on an existing session of the same account: its sign-in time,
// the methods used now (which replace the old ones), and a new token, so the cookie changes with the sign-in.
func RenewSessionSignIn(ctx context.Context, sessionID, tokenHash string, amr []string) error {
	_, err := pool(ctx).Exec(
		`UPDATE session SET auth_time = now(), confirmed_at = now(), amr = $2, session_hash = $3
		 WHERE id = $1 AND revoked_at IS NULL`,
		sessionID, strArray(amr), tokenHash)
	return err
}
