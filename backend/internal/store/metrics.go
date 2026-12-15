package store

import (
	"context"
	"strings"
	"time"
)

// MetricCounts is the state of the installation that /metrics shows: totals only, never anything about one
// person. Every replica reads the same numbers from the same database.
type MetricCounts struct {
	// Accounts by status: active, pending (waiting for email confirmation), disabled, and deleted (in the
	// deletion grace period, whatever their status was).
	Accounts map[string]int
	// Accounts (not deleted) by second factor: none, authenticator_app, security_key, or both.
	SecondFactor map[string]int
	// AdminsWithoutSecondFactor are active, not deleted members of guardian-admins with neither an
	// authenticator app nor a security key. They must set one up at their next sign-in.
	AdminsWithoutSecondFactor int
	// Admins are the active, not deleted members of guardian-admins.
	Admins int
	// Sessions are live sign-in sessions; AppSessions counts, per app (by its name), the live sessions that
	// have received tokens for it. A session signed in to three apps is one session and three app sessions.
	Sessions    int
	AppSessions map[string]int
	// Apps by enabled or disabled; groups by shared (may be linked to any app) or single_app.
	Apps   map[string]int
	Groups map[string]int
	// SigningKeyActivated is when each algorithm's signing key in use started signing.
	SigningKeyActivated map[string]time.Time
}

// CountForMetrics reads MetricCounts. idleTimeout is the session idle timeout: sessions unused for longer
// have ended even though they are not yet cleaned up.
func CountForMetrics(ctx context.Context, idleTimeout time.Duration) (MetricCounts, error) {
	c := MetricCounts{
		Accounts:     map[string]int{"active": 0, "pending": 0, "disabled": 0, "deleted": 0},
		SecondFactor: map[string]int{"none": 0, "authenticator_app": 0, "security_key": 0, "both": 0},
		AppSessions:  map[string]int{},
		Apps:         map[string]int{"enabled": 0, "disabled": 0},
		Groups:       map[string]int{"shared": 0, "single_app": 0},
	}
	conn := pool(ctx)
	add := func(m map[string]int, query string, args ...any) error {
		rows, err := conn.Query(query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			m[k] += n
		}
		return rows.Err()
	}

	// Accounts by status and by second factor, in one pass over the accounts (a deleted account has no
	// second-factor row: "").
	rows, err := conn.Query(`SELECT CASE WHEN a.deleted_at IS NOT NULL THEN 'deleted' ELSE a.status END,
		       CASE WHEN a.deleted_at IS NOT NULL THEN ''
		            WHEN f.totp AND f.key THEN 'both' WHEN f.totp THEN 'authenticator_app'
		            WHEN f.key THEN 'security_key' ELSE 'none' END,
		       count(*)
		FROM account a
		LEFT JOIN (SELECT account_id, bool_or(type = 'totp') AS totp, bool_or(type = 'webauthn') AS key
		           FROM account_mfa WHERE type IN ('totp', 'webauthn') GROUP BY account_id) f ON f.account_id = a.id
		GROUP BY 1, 2`)
	if err != nil {
		return c, err
	}
	for rows.Next() {
		var status, factor string
		var n int
		if err := rows.Scan(&status, &factor, &n); err != nil {
			rows.Close()
			return c, err
		}
		c.Accounts[status] += n
		if factor != "" {
			c.SecondFactor[factor] += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return c, err
	}
	if err := conn.QueryRow(`SELECT count(DISTINCT a.id),
		       count(DISTINCT a.id) FILTER (WHERE NOT EXISTS (
		           SELECT 1 FROM account_mfa f WHERE f.account_id = a.id AND f.type IN ('totp', 'webauthn')))
		FROM account a JOIN group_member m ON m.account_id = a.id JOIN user_group g ON g.id = m.group_id
		WHERE g.key = $1 AND `+activeMember+` AND a.status = 'active' AND a.deleted_at IS NULL`,
		AdminGroupKey).Scan(&c.Admins, &c.AdminsWithoutSecondFactor); err != nil {
		return c, err
	}

	// The same rule as a session's own check (liveSession): not revoked, not past its end, not idle, and
	// its account active.
	const live = `s.revoked_at IS NULL AND s.expires_at > now() AND s.last_seen_at > now() - make_interval(secs => $1)
		AND a.status = 'active' AND a.deleted_at IS NULL`
	// The live sessions (the row without an app name), and per app the live sessions signed in to it. Every
	// app is listed, with 0 when nobody uses it, so a graph shows it rather than a gap.
	sessions := map[string]int{}
	if err := add(sessions, `WITH live AS (
		    SELECT s.id FROM session s JOIN account a ON a.id = s.account_id WHERE `+live+`)
		SELECT '', count(*) FROM live
		UNION ALL
		SELECT 'app:' || p.name, count(l.id)
		FROM app p LEFT JOIN session_app sa ON sa.app_id = p.id LEFT JOIN live l ON l.id = sa.session_id
		GROUP BY p.name`, idleSeconds(idleTimeout)); err != nil {
		return c, err
	}
	for k, n := range sessions {
		if name, ok := strings.CutPrefix(k, "app:"); ok {
			c.AppSessions[name] = n
		} else {
			c.Sessions = n
		}
	}

	if err := add(c.Apps, `SELECT CASE WHEN enabled THEN 'enabled' ELSE 'disabled' END, count(*) FROM app GROUP BY 1`); err != nil {
		return c, err
	}
	if err := add(c.Groups, `SELECT CASE WHEN bound_at IS NOT NULL THEN 'single_app' ELSE 'shared' END, count(*)
		FROM user_group GROUP BY 1`); err != nil {
		return c, err
	}

	c.SigningKeyActivated = map[string]time.Time{}
	rows, err = conn.Query(`SELECT alg, activated_at FROM signing_key WHERE status = 'active' AND activated_at IS NOT NULL`)
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var alg string
		var at time.Time
		if err := rows.Scan(&alg, &at); err != nil {
			return c, err
		}
		c.SigningKeyActivated[alg] = at
	}
	return c, rows.Err()
}
