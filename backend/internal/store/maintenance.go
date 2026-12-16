package store

import (
	"context"
	"log/slog"
	"strconv"
	"time"

	"guardian/internal/settings"
)

// StartMaintenance runs the hourly clean-up until ctx ends: it deletes expired rows (tokens, codes,
// sessions, counters, old requests and images), removes old audit entries, and erases deleted accounts whose
// grace period is over. Every replica runs it, but each round runs on one replica only (RunAlone): the others
// skip it.
func StartMaintenance(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			RunAlone(ctx, cleanupLock, func() { cleanup(ctx) })
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// cleanupStatementLimit bounds each delete of the clean-up instead of DB_STATEMENT_TIMEOUT, which is meant
// for requests: a delete may go through many rows, after an attack filled the rate-limit counters, say.
const cleanupStatementLimit = 5 * time.Minute

// cleanupDelete runs one delete of the clean-up in a transaction of its own, under cleanupStatementLimit,
// and returns how many rows it removed.
func cleanupDelete(ctx context.Context, query string) (int64, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	limit := strconv.FormatInt(cleanupStatementLimit.Milliseconds(), 10)
	if _, err := tx.Exec(`SET LOCAL statement_timeout = ` + limit); err != nil {
		return 0, err
	}
	res, err := tx.Exec(query)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, tx.Commit()
}

func cleanup(ctx context.Context) {
	start := time.Now()
	idle := strconv.FormatFloat(idleSeconds(settings.Get().SessionIdleTimeout), 'f', 0, 64)
	stmts := []struct{ name, query string }{
		{"authorization_codes", `DELETE FROM authorization_code WHERE expires_at < now() - interval '1 day'`},
		// The refresh tokens of ended sessions go when their session row is deleted below (ON DELETE CASCADE).
		{"refresh_tokens", `DELETE FROM refresh_token WHERE revoked_at < now() - interval '7 days'`},
		{"account_tokens", `DELETE FROM account_token WHERE expires_at < now() - interval '7 days'`},
		// 30 days after a session ended: at its absolute end, when it was signed out, or when it went idle.
		{"sessions", `DELETE FROM session WHERE LEAST(expires_at, COALESCE(revoked_at, expires_at),
			last_seen_at + make_interval(secs => ` + idle + `)) < now() - interval '30 days'`},
		{"rate_limits", `DELETE FROM rate_limit WHERE window_start < now() - interval '2 days'`},
		{"known_devices", `DELETE FROM known_device WHERE last_seen < now() - interval '1 year'`},
		{"used_challenges", `DELETE FROM used_challenge WHERE expires_at < now()`},
		{"keyring_replicas", `DELETE FROM keyring_replica WHERE seen_at < now() - interval '1 day'`},
		{"access_requests", pruneAccessRequests},
		{"media", pruneMedia},
	}
	// One line per run says what went, so it is plain when the clean-up ran and what it did.
	removed := []any{}
	for _, st := range stmts {
		n, err := cleanupDelete(ctx, st.query)
		if err != nil {
			slog.ErrorContext(ctx, "clean-up failed", "step", st.name, "error", err)
			continue
		}
		removed = append(removed, st.name, n)
	}
	if err := purgePendingSignups(ctx); err != nil {
		slog.ErrorContext(ctx, "clean-up failed", "step", "unconfirmed_signups", "error", err)
	}
	pruned, err := PruneAudit(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "clean-up failed", "step", "audit_entries", "error", err)
	} else {
		removed = append(removed, "audit_entries", pruned)
	}
	groups, err := RemoveOrphanedSingleAppGroups(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "clean-up failed", "step", "single_app_groups", "error", err)
	}
	removed = append(removed, "single_app_groups", len(groups))
	// Deleted accounts whose grace period has ended.
	erased, err := EraseDueAccounts(ctx) // each audited in its own transaction
	if err != nil {
		slog.ErrorContext(ctx, "clean-up failed", "step", "erased_accounts", "error", err)
	}
	removed = append(removed, "erased_accounts", len(erased))
	slog.InfoContext(ctx, "clean-up done", "took", time.Since(start).Round(time.Millisecond).String(), slog.Group("removed", removed...))
}

// LastBackupTimes returns when the last backup was stored at each destination ("local", "s3:<name>",
// "manual"), from the newest backup.created audit entry of each.
func LastBackupTimes(ctx context.Context) (map[string]time.Time, error) {
	rows, err := pool(ctx).Query(`SELECT COALESCE(metadata->>'destination', 'manual'), max(occurred_at)
		FROM audit_log WHERE event_type = 'backup.created' GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]time.Time{}
	for rows.Next() {
		var d string
		var t time.Time
		if err := rows.Scan(&d, &t); err != nil {
			return nil, err
		}
		out[d] = t
	}
	return out, rows.Err()
}

// auditPruneBatch keeps each delete short, so a large first clean-up never holds locks for long.
const auditPruneBatch = 5000

// PruneAudit deletes audit entries older than AUDIT_RETENTION, oldest first and in batches, and returns how
// many it deleted. The deletion log is separate and is never pruned: restores need it.
func PruneAudit(ctx context.Context) (int64, error) {
	var total int64
	for {
		res, err := pool(ctx).Exec(
			`DELETE FROM audit_log WHERE id IN (
				SELECT id FROM audit_log WHERE occurred_at < now() - make_interval(secs => $1) LIMIT $2)`,
			settings.Get().AuditRetention.Seconds(), auditPruneBatch)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
		if n < auditPruneBatch {
			return total, nil
		}
	}
}

// RemovedGroup names a group the clean-up removed.
type RemovedGroup struct{ ID, Key string }

// RemoveOrphanedSingleAppGroups deletes single-app groups whose app was deleted longer ago than
// AUDIT_RETENTION (A27): by then no audit entry refers to the group's history any more.
func RemoveOrphanedSingleAppGroups(ctx context.Context) ([]RemovedGroup, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(
		`DELETE FROM user_group WHERE bound_app_deleted_at < now() - make_interval(secs => $1) AND NOT is_system
		 RETURNING id, key`, settings.Get().AuditRetention.Seconds())
	if err != nil {
		return nil, err
	}
	var out []RemovedGroup
	for rows.Next() {
		var g RemovedGroup
		if err := rows.Scan(&g.ID, &g.Key); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, g)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Recorded in the same transaction (A35): the groups are gone only if the audit log says so.
	for _, g := range out {
		if err := writeEvents(tx, []AuditEvent{Event("group.deleted", "", "", "", map[string]any{"group": g.ID, "key": g.Key, "by": "schedule"})}); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// purgePendingSignups removes sign-ups whose email was never confirmed (their usernames become free again),
// and scrubs what the audit log says about them as erasure does: they never became accounts, so nothing
// of theirs (username, address) is kept for the audit log's retention period either.
func purgePendingSignups(ctx context.Context) error {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`DELETE FROM account WHERE status = 'pending' AND last_login_at IS NULL
		AND created_at < now() - make_interval(secs => $1) RETURNING id`, int(PendingSignupLifetime.Seconds()))
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(scrubAudit+` OR actor_account_id = ANY($1::uuid[]) OR metadata->>'target' = ANY($1::text[])
		OR metadata->>'account' = ANY($1::text[])`, strArray(ids), strArray(personalKeys)); err != nil {
		return err
	}
	return tx.Commit()
}
