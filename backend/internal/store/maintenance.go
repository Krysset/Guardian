package store

import (
	"context"
	"log/slog"
	"strconv"
	"time"
)

// StartMaintenance deletes expired rows (tokens, codes, sessions, counters) every hour until ctx ends.
// Every replica runs it, but each round runs on one replica only (RunAlone): the others skip it.
func StartMaintenance(ctx context.Context) {
	go func() {
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			RunAlone(ctx, cleanupLock, cleanup)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

func cleanup() {
	stmts := []string{
		`DELETE FROM authorization_code WHERE expires_at < now() - interval '1 day'`,
		// The refresh tokens of ended sessions go when their session row is deleted below (ON DELETE CASCADE).
		`DELETE FROM refresh_token WHERE revoked_at < now() - interval '7 days'`,
		`DELETE FROM account_token WHERE expires_at < now() - interval '7 days'`,
		`DELETE FROM session WHERE expires_at < now() - interval '30 days'`,
		`DELETE FROM rate_limit WHERE window_start < now() - interval '2 days'`,
		`DELETE FROM known_device WHERE last_seen < now() - interval '1 year'`,
		`DELETE FROM used_challenge WHERE expires_at < now()`,
		`DELETE FROM keyring_replica WHERE seen_at < now() - interval '1 day'`,
		pruneGroupRequests,
		pruneMedia,
		// Sign-ups whose email was never confirmed; their usernames become free again.
		`DELETE FROM account WHERE status = 'pending' AND last_login_at IS NULL
			AND created_at < now() - make_interval(secs => ` + strconv.Itoa(int(PendingSignupLifetime.Seconds())) + `)`,
	}
	for _, q := range stmts {
		if _, err := GetDatabaseConnection().Exec(q); err != nil {
			slog.Error("maintenance query failed", "error", err)
		}
	}
	pruned, err := PruneAudit()
	if err != nil {
		slog.Error("removing old audit entries failed", "error", err)
	} else if pruned > 0 {
		slog.Info("removed audit entries past the retention period", "count", pruned)
	}
	groups, err := RemoveOrphanedSingleAppGroups()
	for _, g := range groups {
		Audit("group.deleted", "", "", "", map[string]any{"group": g.ID, "key": g.Key, "by": "schedule"})
	}
	if err != nil {
		slog.Error("removing single-app groups of deleted apps failed", "error", err)
	}
	// Deleted accounts whose grace period has ended.
	erased, err := EraseDueAccounts()
	for _, id := range erased {
		Audit("account.erased", "", "", "", map[string]any{"target": id, "by": "schedule"})
	}
	if err != nil {
		slog.Error("erasing deleted accounts failed", "error", err)
	}
	if len(erased) > 0 {
		slog.Info("erased deleted accounts", "count", len(erased))
	}
}

// LastBackupTimes returns when the last backup was stored at each destination ("local", "s3:<name>",
// "manual"), from the newest backup.created audit entry of each.
func LastBackupTimes() (map[string]time.Time, error) {
	rows, err := GetDatabaseConnection().Query(`SELECT COALESCE(metadata->>'destination', 'manual'), max(occurred_at)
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

// AuditRetention is how long audit entries are kept (AUDIT_RETENTION, about six months by default).
var AuditRetention = 183 * 24 * time.Hour

// auditPruneBatch keeps each delete short, so a large first clean-up never holds locks for long.
const auditPruneBatch = 5000

// PruneAudit deletes audit entries older than AuditRetention, oldest first and in batches, and returns how
// many it deleted. The deletion log is separate and is never pruned: restores need it.
func PruneAudit() (int64, error) {
	var total int64
	for {
		res, err := GetDatabaseConnection().Exec(
			`DELETE FROM audit_log WHERE id IN (
				SELECT id FROM audit_log WHERE occurred_at < now() - make_interval(secs => $1) LIMIT $2)`,
			AuditRetention.Seconds(), auditPruneBatch)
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
// AuditRetention (A27): by then no audit entry refers to the group's history any more.
func RemoveOrphanedSingleAppGroups() ([]RemovedGroup, error) {
	rows, err := GetDatabaseConnection().Query(
		`DELETE FROM user_group WHERE bound_app_deleted_at < now() - make_interval(secs => $1) AND NOT is_system
		 RETURNING id, key`, AuditRetention.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemovedGroup
	for rows.Next() {
		var g RemovedGroup
		if err := rows.Scan(&g.ID, &g.Key); err != nil {
			return out, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
