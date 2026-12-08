package store

import (
	"context"
	"database/sql/driver"
	"log/slog"
)

// Postgres advisory lock keys. Each names one kind of work that only one replica does at a time.
const (
	signingKeyLock int64 = 727275 // moving signing keys through their lifecycle
	cleanupLock    int64 = 727276 // the hourly clean-up (StartMaintenance)
	SummariesLock  int64 = 727277 // sending the daily summaries
)

// RunAlone runs fn unless another replica is running the work named by lock, and reports whether it ran.
// The work is shared, so a replica that finds the lock taken simply skips this round: the one holding it
// does the work for everyone, and if it stops, the next round of any replica picks it up. fn may use the
// connection pool as usual; the lock is held on a connection of its own until fn returns.
func RunAlone(ctx context.Context, lock int64, fn func()) bool {
	conn, err := GetDatabaseConnection().Conn(ctx)
	if err != nil {
		slog.ErrorContext(ctx, "failed to get a connection for shared work", "lock", lock, "error", err)
		return false
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, lock).Scan(&got); err != nil {
		slog.ErrorContext(ctx, "failed to take the lock for shared work", "lock", lock, "error", err)
		return false
	}
	if !got {
		return false
	}
	defer func() {
		// A lock that cannot be released is released with its connection, which is then not reused.
		if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lock); err != nil {
			conn.Raw(func(any) error { return driver.ErrBadConn })
		}
	}()
	fn()
	return true
}
