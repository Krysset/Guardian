package store_test

import (
	"context"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// holdLock takes a Postgres advisory lock on a connection of its own, as another replica would, until
// release is called (or the test ends).
func holdLock(t *testing.T, lock int64) (release func()) {
	t.Helper()
	conn, err := db.GetDatabaseConnection().Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(context.Background(), `SELECT pg_advisory_lock($1)`, lock); err != nil {
		t.Fatal(err)
	}
	done := false
	release = func() {
		if !done {
			done = true
			conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, lock)
			conn.Close()
		}
	}
	t.Cleanup(release)
	return release
}

// Shared background work (the clean-up, the daily summaries) runs on one replica at a time: while another
// holds the work's lock, a replica skips the round; afterwards it runs, and leaves the lock free.
//
// Covers: U21
func TestSharedWorkRunsOnOneReplicaAtATime(t *testing.T) {
	testutil.Reset(t)
	ran := 0
	work := func() { ran++ }
	release := holdLock(t, db.SummariesLock)
	if db.RunAlone(context.Background(), db.SummariesLock, work) || ran != 0 {
		t.Fatal("ran while another replica held the lock")
	}
	release()
	if !db.RunAlone(context.Background(), db.SummariesLock, work) || ran != 1 {
		t.Fatal("did not run once the lock was free")
	}
	if !db.RunAlone(context.Background(), db.SummariesLock, work) || ran != 2 {
		t.Fatal("the lock was kept after the work")
	}
}
