package store_test

import (
	"context"
	"testing"
	"time"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Covers: P15
// A query that has to wait for a lock gives up after DB_LOCK_TIMEOUT, so a restore, a migration or a stuck
// session cannot hold every request (and the pool's few connections) until it lets go.
func TestAQueryBehindAHeldLockFailsInsteadOfWaiting(t *testing.T) {
	testutil.Reset(t)
	tx, err := db.GetDatabaseConnection().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`LOCK TABLE account IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	start := time.Now()
	go func() { _, _, err := db.GetAccountByUsername(t.Context(), "admin"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("the lookup succeeded while the table was locked")
		}
		if took := time.Since(start); took < 4*time.Second || took > 8*time.Second {
			t.Fatalf("the lookup gave up after %s; the lock timeout is 5s", took)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the lookup is still waiting for the lock after 15s")
	}
}

// Covers: P15
// The request pool carries the three limits; Guardian's own queries finish far inside them.
func TestTheRequestPoolHasTimeouts(t *testing.T) {
	testutil.RequireTestDB(t)
	for setting, want := range map[string]string{
		"statement_timeout":                   "15s",
		"lock_timeout":                        "5s",
		"idle_in_transaction_session_timeout": "1min",
	} {
		var got string
		if err := db.GetDatabaseConnection().QueryRow(`SELECT current_setting($1)`, setting).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s = %s, want %s", setting, got, want)
		}
	}
}
