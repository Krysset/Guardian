package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// lockTable locks table until the returned function is called, as a long statement or a restore would.
func lockTable(t *testing.T, table string) (release func()) {
	t.Helper()
	tx, err := db.GetDatabaseConnection().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE ` + table + ` IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	return func() { tx.Rollback() }
}

// Covers: P16
// A read stops as soon as its request is cancelled (the caller went away): its connection is free again at
// once, not when the lock it waits for is released or the lock timeout ends.
func TestAReadStopsWhenItsRequestIsCancelled(t *testing.T) {
	testutil.Reset(t)
	lockTable(t, "account")
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	start := time.Now()
	_, _, err := db.GetAccountByUsername(ctx, "admin")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("the read stopped after %s, not when its request was cancelled", took)
	}
}

// Covers: P16
// A write runs to the end even if its request is cancelled: hanging up cannot skip a rate-limit count or
// a change halfway. It waits for the lock and is made once the lock is free.
func TestAWriteFinishesWhenItsRequestIsCancelled(t *testing.T) {
	testutil.Reset(t)
	release := lockTable(t, "rate_limit")
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(200*time.Millisecond, cancel)
	time.AfterFunc(time.Second, release)
	n, err := db.RateLimitHit(ctx, "test:cancel", time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("RateLimitHit after its request was cancelled: %d, %v", n, err)
	}

	// A transaction too, even one begun after the cancellation.
	alice := testutil.CreateAccount(t, "alice")
	group := testutil.Group(t, "team", "")
	gone, stop := context.WithCancel(t.Context())
	stop()
	if err := db.AddGroupMember(gone, group, alice.ID, "", nil); err != nil {
		t.Fatalf("a change with a cancelled request: %v", err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1`, group); n != 1 {
		t.Fatalf("%d members, want the one added", n)
	}
}
