package store_test

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Covers: P15
// The hourly clean-up's deletes run under their own statement limit (5 minutes), not the request limit, so
// a large pile of old rows is still cleared; and every run leaves one log line saying what it removed.
func TestTheCleanUpHasItsOwnLimitAndSaysWhatItDid(t *testing.T) {
	testutil.Reset(t)
	testutil.Exec(t, `INSERT INTO rate_limit (key, window_start, hits) VALUES ('test:limit', now(), 1),
		('test:old', now() - interval '3 days', 1)`)
	// Deletes the row only when the statement runs under the clean-up's limit.
	n, err := db.CleanupDelete(t.Context(), `DELETE FROM rate_limit WHERE key = 'test:limit'
		AND current_setting('statement_timeout') = '5min'`)
	if err != nil || n != 1 {
		t.Fatalf("the clean-up's delete removed %d rows (%v): it does not run under its own limit", n, err)
	}
	if got := testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key = 'test:limit'`); got != 0 {
		t.Fatal("the delete was not committed")
	}

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	db.Cleanup(t.Context())
	line := logs.String()
	if !strings.Contains(line, `msg="clean-up done"`) || !strings.Contains(line, "removed.rate_limits=1") || strings.Contains(line, "level=ERROR") {
		t.Fatalf("the clean-up's log: %s", line)
	}
}
