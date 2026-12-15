package e2e

import (
	"context"
	"net/http"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Covers: P15
// When the database cannot answer who is signing in (here: the account table is locked past the lock
// timeout), the person is told to try again (503) and nothing is recorded as a failed sign-in: an outage is
// not a wrong password or an unknown account, in the answer, the audit log or the counters.
func TestE2EADatabaseErrorAtSignInIsNotAFailedSignIn(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "kass")
	br := newBrowser(t)
	csrf := br.csrf() // before the lock: the page itself does not need the table

	tx, err := db.GetDatabaseConnection().BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`LOCK TABLE account IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	resp := br.postForm("/login", map[string][]string{"csrf": {csrf}, "username": {"kass"}, "password": {"anything-at-all"}})
	body := readBody(t, resp)
	tx.Rollback()

	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "Try again in a moment") {
		t.Fatalf("status %d, want 503 with a try-again message: %.300s", resp.StatusCode, body)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'login.failure'`); n != 0 {
		t.Errorf("%d login.failure entries, want none", n)
	}
	if n := testutil.Count(t, `SELECT COALESCE(sum(hits), 0) FROM rate_limit WHERE key LIKE 'login%'`); n != 0 {
		t.Errorf("%d sign-in attempts counted, want none", n)
	}
}
