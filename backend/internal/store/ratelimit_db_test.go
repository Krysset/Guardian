package store_test

import (
	"testing"
	"time"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// A password sign-in is counted in one statement: the address first, the typed name from that address only
// while the address is within its limit; a right password gives the address its attempt back and forgets
// the failures.
//
// Covers: V2
func TestLoginAttemptsAreCountedTogether(t *testing.T) {
	testutil.Reset(t)
	const window = 15 * time.Minute
	ip, user, ok, account := "login:ip:a", "login:name:x:ip:a", "login-ok:account:1", "login:account:1"
	for i := 1; i <= 3; i++ {
		c, err := db.CountLoginAttempt(t.Context(), ip, user, ok, account, 2, window)
		if err != nil {
			t.Fatal(err)
		}
		wantUser := i
		if i > 2 {
			wantUser = 0 // over the address's limit: the name is not counted
		}
		if c.IP != i || c.User != wantUser {
			t.Errorf("attempt %d: %+v", i, c)
		}
	}
	if n, _ := db.RateLimitCount(t.Context(), user, window); n != 2 {
		t.Errorf("the name was counted %d times, want 2", n)
	}
	db.RateLimitHit(t.Context(), account, window)
	db.RateLimitHit(t.Context(), ok, window)
	if c, _ := db.CountLoginAttempt(t.Context(), ip, "login:name:y:ip:a", ok, account, 10, window); c.Successes != 1 || c.AccountFails != 1 {
		t.Errorf("the reads: %+v", c)
	}

	if err := db.LoginSucceeded(t.Context(), ip, user, ok, account, window); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{ip: 3, user: 0, ok: 2, account: 0} {
		if n, _ := db.RateLimitCount(t.Context(), key, window); n != want {
			t.Errorf("%s = %d after a right password, want %d", key, n, want)
		}
	}
	db.RateLimitRefund(t.Context(), ip, window, "login:name:y:ip:a")
	if n, _ := db.RateLimitCount(t.Context(), "login:name:y:ip:a", window); n != 0 {
		t.Errorf("refunding two keys at once left %d", n)
	}
}
