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
		c, err := db.CountLoginAttempt(ip, user, ok, account, 2, window)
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
	if n, _ := db.RateLimitCount(user, window); n != 2 {
		t.Errorf("the name was counted %d times, want 2", n)
	}
	db.RateLimitHit(account, window)
	db.RateLimitHit(ok, window)
	if c, _ := db.CountLoginAttempt(ip, "login:name:y:ip:a", ok, account, 10, window); c.Successes != 1 || c.AccountFails != 1 {
		t.Errorf("the reads: %+v", c)
	}

	if err := db.LoginSucceeded(ip, user, ok, account, window); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]int{ip: 3, user: 0, ok: 2, account: 0} {
		if n, _ := db.RateLimitCount(key, window); n != want {
			t.Errorf("%s = %d after a right password, want %d", key, n, want)
		}
	}
	db.RateLimitRefund(ip, window, "login:name:y:ip:a")
	if n, _ := db.RateLimitCount("login:name:y:ip:a", window); n != 0 {
		t.Errorf("refunding two keys at once left %d", n)
	}
}
