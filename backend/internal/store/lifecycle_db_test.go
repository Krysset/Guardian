package store_test

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"guardian/internal/auth"
	"guardian/internal/config"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// ---- Sessions ---------------------------------------------------------------

const idle = time.Hour // idle timeout used by these tests

func TestSessionLookupAndExpiry(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "gina")
	sess, cookie := testutil.Session(t, acct.ID)

	got, err := db.GetSessionByHash(t.Context(), auth.HashToken(cookie), idle)
	if err != nil || got.ID != sess.ID || got.AccountID != acct.ID {
		t.Fatalf("lookup failed: %+v, %v", got, err)
	}
	if strings.Join(got.AMR, " ") != "pwd otp" {
		t.Errorf("amr = %v, want the test session's [pwd otp]", got.AMR)
	}
	if s, err := db.CreateSession(t.Context(), acct.ID, auth.HashToken("plain"), "", "", time.Hour); err != nil || strings.Join(s.AMR, " ") != "pwd" {
		t.Errorf("a session without amr: %v %v, want [pwd]", s.AMR, err)
	}
	if byID, err := db.GetLiveSession(t.Context(), sess.ID, idle); err != nil || byID.ID != sess.ID {
		t.Errorf("GetLiveSession: %+v, %v", byID, err)
	}
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken("some-other-cookie"), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown cookie: %v", err)
	}
	for _, id := range []string{"not-a-uuid", "00000000-0000-0000-0000-000000000000", ""} {
		if _, err := db.GetLiveSession(t.Context(), id, idle); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("GetLiveSession(%q): %v, want sql.ErrNoRows", id, err)
		}
	}

	// the raw cookie value is never stored, only its hash
	if n := testutil.Count(t, `SELECT count(*) FROM session WHERE session_hash = $1`, cookie); n != 0 {
		t.Error("plaintext session cookie found in the database")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM session WHERE session_hash = $1`, auth.HashToken(cookie)); n != 1 {
		t.Error("hashed session cookie not stored")
	}

	// past its absolute end
	expired, err := db.CreateSession(t.Context(), acct.ID, auth.HashToken("expired"), "203.0.113.5", "ua", -time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken("expired"), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("expired session accepted: %v", err)
	}
	if _, err := db.GetLiveSession(t.Context(), expired.ID, idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("expired session accepted by id: %v", err)
	}

	testutil.Exec(t, `UPDATE account SET status = 'disabled' WHERE id = $1`, acct.ID)
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken(cookie), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("session of a disabled account accepted: %v", err)
	}
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("session of a disabled account accepted by id: %v", err)
	}
}

func TestIdleSessionsEndAndUseKeepsThemAlive(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "ivy")
	sess, cookie := testutil.Session(t, acct.ID)

	// unused for longer than the idle timeout and the half hour last_seen_at may lag behind: over, however
	// far away the absolute end is
	testutil.Exec(t, `UPDATE session SET last_seen_at = now() - interval '91 minutes' WHERE id = $1`, sess.ID)
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken(cookie), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an idle session was accepted: %v", err)
	}
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("an idle session was accepted by id: %v", err)
	}
	// with a longer idle timeout the same session is fine, and using it resets the clock
	if _, err := db.GetLiveSession(t.Context(), sess.ID, 2*time.Hour); err != nil {
		t.Fatalf("within a longer idle timeout: %v", err)
	}
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); err != nil {
		t.Errorf("using the session must keep it from going idle: %v", err)
	}
}

func TestSessionLastSeenIsWrittenSparingly(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "hank")
	sess, cookie := testutil.Session(t, acct.ID)
	hash := auth.HashToken(cookie)

	testutil.Exec(t, `UPDATE session SET last_seen_at = now() - interval '20 minutes' WHERE id = $1`, sess.ID)
	if _, err := db.GetSessionByHash(t.Context(), hash, idle); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM session WHERE id = $1 AND last_seen_at < now() - interval '19 minutes'`, sess.ID); n != 1 {
		t.Error("last_seen_at was rewritten on a read that happened within the touch interval")
	}

	testutil.Exec(t, `UPDATE session SET last_seen_at = now() - interval '45 minutes' WHERE id = $1`, sess.ID)
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM session WHERE id = $1 AND last_seen_at > now() - interval '1 minute'`, sess.ID); n != 1 {
		t.Error("stale last_seen_at was not refreshed")
	}
}

func TestRevokeSessionEndsEverythingUnderIt(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "iris")
	withHook, _ := testutil.CreateApp(t, "hooked", testutil.AppOptions{BackchannelURI: "http://127.0.0.1:9/bcl"})
	noHook, _ := testutil.CreateApp(t, "plain", testutil.AppOptions{})
	sess, cookie := testutil.Session(t, acct.ID)
	db.TrackSessionApp(t.Context(), sess.ID, withHook.ID)
	db.TrackSessionApp(t.Context(), sess.ID, noHook.ID)

	refresh := auth.HashToken("refresh-1")
	if err := db.SaveRefreshToken(t.Context(), refresh, "", withHook.ID, acct.ID, sess.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}

	targets, err := db.RevokeSession(t.Context(), sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].ClientID != withHook.ClientID || targets[0].URI != "http://127.0.0.1:9/bcl" {
		t.Fatalf("only apps with a back-channel URI must be notified, got %+v", targets)
	}
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken(cookie), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Error("revoked session still resolves")
	}
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); !errors.Is(err, sql.ErrNoRows) {
		t.Error("revoked session still live")
	}
	if _, err := db.GetRefreshToken(t.Context(), refresh, withHook.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("refresh token of a revoked session still works: %v", err)
	}

	// revoking again (double logout) is harmless and notifies nobody a second time
	again, err := db.RevokeSession(t.Context(), sess.ID)
	if err != nil || len(again) != 0 {
		t.Errorf("second revoke = %v, %v", again, err)
	}
	if none, err := db.RevokeSession(t.Context(), "00000000-0000-0000-0000-000000000000"); err != nil || len(none) != 0 {
		t.Errorf("revoking an unknown session = %v, %v", none, err)
	}
}

// ---- Authorization codes ----------------------------------------------------

func TestAuthorizationCodeIsSingleUse(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "jane")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	sess, _ := testutil.Session(t, acct.ID)

	save := func(code string, ttl time.Duration, sessionID, nonce, challenge string) {
		t.Helper()
		err := db.SaveAuthCode(t.Context(), auth.HashToken(code), db.AuthCode{
			AppID: app.ID, AccountID: acct.ID, SessionID: sessionID, RedirectURI: "https://billing.test/callback",
			Scopes: []string{"openid", "email"}, Nonce: nonce, CodeChallenge: challenge, AuthTime: time.Now(),
		}, ttl)
		if err != nil {
			t.Fatal(err)
		}
	}

	save("code-1", time.Minute, sess.ID, "nonce-1", "challenge-1")
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{})
	if _, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-1"), other.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("another app redeemed the code: %v", err)
	}
	got, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-1"), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.AppID != app.ID || got.AccountID != acct.ID || got.SessionID != sess.ID || got.RedirectURI != "https://billing.test/callback" ||
		got.Nonce != "nonce-1" || got.CodeChallenge != "challenge-1" || len(got.Scopes) != 2 {
		t.Fatalf("stored code did not round-trip: %+v", got)
	}
	if again, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-1"), app.ID); !errors.Is(err, db.ErrCodeReused) || again.AccountID != acct.ID {
		t.Errorf("second redemption: %v", err)
	}
	if _, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("never-issued"), app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("unknown code: %v", err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM authorization_code WHERE code_hash = $1`, "code-1"); n != 0 {
		t.Error("plaintext code stored")
	}

	save("code-expired", -time.Second, sess.ID, "", "")
	if _, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-expired"), app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("expired code: %v", err)
	}

	// The code came back before the first redemption saved its refresh token (it signs two tokens first):
	// the token is saved revoked, so the race cannot leave it live (RFC 6749 4.1.2).
	save("code-race", time.Minute, sess.ID, "", "")
	first, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-race"), app.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-race"), app.ID); !errors.Is(err, db.ErrCodeReused) {
		t.Fatalf("reuse: %v", err)
	}
	if err := db.SaveRefreshToken(t.Context(), auth.HashToken("rt-race"), first.RefreshFamily, app.ID, acct.ID, sess.ID, first.Scopes); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetRefreshToken(t.Context(), auth.HashToken("rt-race"), app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("a refresh token saved after its code came back is live: %v", err)
	}
	// Other families are untouched.
	if err := db.SaveRefreshToken(t.Context(), auth.HashToken("rt-fine"), "", app.ID, acct.ID, sess.ID, first.Scopes); err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetRefreshToken(t.Context(), auth.HashToken("rt-fine"), app.ID); err != nil {
		t.Errorf("an unrelated refresh token: %v", err)
	}

	save("code-bare", time.Minute, "", "", "")
	bare, err := db.ConsumeAuthCode(t.Context(), auth.HashToken("code-bare"), app.ID)
	if err != nil || bare.SessionID != "" || bare.Nonce != "" || bare.CodeChallenge != "" {
		t.Errorf("optional fields: %+v, %v", bare, err)
	}
}

func TestConcurrentRedemptionsOfOneCodeYieldExactlyOneWinner(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "kim")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	hash := auth.HashToken("contested")
	if err := db.SaveAuthCode(t.Context(), hash, db.AuthCode{AppID: app.ID, AccountID: acct.ID, RedirectURI: "https://billing.test/callback",
		Scopes: []string{"openid"}, AuthTime: time.Now()}, time.Minute); err != nil {
		t.Fatal(err)
	}
	var wins int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := db.ConsumeAuthCode(t.Context(), hash, app.ID); err == nil {
				atomic.AddInt32(&wins, 1)
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("%d concurrent redemptions succeeded, want exactly 1", wins)
	}
}

// ---- Refresh tokens ---------------------------------------------------------

func TestRefreshTokensAreStableAndBoundToTheirApp(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "liam")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{})
	sess, _ := testutil.Session(t, acct.ID)
	h := auth.HashToken("r1")

	if err := db.SaveRefreshToken(t.Context(), h, "", app.ID, acct.ID, sess.ID, []string{"openid", "groups"}); err != nil {
		t.Fatal(err)
	}
	// using it does not use it up: it is the same token every time
	for i := 0; i < 3; i++ {
		rt, err := db.GetRefreshToken(t.Context(), h, app.ID)
		if err != nil || rt.AccountID != acct.ID || rt.SessionID != sess.ID || len(rt.Scopes) != 2 {
			t.Fatalf("use %d: %+v, %v", i+1, rt, err)
		}
	}
	// another app cannot use it
	if _, err := db.GetRefreshToken(t.Context(), h, other.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("used by the wrong app: %v", err)
	}
	if _, err := db.GetRefreshToken(t.Context(), auth.HashToken("unknown"), app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("unknown token: %v", err)
	}
	// only the hash is stored
	if n := testutil.Count(t, `SELECT count(*) FROM refresh_token WHERE token_hash = $1`, "r1"); n != 0 {
		t.Error("plaintext refresh token stored")
	}
}

func TestRevokingARefreshToken(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "mia")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{})
	sess, _ := testutil.Session(t, acct.ID)
	h := auth.HashToken("r1")
	if err := db.SaveRefreshToken(t.Context(), h, "", app.ID, acct.ID, sess.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	// another app cannot revoke it
	if ok, err := db.RevokeRefreshToken(t.Context(), "r1", h, other.ID, testRefreshKeys); err != nil || ok {
		t.Errorf("revoked by another app: %v, %v", ok, err)
	}
	if ok, err := db.RevokeRefreshToken(t.Context(), "r1", h, app.ID, testRefreshKeys); err != nil || !ok {
		t.Fatalf("revoke: %v, %v", ok, err)
	}
	if _, err := db.GetRefreshToken(t.Context(), h, app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("a revoked token still works: %v", err)
	}
	// revoking twice reports that nothing changed
	if ok, err := db.RevokeRefreshToken(t.Context(), "r1", h, app.ID, testRefreshKeys); err != nil || ok {
		t.Errorf("second revoke: %v, %v", ok, err)
	}
	// the session itself is untouched: revoking one app's token does not sign the user out elsewhere
	if _, err := db.GetLiveSession(t.Context(), sess.ID, idle); err != nil {
		t.Errorf("the session ended with the token: %v", err)
	}
}

func TestConcurrentUseOfOneRefreshTokenAllSucceeds(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "noah")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	sess, _ := testutil.Session(t, acct.ID)
	h := auth.HashToken("shared")
	if err := db.SaveRefreshToken(t.Context(), h, "", app.ID, acct.ID, sess.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	// several replicas of an app, or a retry after a lost answer, use the token at the same time
	var ok int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := db.GetRefreshToken(t.Context(), h, app.ID); err == nil {
				atomic.AddInt32(&ok, 1)
			}
		}()
	}
	wg.Wait()
	if ok != 8 {
		t.Fatalf("%d of 8 concurrent uses succeeded, want all", ok)
	}
}

// ---- Rate limiting ----------------------------------------------------------

// A window of a century never rolls over, so counts are deterministic.
const stableWindow = 100 * 365 * 24 * time.Hour

func TestRateLimitCounters(t *testing.T) {
	testutil.Reset(t)
	if n, err := db.RateLimitCount(t.Context(), "k", stableWindow); err != nil || n != 0 {
		t.Fatalf("initial count = %d, %v", n, err)
	}
	for want := 1; want <= 3; want++ {
		if n, err := db.RateLimitHit(t.Context(), "k", stableWindow); err != nil || n != want {
			t.Fatalf("hit %d returned %d, %v", want, n, err)
		}
	}
	if n, _ := db.RateLimitCount(t.Context(), "k", stableWindow); n != 3 {
		t.Errorf("count = %d, want 3", n)
	}
	if n, _ := db.RateLimitCount(t.Context(), "other", stableWindow); n != 0 {
		t.Error("counters of different keys must be independent")
	}
	if err := db.RateLimitReset(t.Context(), "k", stableWindow); err != nil {
		t.Fatal(err)
	}
	if n, _ := db.RateLimitCount(t.Context(), "k", stableWindow); n != 0 {
		t.Error("reset did not clear the counter")
	}
	if n, _ := db.RateLimitHit(t.Context(), "k", stableWindow); n != 1 {
		t.Error("counting must restart after a reset")
	}
}

func TestRateLimitConcurrentHitsAreNotLost(t *testing.T) {
	testutil.Reset(t)
	const n = 25
	results := make([]int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i], _ = db.RateLimitHit(t.Context(), "burst", stableWindow)
		}(i)
	}
	wg.Wait()
	sort.Ints(results)
	for i, got := range results {
		if got != i+1 {
			t.Fatalf("hits must be counted atomically (1..%d), got %v", n, results)
		}
	}
}

func TestRateLimitWindowsSlide(t *testing.T) {
	testutil.Reset(t)
	nextWindow := func(after time.Duration) {
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)) + after)
	}
	nextWindow(50 * time.Millisecond)
	db.RateLimitHit(t.Context(), "roll", time.Second)
	db.RateLimitHit(t.Context(), "roll", time.Second)
	// Early in the next window most of the previous one still counts: a burst across the edge is one burst.
	nextWindow(100 * time.Millisecond)
	if n, _ := db.RateLimitHit(t.Context(), "roll", time.Second); n != 3 {
		t.Fatalf("just after the edge, want the previous window's 2 counted with this 1, got %d", n)
	}
	if n, _ := db.RateLimitCount(t.Context(), "roll", time.Second); n != 3 {
		t.Fatalf("count without adding: %d", n)
	}
	// A window later the first two are gone, and only part of the single hit is left (rounded up).
	nextWindow(500 * time.Millisecond)
	if n, _ := db.RateLimitCount(t.Context(), "roll", time.Second); n != 1 {
		t.Fatalf("half a window on, want 1, got %d", n)
	}
	nextWindow(100 * time.Millisecond)
	if n, _ := db.RateLimitHit(t.Context(), "roll", time.Second); n != 1 {
		t.Fatalf("two windows on, a new count must start at 1, got %d", n)
	}
	// Resetting forgets the previous window too.
	db.RateLimitHit(t.Context(), "roll", time.Second)
	nextWindow(100 * time.Millisecond)
	db.RateLimitReset(t.Context(), "roll", time.Second)
	if n, _ := db.RateLimitCount(t.Context(), "roll", time.Second); n != 0 {
		t.Fatalf("after a reset: %d", n)
	}
	if first, _ := db.RateLimitFirst(t.Context(), "once", time.Hour); !first {
		t.Error("the first event in a window")
	}
	if first, _ := db.RateLimitFirst(t.Context(), "once", time.Hour); first {
		t.Error("the second event in a window")
	}
}

// ---- Accounts ---------------------------------------------------------------

func TestUsernamesAndEmailsAreUniqueCaseInsensitively(t *testing.T) {
	testutil.Reset(t)
	a := testutil.CreateAccount(t, "Alice")
	if _, err := db.CreateAccount(t.Context(), "alice", "hash"); !db.IsUniqueViolation(err) {
		t.Errorf("usernames differing only in case: %v", err)
	}
	got, hash, err := db.GetAccountByUsername(t.Context(), "aLiCe")
	if err != nil || got.ID != a.ID || hash == "" {
		t.Errorf("case-insensitive lookup: %v %v", got.ID, err)
	}
	if _, _, err := db.GetAccountByUsername(t.Context(), "nobody"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown user: %v", err)
	}

	b := testutil.CreateAccount(t, "bob")
	update := func(id string, u db.AccountUpdate) error {
		_, _, err := db.UpdateAccount(t.Context(), id, u)
		return err
	}
	shared, sharedOther, alice, robert := "Shared@Example.com", "shared@example.com", "ALICE", "robert"
	if err := update(a.ID, db.AccountUpdate{Email: &shared}); err != nil {
		t.Fatal(err)
	}
	if err := update(b.ID, db.AccountUpdate{Email: &sharedOther}); !db.IsUniqueViolation(err) {
		t.Errorf("emails differing only in case: %v", err)
	}
	if err := update(b.ID, db.AccountUpdate{Username: &alice}); !db.IsUniqueViolation(err) {
		t.Errorf("rename onto an existing username: %v", err)
	}
	if err := update(b.ID, db.AccountUpdate{Username: &robert}); err != nil {
		t.Errorf("valid rename: %v", err)
	}
	if _, err := db.GetAccount(t.Context(), "not-a-uuid"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("malformed id: %v", err)
	}
}

// An account's address is always a confirmed one (a new address waits in its confirmation link), so it is
// verified exactly when it is there; and a change leaves the fields it does not name alone.
//
// Covers: U9
func TestAnAddressIsAlwaysAConfirmedOne(t *testing.T) {
	testutil.Reset(t)
	a := testutil.CreateAccount(t, "cara")
	email, name, renamed, empty := "cara@example.com", "Cara", "Cara C", ""
	set, _, err := db.UpdateAccount(t.Context(), a.ID, db.AccountUpdate{Email: &email, DisplayName: &name})
	if err != nil || !set.EmailVerified || set.Email != email {
		t.Fatalf("an address set: %+v, %v", set, err)
	}
	kept, _, err := db.UpdateAccount(t.Context(), a.ID, db.AccountUpdate{DisplayName: &renamed})
	if err != nil || kept.Email != email || !kept.EmailVerified || kept.DisplayName != renamed {
		t.Fatalf("a change that does not name the address must keep it: %+v, %v", kept, err)
	}
	cleared, _, err := db.UpdateAccount(t.Context(), a.ID, db.AccountUpdate{Email: &empty, DisplayName: &empty})
	if err != nil || cleared.Email != "" || cleared.EmailVerified || cleared.DisplayName != "" {
		t.Fatalf("empty values must clear the fields: %+v, %v", cleared, err)
	}
}

// Covers: P5
func TestSeededAdminHasNoPasswordUntilBootstrapped(t *testing.T) {
	testutil.Reset(t)
	admin, hash, err := db.GetAccountByUsername(t.Context(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	if hash != "" || !admin.MustChangePassword || admin.Status != "active" {
		t.Fatalf("seed must not ship a usable password: hash=%q %+v", hash, admin)
	}
	newHash, _ := auth.HashPassword("a-real-password")
	if set, err := db.SetAdminPasswordIfUnset(t.Context(), newHash); err != nil || !set {
		t.Fatalf("first bootstrap = %v, %v", set, err)
	}
	if set, _ := db.SetAdminPasswordIfUnset(t.Context(), "another"); set {
		t.Fatal("bootstrap must never overwrite an existing admin password")
	}
	_, stored, _ := db.GetAccountByUsername(t.Context(), "admin")
	if !auth.VerifyPassword("a-real-password", stored) {
		t.Fatal("stored hash does not verify")
	}
	if err := db.UpdatePasswordHash(t.Context(), admin.ID, newHash); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetAccount(t.Context(), admin.ID); got.MustChangePassword {
		t.Error("changing the password must clear must_change_password")
	}
}

func TestSoftDeleteLocksTheAccountOutEverywhere(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "olga")
	hooked, _ := testutil.CreateApp(t, "hooked", testutil.AppOptions{BackchannelURI: "http://127.0.0.1:9/bcl"})
	plain, _ := testutil.CreateApp(t, "plain", testutil.AppOptions{})
	sess, cookie := testutil.Session(t, acct.ID)
	db.TrackSessionApp(t.Context(), sess.ID, hooked.ID)
	db.TrackSessionApp(t.Context(), sess.ID, plain.ID)
	if err := db.SaveRefreshToken(t.Context(), auth.HashToken("rt"), "", hooked.ID, acct.ID, sess.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}

	notices, err := db.SoftDeleteAccount(t.Context(), acct.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(notices) != 1 || notices[0].ClientID != hooked.ClientID || notices[0].SessionID != sess.ID || notices[0].AccountID != acct.ID {
		t.Errorf("only the app with a back-channel URI must be told, got %+v", notices)
	}
	if _, err := db.GetAccount(t.Context(), acct.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Error("deleted account still readable")
	}
	if _, _, err := db.GetAccountByUsername(t.Context(), "olga"); !errors.Is(err, sql.ErrNoRows) {
		t.Error("deleted account still found by username (login must fail)")
	}
	if _, err := db.GetSessionByHash(t.Context(), auth.HashToken(cookie), idle); !errors.Is(err, sql.ErrNoRows) {
		t.Error("session survived account deletion")
	}
	if _, err := db.GetRefreshToken(t.Context(), auth.HashToken("rt"), hooked.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Error("refresh token survived account deletion")
	}
	// current behaviour: the username stays reserved by the soft-deleted row
	if _, err := db.CreateAccount(t.Context(), "olga", "hash"); !db.IsUniqueViolation(err) {
		t.Errorf("username reuse after soft delete: %v", err)
	}
}

// ---- Apps, secrets, scopes, consent -------------------------------------------

func TestAppRegistrationDefaults(t *testing.T) {
	testutil.Reset(t)
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{Scopes: []string{"openid", "email", "bogus"}})
	if secret == "" {
		t.Fatal("confidential app needs a secret")
	}
	if len(app.Scopes) != 2 || app.Scopes[0] != "email" || app.Scopes[1] != "openid" {
		t.Errorf("scopes = %v (unknown scopes must be ignored)", app.Scopes)
	}
	if app.AccessTokenTTL != 300 || !app.Enabled || app.IsFirstParty || app.MachineAPI {
		t.Errorf("unexpected defaults: %+v", app)
	}
	if !app.AllowsGrant("authorization_code") || !app.AllowsGrant("refresh_token") || app.AllowsGrant("client_credentials") ||
		app.AllowsGrant("password") || app.RefreshMode != "stable" {
		t.Errorf("grants / refresh mode: %+v", app)
	}
	custom, _ := testutil.CreateApp(t, "slow", testutil.AppOptions{TTLSeconds: 3600})
	if custom.AccessTokenTTL != 3600 {
		t.Errorf("custom ttl = %d", custom.AccessTokenTTL)
	}
	pub, pubSecret := testutil.CreateApp(t, "spa", testutil.AppOptions{Public: true})
	if pubSecret != "" || pub.ClientType != "public" {
		t.Errorf("public app: %+v", pub)
	}
	// an app without a secret rotates its refresh tokens, unless it asks for none
	if pub.RefreshMode != "rotating" || !pub.AllowsGrant("refresh_token") {
		t.Errorf("public app refresh: mode %q", pub.RefreshMode)
	}
	bare, _ := testutil.CreateApp(t, "kiosk", testutil.AppOptions{Public: true, RefreshMode: "none"})
	if bare.RefreshMode != "none" || bare.AllowsGrant("refresh_token") || !bare.AllowsGrant("authorization_code") {
		t.Errorf("public app without refresh: mode %q", bare.RefreshMode)
	}
	// an app with a secret always keeps stable tokens, whatever writes the row
	if _, err := db.GetDatabaseConnection().Exec(`UPDATE app SET refresh_mode = 'rotating' WHERE id = $1`, app.ID); err == nil {
		t.Error("the database let an app with a secret rotate its refresh tokens")
	}
	// the token lifetime cannot go below 15 seconds, whatever writes the row
	if _, err := db.GetDatabaseConnection().Exec(`UPDATE app SET access_token_ttl_seconds = 14 WHERE id = $1`, app.ID); err == nil {
		t.Error("the database accepted a token lifetime below 15 seconds")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM app_secret WHERE app_id = $1`, pub.ID); n != 0 {
		t.Error("public apps must have no secret")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM app_secret WHERE secret_hash = $1`, secret); n != 0 {
		t.Error("plaintext secret stored")
	}
	dup := db.App{Name: "billing", PrettyName: "x", ClientType: "public",
		RedirectURIs: []string{"https://x.test/cb"}, PostLogoutRedirectURIs: []string{}}
	if _, err := db.AddApp(t.Context(), dup, nil, "", nil); !db.IsUniqueViolation(err) {
		t.Errorf("duplicate app name: %v", err)
	}

	byID, err := db.GetApp(t.Context(), app.ID)
	byClient, err2 := db.GetAppByClientID(t.Context(), app.ClientID)
	if err != nil || err2 != nil || byID.ClientID != byClient.ClientID || byClient.ID != app.ID {
		t.Fatalf("lookups disagree: %v %v", err, err2)
	}
	if _, err := db.GetApp(t.Context(), "nope"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("malformed app id: %v", err)
	}
	if _, err := db.GetAppByClientID(t.Context(), "00000000-0000-0000-0000-000000000000"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown client id: %v", err)
	}
	apps, err := db.GetApps(t.Context())
	if err != nil || len(apps) != 4 { // the four created above; Guardian seeds no app of its own
		t.Fatalf("GetApps = %d apps, %v", len(apps), err)
	}
}

func TestClientAuthenticationByHashedSecret(t *testing.T) {
	testutil.Reset(t)
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{})
	good := auth.HashToken(secret)

	if got, err := db.GetAppByClientIDAndSecret(t.Context(), app.ClientID, good); err != nil || got.ID != app.ID {
		t.Fatalf("correct secret rejected: %v", err)
	}
	for name, h := range map[string]string{"wrong": auth.HashToken("wrong"), "empty": "", "plaintext": secret} {
		if _, err := db.GetAppByClientIDAndSecret(t.Context(), app.ClientID, h); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s secret accepted: %v", name, err)
		}
	}
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), "not-a-uuid", good); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("malformed client id: %v", err)
	}

	// rotation with overlap: a second active secret works next to the first
	testutil.Exec(t, `INSERT INTO app_secret (app_id, secret_hash) VALUES ($1, $2)`, app.ID, auth.HashToken("second"))
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), app.ClientID, auth.HashToken("second")); err != nil {
		t.Errorf("second secret rejected: %v", err)
	}
	testutil.Exec(t, `UPDATE app_secret SET expires_at = now() - interval '1 minute' WHERE secret_hash = $1`, auth.HashToken("second"))
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), app.ClientID, auth.HashToken("second")); !errors.Is(err, sql.ErrNoRows) {
		t.Error("expired secret accepted")
	}

	other, otherSecret := testutil.CreateApp(t, "other", testutil.AppOptions{})
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), app.ClientID, auth.HashToken(otherSecret)); !errors.Is(err, sql.ErrNoRows) {
		t.Error("another app's secret accepted")
	}
	testutil.Exec(t, `UPDATE app SET enabled = FALSE WHERE id = $1`, other.ID)
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), other.ClientID, auth.HashToken(otherSecret)); !errors.Is(err, sql.ErrNoRows) {
		t.Error("disabled app authenticated")
	}
	pub, _ := testutil.CreateApp(t, "spa", testutil.AppOptions{Public: true})
	if _, err := db.GetAppByClientIDAndSecret(t.Context(), pub.ClientID, good); !errors.Is(err, sql.ErrNoRows) {
		t.Error("public app authenticated with a secret")
	}
}

func TestConsentAndScopeClaims(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "pat")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})

	if got, err := db.GetConsent(t.Context(), acct.ID, app.ID); err != nil || len(got) != 0 {
		t.Fatalf("no consent expected: %v, %v", got, err)
	}
	if err := db.SaveConsent(t.Context(), acct.ID, app.ID, []string{"openid", "email"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetConsent(t.Context(), acct.ID, app.ID); len(got) != 2 {
		t.Errorf("consent = %v", got)
	}
	if err := db.SaveConsent(t.Context(), acct.ID, app.ID, []string{"openid"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := db.GetConsent(t.Context(), acct.ID, app.ID); len(got) != 1 {
		t.Errorf("a new decision replaces the old one, got %v", got)
	}
	testutil.Exec(t, `DELETE FROM account_consent`) // how consent is withdrawn
	if got, _ := db.GetConsent(t.Context(), acct.ID, app.ID); len(got) != 0 {
		t.Errorf("withdrawn consent still returned: %v", got)
	}

	claims, err := db.ScopeClaims(t.Context(), []string{"openid", "email"}), error(nil)
	if err != nil {
		t.Fatal(err)
	}
	set := map[string]bool{}
	for _, c := range claims {
		set[c] = true
	}
	if !set["sub"] || !set["email"] || !set["email_verified"] || set["name"] || set["phone_number"] {
		t.Errorf("claims for openid+email = %v", claims)
	}
	if none := db.ScopeClaims(t.Context(), []string{"no-such-scope"}); len(none) != 0 {
		t.Errorf("unknown scope released claims: %v", none)
	}
	scopes, _ := db.GetScopes(t.Context(), []string{"email", "openid"})
	if len(scopes) != 2 || scopes[0].Description == "" {
		t.Errorf("scope descriptions for the consent screen: %+v", scopes)
	}
}

// ---- Schema script ----------------------------------------------------------

func TestSchemaSeedsAndStructure(t *testing.T) {
	testutil.Reset(t)
	checks := map[string]int{
		`SELECT count(*) FROM scope`:      5,
		`SELECT count(*) FROM app`:        0,
		`SELECT count(*) FROM user_group`: 1,
		`SELECT count(*) FROM user_group WHERE key = 'guardian-admins' AND is_system`:         1,
		`SELECT count(*) FROM account WHERE username = 'admin'`:                               1,
		`SELECT count(*) FROM group_member`:                                                   1,
		`SELECT count(*) FROM pg_class WHERE relname = 'rate_limit' AND relpersistence = 'u'`: 1,
		// the permission model that groups replaced is gone
		`SELECT count(*) FROM pg_class WHERE relname IN ('role', 'app_permission', 'role_permission',
		   'account_role', 'account_app_permission', 'account_effective_permission')`: 0,
	}
	for q, want := range checks {
		if got := testutil.Count(t, q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	admin, _, _ := db.GetAccountByUsername(t.Context(), "admin")
	if ok, _ := db.IsAdmin(t.Context(), admin.ID); !ok {
		t.Error("the seeded admin is not a member of the administrators group")
	}
}

func TestSchemaScriptIsIdempotentAndNeverOverwrites(t *testing.T) {
	testutil.Reset(t)
	count := func(q string) int { return testutil.Count(t, q) }
	testutil.CreateApp(t, "billing", testutil.AppOptions{})
	tables := []string{"user_group", "group_member", "app", "account", "scope", "app_scope"}
	before := map[string]int{}
	for _, tbl := range tables {
		before[tbl] = count(`SELECT count(*) FROM ` + tbl)
	}
	testutil.RunSchema(t)
	testutil.RunSchema(t)
	for _, tbl := range tables {
		if got := count(`SELECT count(*) FROM ` + tbl); got != before[tbl] {
			t.Errorf("%s: %d rows -> %d after re-running the script", tbl, before[tbl], got)
		}
	}

	// admin edits and deletions survive a restart: seeds only run into EMPTY tables
	testutil.Exec(t, `UPDATE account SET display_name = 'Changed' WHERE username = 'admin'`)
	testutil.Exec(t, `DELETE FROM group_member`)
	testutil.Exec(t, `UPDATE user_group SET description = 'Edited' WHERE key = 'guardian-admins'`)
	testutil.RunSchema(t)
	if n := count(`SELECT count(*) FROM account WHERE display_name = 'Changed'`); n != 1 {
		t.Error("account edit was overwritten by the seed")
	}
	if n := count(`SELECT count(*) FROM group_member`); n != 0 {
		t.Error("a deleted membership was re-created by the seed")
	}
	if n := count(`SELECT count(*) FROM user_group WHERE description = 'Edited'`); n != 1 {
		t.Error("group edit was overwritten by the seed")
	}
}

// Several replicas starting at once must not race (advisory lock) or double-seed.
func TestSchemaScriptSurvivesConcurrentStartups(t *testing.T) {
	testutil.Reset(t)
	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- testutil.RunSchemaErr()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent schema run failed: %v", err)
		}
	}
	if n := testutil.Count(t, `SELECT count(*) FROM user_group WHERE key = 'guardian-admins'`); n != 1 {
		t.Errorf("administrators group count = %d", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'admin'`); n != 1 {
		t.Errorf("admin account count = %d", n)
	}
}

// ---- Signing keys -----------------------------------------------------------

// One active key per algorithm, created once however many replicas start together.
func TestEnsureSigningKeysCreatesExactlyOnePerAlgorithmUnderConcurrency(t *testing.T) {
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	t.Cleanup(testutil.DeleteSigningKeys)

	var calls int32
	generate := func(alg string) (db.SigningKey, error) {
		atomic.AddInt32(&calls, 1)
		time.Sleep(25 * time.Millisecond)
		kid := "k1-" + alg
		return db.SigningKey{KID: kid, Alg: alg, PublicJWK: []byte(`{"kid":"` + kid + `"}`), PrivateKeyEncrypted: "x", Status: "active"}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := db.EnsureSigningKeys(t.Context(), generate); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if int(calls) != len(db.SigningAlgs) {
		t.Fatalf("generate ran %d times, want once per algorithm", calls)
	}
	if err := db.EnsureSigningKeys(t.Context(), generate); err != nil || int(calls) != len(db.SigningAlgs) {
		t.Fatalf("an existing active key must not be replaced (calls=%d, %v)", calls, err)
	}
	active, err := db.GetActiveSigningKeys(t.Context())
	var activeKIDs []string
	for _, k := range active {
		activeKIDs = append(activeKIDs, k.KID)
	}
	if err != nil || strings.Join(activeKIDs, " ") != "k1-ES256 k1-ML-DSA-87 k1-RS256" {
		t.Fatalf("active keys = %v, %v", activeKIDs, err)
	}

	testutil.Exec(t, `DELETE FROM signing_key WHERE alg <> 'RS256'`)
	testutil.Exec(t, `UPDATE signing_key SET kid = 'k1' WHERE kid = 'k1-RS256'`)
	testutil.Exec(t, `INSERT INTO signing_key (kid, alg, public_jwk, private_key_encrypted, status) VALUES
		('k2', 'RS256', '{"kid":"k2"}', NULL, 'retiring'), ('k3', 'RS256', '{"kid":"k3"}', NULL, 'retired'),
		('k4', 'RS256', '{"kid":"k4"}', 'x', 'pending')`)
	published, err := db.GetPublishedSigningKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var kids []string
	for _, k := range published {
		kids = append(kids, k.KID)
	}
	sort.Strings(kids)
	if strings.Join(kids, ",") != "k1,k2,k4" {
		t.Fatalf("published keys = %v, want pending, active and retiring, not retired", kids)
	}
}

// The stages of one algorithm's keys (TestEachAlgorithmRotatesOnItsOwn covers the two together).
//
// Covers: P3
func TestSigningKeysMoveThroughTheirStages(t *testing.T) {
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	onlyAlgorithms(t, "RS256")
	n := 0
	generate := func(alg string) (db.SigningKey, error) {
		n++
		kid := fmt.Sprintf("key%d", n)
		return db.SigningKey{KID: kid, Alg: alg, PublicJWK: []byte(`{"kid":"` + kid + `"}`), PrivateKeyEncrypted: "v1:k1:x"}, nil
	}
	sched := db.KeySchedule{Lifetime: 90 * 24 * time.Hour, Pending: time.Hour, Skew: 5 * time.Minute}
	status := func() string {
		keys, err := db.ListSigningKeys(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for i := len(keys) - 1; i >= 0; i-- {
			out = append(out, keys[i].KID+"="+keys[i].Status)
		}
		return strings.Join(out, " ")
	}
	if err := db.EnsureSigningKeys(t.Context(), generate); err != nil {
		t.Fatal(err)
	}
	if steps, _ := db.AdvanceSigningKeys(t.Context(), sched, generate); len(steps) != 0 || status() != "key1=active" {
		t.Fatalf("a young key changed: %v, %s", steps, status())
	}
	// 89 days and a bit later, the successor is published, but does not sign yet.
	testutil.Exec(t, `UPDATE signing_key SET activated_at = now() - interval '89 days 23 hours 1 minute', created_at = now() - interval '90 days'`)
	// While another replica is moving the keys, this one skips the round.
	release := holdLock(t, 727275)
	if steps, err := db.AdvanceSigningKeys(t.Context(), sched, generate); err != nil || len(steps) != 0 || status() != "key1=active" {
		t.Fatalf("advanced while another replica held the lock: %v %v, %s", steps, err, status())
	}
	release()
	steps, err := db.AdvanceSigningKeys(t.Context(), sched, generate)
	if err != nil || len(steps) != 1 || steps[0].Event != "signing_key.created" || status() != "key1=active key2=pending" {
		t.Fatalf("due: %v %v, %s", steps, err, status())
	}
	if steps, _ := db.AdvanceSigningKeys(t.Context(), sched, generate); len(steps) != 0 {
		t.Fatalf("a second pending key: %v", steps)
	}
	// An hour later it signs; the old key retires once the longest token lifetime (+ skew) has passed.
	testutil.CreateApp(t, "long", testutil.AppOptions{})
	testutil.Exec(t, `UPDATE app SET access_token_ttl_seconds = 3600`)
	testutil.Exec(t, `UPDATE signing_key SET created_at = now() - interval '61 minutes' WHERE kid = 'key2'`)
	if steps, _ := db.AdvanceSigningKeys(t.Context(), sched, generate); len(steps) != 1 || status() != "key1=retiring key2=active" {
		t.Fatalf("activation: %v, %s", steps, status())
	}
	k1 := mustKey(t, "key1")
	if k1.PrivateKeyEncrypted != "" {
		t.Error("a retiring key keeps its private key; it never signs again")
	}
	if d := time.Until(*k1.RetireAt); d < 64*time.Minute || d > 66*time.Minute {
		t.Errorf("retire_at in %s, want the longest token lifetime (1h) plus 5 minutes", d)
	}
	testutil.Exec(t, `UPDATE signing_key SET retire_at = now() - interval '1 second' WHERE kid = 'key1'`)
	if steps, _ := db.AdvanceSigningKeys(t.Context(), sched, generate); len(steps) != 1 || status() != "key1=retired key2=active" {
		t.Fatalf("retirement: %v, %s", steps, status())
	}
	if k := mustKey(t, "key1"); k.PrivateKeyEncrypted != "" || k.RetiredAt == nil {
		t.Error("a retired key keeps its private key")
	}

	// By hand: a pending key now, refused while one is pending.
	k3, _ := generate("RS256")
	if err := db.AddPendingSigningKey(t.Context(), k3); err != nil {
		t.Fatal(err)
	}
	k4, _ := generate("RS256")
	if err := db.AddPendingSigningKey(t.Context(), k4); !errors.Is(err, db.ErrKeyPending) {
		t.Errorf("a second pending key: %v", err)
	}
	// The emergency path: the new key signs at once; the active, pending and retiring ones are retired at
	// once (a leak may have let someone sign with any key apps still accept).
	testutil.Exec(t, `UPDATE signing_key SET status = 'retiring', retire_at = now() + interval '1 hour' WHERE kid = 'key1'`)
	retired, err := db.EmergencyRotate(t.Context(), k4)
	if err != nil || len(retired) != 3 || status() != "key1=retired key2=retired key3=retired key4=active" {
		t.Fatalf("emergency: %v %v, %s", retired, err, status())
	}
}

// onlyAlgorithms limits the signing algorithms for one test.
func onlyAlgorithms(t *testing.T, algs ...string) {
	t.Helper()
	previous := db.SigningAlgs
	db.SigningAlgs = algs
	t.Cleanup(func() { db.SigningAlgs = previous })
}

// Each algorithm's key is rotated on its own schedule: one becoming due, being activated or being withdrawn
// in an emergency leaves the other alone.
//
// Covers: P3, A30
func TestEachAlgorithmRotatesOnItsOwn(t *testing.T) {
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	t.Cleanup(testutil.DeleteSigningKeys)
	onlyAlgorithms(t, "RS256", "ES256") // two are enough to show they are independent
	n := 0
	generate := func(alg string) (db.SigningKey, error) {
		n++
		kid := fmt.Sprintf("%s-%d", alg, n)
		return db.SigningKey{KID: kid, Alg: alg, PublicJWK: []byte(`{"kid":"` + kid + `"}`), PrivateKeyEncrypted: "v1:k1:x"}, nil
	}
	sched := db.KeySchedule{Lifetime: 90 * 24 * time.Hour, Pending: time.Hour, Skew: 5 * time.Minute}
	// In the order the keys were made (keys made in one transaction share their creation time).
	status := func() string {
		keys, _ := db.ListSigningKeys(t.Context())
		sort.Slice(keys, func(i, j int) bool {
			n := func(kid string) int { v, _ := strconv.Atoi(kid[strings.LastIndex(kid, "-")+1:]); return v }
			return n(keys[i].KID) < n(keys[j].KID)
		})
		var out []string
		for _, k := range keys {
			out = append(out, k.KID+"="+k.Status)
		}
		return strings.Join(out, " ")
	}
	if err := db.EnsureSigningKeys(t.Context(), generate); err != nil || status() != "RS256-1=active ES256-2=active" {
		t.Fatalf("first start: %v, %s", err, status())
	}
	// Only the ES256 key is due.
	testutil.Exec(t, `UPDATE signing_key SET activated_at = now() - interval '90 days', created_at = now() - interval '90 days' WHERE kid = 'ES256-2'`)
	if steps, err := db.AdvanceSigningKeys(t.Context(), sched, generate); err != nil || len(steps) != 1 || status() != "RS256-1=active ES256-2=active ES256-3=pending" {
		t.Fatalf("due: %v %v, %s", steps, err, status())
	}
	// A pending key of one algorithm does not stop the other from getting one by hand.
	k, _ := generate("RS256")
	if err := db.AddPendingSigningKey(t.Context(), k); err != nil {
		t.Fatalf("an RS256 key while an ES256 one is pending: %v", err)
	}
	testutil.Exec(t, `UPDATE signing_key SET created_at = now() - interval '61 minutes' WHERE kid = 'ES256-3'`)
	if steps, _ := db.AdvanceSigningKeys(t.Context(), sched, generate); len(steps) != 1 || status() != "RS256-1=active ES256-2=retiring ES256-3=active RS256-4=pending" {
		t.Fatalf("activation: %v, %s", steps, status())
	}
	// The emergency path withdraws the keys of its own algorithm only, the retiring one included.
	e, _ := generate("ES256")
	retired, err := db.EmergencyRotate(t.Context(), e)
	if err != nil || len(retired) != 2 {
		t.Fatalf("emergency: %v %v", retired, err)
	}
	if got := status(); got != "RS256-1=active ES256-2=retired ES256-3=retired RS256-4=pending ES256-5=active" {
		t.Fatalf("after the emergency: %s", got)
	}
}

func mustKey(t *testing.T, kid string) db.SigningKey {
	t.Helper()
	keys, _ := db.ListSigningKeys(t.Context())
	for _, k := range keys {
		if k.KID == kid {
			return k
		}
	}
	t.Fatalf("no key %s", kid)
	return db.SigningKey{}
}

// ---- Maintenance ------------------------------------------------------------

func TestMaintenanceRemovesOnlyOldExpiredRows(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "quinn")
	app, _ := testutil.CreateApp(t, "billing", testutil.AppOptions{})

	ancient, _ := db.CreateSession(t.Context(), acct.ID, auth.HashToken("ancient"), "", "ua", -31*24*time.Hour)
	recentSession, _ := db.CreateSession(t.Context(), acct.ID, auth.HashToken("recent"), "", "ua", -24*time.Hour)
	live, _ := db.CreateSession(t.Context(), acct.ID, auth.HashToken("live"), "", "ua", time.Hour)
	db.SaveRefreshToken(t.Context(), auth.HashToken("rt-ancient"), "", app.ID, acct.ID, ancient.ID, []string{"openid"})
	db.SaveRefreshToken(t.Context(), auth.HashToken("rt-revoked-long-ago"), "", app.ID, acct.ID, live.ID, []string{"openid"})
	db.SaveRefreshToken(t.Context(), auth.HashToken("rt-live"), "", app.ID, acct.ID, live.ID, []string{"openid"})
	testutil.Exec(t, `UPDATE refresh_token SET revoked_at = now() - interval '8 days' WHERE token_hash = $1`, auth.HashToken("rt-revoked-long-ago"))
	// A rotating sign-in rotated long ago stays while its session lives, so a late copy is still recognised.
	db.SaveRefreshToken(t.Context(), auth.HashToken("rt-rotated-long-ago"), "", app.ID, acct.ID, live.ID, []string{"openid"})
	testutil.Exec(t, `UPDATE refresh_token SET rotated_at = now() - interval '20 days' WHERE token_hash = $1`,
		auth.HashToken("rt-rotated-long-ago"))
	db.SaveAuthCode(t.Context(), auth.HashToken("old-code"), db.AuthCode{AppID: app.ID, AccountID: acct.ID, RedirectURI: "https://billing.test/callback",
		Scopes: []string{"openid"}, AuthTime: time.Now()}, -48*time.Hour)
	testutil.Exec(t, `INSERT INTO rate_limit (key, window_start, hits) VALUES ('old', now() - interval '2 days', 3), ('fresh', now(), 1)`)
	// Sign-ups that never confirmed their address go after 48 hours; a recent one stays.
	if _, err := db.CreatePendingAccount(t.Context(), "abandoned", "h"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreatePendingAccount(t.Context(), "waiting", "h"); err != nil {
		t.Fatal(err)
	}
	testutil.Exec(t, `UPDATE account SET created_at = now() - interval '49 hours' WHERE username = 'abandoned'`)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	db.StartMaintenance(ctx) // runs a cleanup pass immediately

	deadline := time.Now().Add(10 * time.Second)
	// removing abandoned sign-ups is the LAST statement of a cleanup pass, so once it has happened all earlier ones have too
	for testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'abandoned'`) != 0 && time.Now().Before(deadline) {
		time.Sleep(100 * time.Millisecond)
	}
	exists := func(q string, args ...any) bool { return testutil.Count(t, q, args...) == 1 }
	rt := func(name string) bool {
		return exists(`SELECT count(*) FROM refresh_token WHERE token_hash = $1`, auth.HashToken(name))
	}
	if exists(`SELECT count(*) FROM session WHERE id = $1`, ancient.ID) || rt("rt-ancient") {
		t.Error("a session expired 31 days ago, or its refresh token, was kept")
	}
	if !exists(`SELECT count(*) FROM session WHERE id = $1`, recentSession.ID) {
		t.Error("a recently expired session was removed")
	}
	if rt("rt-revoked-long-ago") || !rt("rt-live") {
		t.Error("refresh tokens were not cleaned correctly")
	}
	if !rt("rt-rotated-long-ago") {
		t.Error("a sign-in rotated long ago was removed while its session lives")
	}
	if !exists(`SELECT count(*) FROM account WHERE username = 'waiting'`) || exists(`SELECT count(*) FROM account WHERE username = 'abandoned'`) {
		t.Error("abandoned sign-ups were not removed correctly")
	}
	if exists(`SELECT count(*) FROM authorization_code WHERE code_hash = $1`, auth.HashToken("old-code")) {
		t.Error("an old authorization code was kept")
	}
	if exists(`SELECT count(*) FROM rate_limit WHERE key = 'old'`) || !exists(`SELECT count(*) FROM rate_limit WHERE key = 'fresh'`) {
		t.Error("rate limit rows were not cleaned correctly")
	}
}

// ---- Migrations -------------------------------------------------------------

const migrationOneRecords = `SELECT count(*) FROM goose_db_version WHERE version_id = 1 AND is_applied`

// Covers: P1
func TestMigrationsAreRecordedAndRunOnce(t *testing.T) {
	testutil.RequireTestDB(t)
	// Opening the database already migrated it.
	if n := testutil.Count(t, migrationOneRecords); n != 1 {
		t.Fatalf("migration 1 is recorded %d times after startup, want 1", n)
	}
	// A second run finds nothing to do.
	if err := db.Migrate(context.Background(), db.GetDatabaseConnection()); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if n := testutil.Count(t, migrationOneRecords); n != 1 {
		t.Errorf("migration 1 is recorded %d times after a second run, want 1", n)
	}
}

// Covers: P1
func TestMigrateSurvivesConcurrentStartups(t *testing.T) {
	testutil.Reset(t)
	// Forget that migration 1 ran, so every "replica" below wants to apply it. The migration is
	// idempotent, so applying it to the existing schema is safe.
	testutil.Exec(t, `DELETE FROM goose_db_version WHERE version_id = 1`)

	const replicas = 6
	errs := make(chan error, replicas)
	for i := 0; i < replicas; i++ {
		go func() { errs <- db.Migrate(context.Background(), db.GetDatabaseConnection()) }()
	}
	for i := 0; i < replicas; i++ {
		if err := <-errs; err != nil {
			t.Errorf("concurrent Migrate: %v", err)
		}
	}
	if n := testutil.Count(t, migrationOneRecords); n != 1 {
		t.Errorf("migration 1 was applied %d times by %d replicas starting together, want 1", n, replicas)
	}
}

func TestADatabaseFromAnotherSchemaRevisionIsRefused(t *testing.T) {
	testutil.RequireTestDB(t)
	ctx := context.Background()
	conn := db.GetDatabaseConnection()
	if err := db.VerifySchemaRevision(ctx, conn); err != nil {
		t.Fatalf("a database created by this version must be accepted: %v", err)
	}
	original := ""
	if err := conn.QueryRow(`SELECT fingerprint FROM schema_revision`).Scan(&original); err != nil {
		t.Fatal(err)
	}
	restore := func() {
		testutil.Exec(t, `DELETE FROM schema_revision`)
		testutil.Exec(t, `INSERT INTO schema_revision (fingerprint) VALUES ($1)`, original)
	}
	t.Cleanup(restore)

	// created by another revision of the first migration
	testutil.Exec(t, `UPDATE schema_revision SET fingerprint = 'an-older-revision'`)
	err := db.VerifySchemaRevision(ctx, conn)
	if !errors.Is(err, db.ErrSchemaRevision) {
		t.Fatalf("another revision: %v, want ErrSchemaRevision", err)
	}
	for _, want := range []string{"an-older-revision", "recreate", "docker compose down -v"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error must say what to do, missing %q in: %v", want, err)
		}
	}

	// created before revisions were recorded: running the script again must not mark it as current
	testutil.Exec(t, `DELETE FROM schema_revision`)
	testutil.RunSchema(t)
	if err := db.VerifySchemaRevision(ctx, conn); !errors.Is(err, db.ErrSchemaRevision) {
		t.Errorf("a database without a recorded revision: %v, want ErrSchemaRevision", err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM schema_revision`); n != 0 {
		t.Error("re-running the script on an existing database recorded a revision")
	}
}

func TestLastBackupTimesComeFromTheAuditLogPerDestination(t *testing.T) {
	testutil.Reset(t)
	if got, err := db.LastBackupTimes(t.Context()); err != nil || len(got) != 0 {
		t.Fatalf("no backup yet: %v, %v", got, err)
	}
	testutil.Exec(t, `INSERT INTO audit_log (event_type, occurred_at, metadata) VALUES
		('backup.created', now() - interval '2 days', '{"destination": "local"}'),
		('backup.created', now() - interval '1 hour', '{"destination": "local"}'),
		('backup.created', now() - interval '3 hours', '{"destination": "s3:garage"}'),
		('backup.created', now() - interval '5 hours', '{}'),
		('backup.restored', now(), '{"destination": "local"}')`)
	got, err := db.LastBackupTimes(t.Context())
	near := func(d string, ago time.Duration) bool {
		return time.Since(got[d]) > ago-time.Minute && time.Since(got[d]) < ago+time.Minute
	}
	if err != nil || len(got) != 3 || !near("local", time.Hour) || !near("s3:garage", 3*time.Hour) || !near("manual", 5*time.Hour) {
		t.Errorf("last backups = %v (%v)", got, err)
	}
}

// Covers: A7
func TestDeletedAccountsAreErasedAfterTheGracePeriod(t *testing.T) {
	testutil.Reset(t)
	due := testutil.CreateAccount(t, "due")
	waiting := testutil.CreateAccount(t, "waiting")
	for _, a := range []db.Account{due, waiting} {
		if _, err := db.SoftDeleteAccount(t.Context(), a.ID, a.ID); err != nil {
			t.Fatal(err)
		}
	}
	testutil.Exec(t, `UPDATE account SET erase_after = now() - interval '1 minute' WHERE id = $1`, due.ID)
	erased, err := db.EraseDueAccounts(t.Context())
	if err != nil || len(erased) != 1 || erased[0] != due.ID {
		t.Fatalf("erased %v (%v), want only the due account", erased, err)
	}
	if _, err := db.GetDeletedAccount(t.Context(), waiting.ID); err != nil {
		t.Error("an account still in its grace period was erased")
	}
	if err := db.EraseAccount(t.Context(), testutil.CreateAccount(t, "live").ID); !errors.Is(err, db.ErrNotDeleted) {
		t.Errorf("erasing a live account: %v", err)
	}
}

// Covers: A27, A22
func TestAuditEntriesAndOrphanedSingleAppGroupsGoAfterRetention(t *testing.T) {
	testutil.Reset(t)
	testutil.Settings(t, func(c *config.Config) { c.AuditRetention = 30 * 24 * time.Hour })
	testutil.Exec(t, `INSERT INTO audit_log (event_type, occurred_at) SELECT 'login.failure', now() - interval '31 days' FROM generate_series(1, 5001)`)
	testutil.Exec(t, `INSERT INTO audit_log (event_type, occurred_at) VALUES ('login.failure', now() - interval '29 days'), ('login.success', now())`)
	testutil.Exec(t, `INSERT INTO deletion_log (account_id, erased_at) VALUES (gen_random_uuid(), now() - interval '400 days')`)
	if n, err := db.PruneAudit(t.Context()); err != nil || n != 5001 {
		t.Fatalf("pruned %d (%v), want the 5001 old entries over two batches", n, err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log`); n != 2 {
		t.Errorf("%d entries left, want the 2 within retention", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM deletion_log`); n != 1 {
		t.Error("the deletion log must never be pruned")
	}

	// Two apps deleted, one long ago and one recently, each with its single-app group.
	for _, a := range []struct {
		name string
		ago  string
	}{{"old", "31 days"}, {"recent", "29 days"}} {
		app, _ := testutil.CreateApp(t, a.name, testutil.AppOptions{})
		g := testutil.Group(t, a.name+"-users", "")
		if err := db.BindGroup(t.Context(), g, app.ID); err != nil {
			t.Fatal(err)
		}
		if err := db.RemoveApp(t.Context(), app.ID); err != nil {
			t.Fatal(err)
		}
		testutil.Exec(t, `UPDATE user_group SET bound_app_deleted_at = now() - $2::interval WHERE id = $1`, g, a.ago)
	}
	testutil.Group(t, "plain", "")
	removed, err := db.RemoveOrphanedSingleAppGroups(t.Context())
	if err != nil || len(removed) != 1 || removed[0].Key != "old-users" {
		t.Fatalf("removed %v (%v), want only old-users", removed, err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM user_group WHERE key IN ('recent-users', 'plain')`); n != 2 {
		t.Error("a group within retention or a plain group was removed")
	}
}

// Passing a second factor adds to the session's amr but is neither a sign-in nor confirming it's you:
// auth_time and confirmed_at stay, so it cannot open the window for protected changes.
//
// Covers: U16
func TestStepUpMovesNoTimes(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "quinn")
	sess, err := db.CreateSession(t.Context(), acct.ID, auth.HashToken("s"), "", "ua", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	testutil.Exec(t, `UPDATE session SET auth_time = now() - interval '1 hour', confirmed_at = now() - interval '1 hour' WHERE id = $1`, sess.ID)
	if err := db.StepUpSession(t.Context(), sess.ID, "otp"); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetLiveSession(t.Context(), sess.ID, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(got.AuthTime) < 50*time.Minute || time.Since(got.ConfirmedAt) < 50*time.Minute || !slices.Contains(got.AMR, "otp") {
		t.Errorf("after a step-up: auth_time %v, confirmed_at %v, amr %v", got.AuthTime, got.ConfirmedAt, got.AMR)
	}
}

// testRefreshKeys seal rotating sign-ins' keys with the test keyring, as the token endpoint does.
var testRefreshKeys = db.RefreshKeys{Seal: auth.Encrypt, Open: auth.Decrypt}

// A rotating sign-in is one row: each refresh moves it on in place and stores no token. The current token
// rotates; the one before gives back the same next token within the grace period; any genuine older token
// (or the one before, after grace) ends the sign-in, however late it comes back; a made-up token, another
// app's attempt or a token of an ended sign-in is merely refused. Any genuine token revokes the sign-in.
//
// Covers: M3
func TestRotatingRefreshTokensAreOneRowPerSignIn(t *testing.T) {
	testutil.Reset(t)
	previous := auth.CurrentKeyring()
	ring, err := auth.ParseKeyring("k1:" + base64.StdEncoding.EncodeToString(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	auth.SetKeyring(ring)
	t.Cleanup(func() { auth.SetKeyring(previous) })
	acct := testutil.CreateAccount(t, "rio")
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true})
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{Public: true})
	sess, _ := testutil.Session(t, acct.ID)
	const grace = time.Minute
	rotate := func(token, appID string) (db.Rotation, error) {
		return db.RotateRefreshToken(t.Context(), token, appID, grace, testRefreshKeys)
	}
	t0, err := db.NewRotatingRefresh(t.Context(), "", app.ID, acct.ID, sess.ID, []string{"openid"}, testRefreshKeys)
	if err != nil || !strings.HasPrefix(t0, "rt1.") {
		t.Fatalf("first token %q: %v", t0, err)
	}
	rows := func() int {
		return testutil.Count(t, `SELECT count(*) FROM refresh_token WHERE account_id = $1`, acct.ID)
	}

	r1, err := rotate(t0, app.ID)
	if err != nil || r1.Repeat || r1.Plain == t0 || r1.Token.SessionID != sess.ID {
		t.Fatalf("first rotation: %+v %v", r1, err)
	}
	again, err := rotate(t0, app.ID) // a retry within grace
	if err != nil || !again.Repeat || again.Plain != r1.Plain {
		t.Fatalf("a retry within grace: %+v %v", again, err)
	}
	r2, err := rotate(r1.Plain, app.ID)
	if err != nil || r2.Plain == r1.Plain {
		t.Fatalf("second rotation: %+v %v", r2, err)
	}
	if n := rows(); n != 1 {
		t.Errorf("%d rows after two rotations, want 1", n)
	}

	// Refused without ending anything: another app, a made-up MAC, a token from the future, garbage.
	parts := strings.Split(r2.Plain, ".")
	forged := strings.Join([]string{parts[0], parts[1], "0", strings.Repeat("A", 43)}, ".")
	future := strings.Join([]string{parts[0], parts[1], "9", parts[3]}, ".")
	for name, tok := range map[string]string{"forged": forged, "future": future, "garbage": "rt1.x.1.y", "stable-looking": "abc"} {
		if _, err := rotate(tok, app.ID); !errors.Is(err, db.ErrInvalidGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := rotate(r2.Plain, other.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("another app's attempt: %v", err)
	}
	if _, err := rotate(r2.Plain, app.ID); err != nil {
		t.Fatalf("the current token stopped working after refused attempts: %v", err)
	}

	// The first token, weeks later: someone else had a copy. The sign-in ends.
	testutil.Exec(t, `UPDATE refresh_token SET rotated_at = now() - interval '20 days'`)
	if rot, err := rotate(t0, app.ID); !errors.Is(err, db.ErrRefreshTokenReused) || rot.Token.AccountID != acct.ID {
		t.Fatalf("a late copy: %+v %v", rot, err)
	}
	if _, err := rotate(r2.Plain, app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("the sign-in still works after a reuse: %v", err)
	}

	// Revoking: another app cannot, a made-up token cannot, any genuine token can.
	t1, _ := db.NewRotatingRefresh(t.Context(), "", app.ID, acct.ID, sess.ID, []string{"openid"}, testRefreshKeys)
	n1, _ := rotate(t1, app.ID)
	if ok, err := db.RevokeRefreshToken(t.Context(), t1, auth.HashToken(t1), other.ID, testRefreshKeys); ok || err != nil {
		t.Errorf("revoked by another app: %v %v", ok, err)
	}
	p := strings.Split(t1, ".")
	if ok, err := db.RevokeRefreshToken(t.Context(), p[0]+"."+p[1]+".0."+strings.Repeat("B", 43), "", app.ID, testRefreshKeys); ok || err != nil {
		t.Errorf("revoked with a made-up token: %v %v", ok, err)
	}
	if ok, err := db.RevokeRefreshToken(t.Context(), t1, auth.HashToken(t1), app.ID, testRefreshKeys); !ok || err != nil {
		t.Fatalf("revoking with an old genuine token: %v %v", ok, err)
	}
	if _, err := rotate(n1.Plain, app.ID); !errors.Is(err, db.ErrInvalidGrant) {
		t.Errorf("a revoked sign-in still rotates: %v", err)
	}
}

// A sign-up that was never confirmed is removed with what the audit log says about it (its username and
// address), as erasure does: it never became an account.
//
// Covers: V3
func TestPurgedSignUpsLeaveNoPersonalDataInTheAuditLog(t *testing.T) {
	testutil.Reset(t)
	gone := testutil.CreateAccount(t, "pending-pat")
	kept := testutil.CreateAccount(t, "active-al")
	testutil.Exec(t, `UPDATE account SET status = 'pending', last_login_at = NULL, created_at = now() - interval '30 days' WHERE id = $1`, gone.ID)
	db.Audit(t.Context(), "account.created", gone.ID, "", "203.0.113.7", map[string]any{"username": "pending-pat"})
	db.Audit(t.Context(), "account.created", kept.ID, "", "203.0.113.8", map[string]any{"username": "active-al"})
	db.Cleanup(t.Context())
	if testutil.Count(t, `SELECT count(*) FROM account WHERE id = $1`, gone.ID) != 0 {
		t.Fatal("the unconfirmed sign-up was not removed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE metadata->>'username' = 'pending-pat' OR ip_address IS NOT NULL AND actor_account_id IS NULL AND metadata ? 'username'`); n != 0 {
		t.Errorf("audit entries still name the purged sign-up: %d", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE metadata->>'username' = 'active-al' AND ip_address IS NOT NULL`); n != 1 {
		t.Errorf("another account's entry was scrubbed: %d", n)
	}
}

// A notification waiting for someone's daily summary that names another person (a request for access) goes when
// that person's account is deleted, so the summary never mails the name of someone who left.
//
// Covers: A7
func TestDeletingAnAccountDropsNotificationsThatNameIt(t *testing.T) {
	testutil.Reset(t)
	owner := testutil.CreateAccount(t, "owner")
	requester := testutil.CreateAccount(t, "requester")
	if err := db.QueueNotification(t.Context(), owner.ID, requester.ID, "access_request", "requester asks for access to Wiki", "https://x.test/"); err != nil {
		t.Fatal(err)
	}
	if err := db.QueueNotification(t.Context(), owner.ID, "", "new_sign_in", "New sign-in", "https://x.test/"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.SoftDeleteAccount(t.Context(), requester.ID, ""); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM notification_pending WHERE title LIKE 'requester%'`); n != 0 {
		t.Error("a waiting notification still names the deleted account")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM notification_pending WHERE account_id = $1`, owner.ID); n != 1 {
		t.Errorf("the owner's other notification: %d, want 1", n)
	}
}

// A session, with its address and browser, is kept 30 days after it ended, whichever way it ended: at its
// absolute end, signed out, or idle (DATA-PROTECTION.md).
//
// Covers: A7
func TestEndedSessionsAreRemovedThirtyDaysLater(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "sam")
	signedOut, _ := testutil.Session(t, acct.ID)
	idle, _ := testutil.Session(t, acct.ID)
	live, _ := testutil.Session(t, acct.ID)
	recent, _ := testutil.Session(t, acct.ID)
	testutil.Exec(t, `UPDATE session SET revoked_at = now() - interval '31 days', expires_at = now() + interval '1 day' WHERE id = $1`, signedOut.ID)
	testutil.Exec(t, `UPDATE session SET last_seen_at = now() - interval '45 days', expires_at = now() + interval '1 day' WHERE id = $1`, idle.ID)
	testutil.Exec(t, `UPDATE session SET revoked_at = now() - interval '29 days' WHERE id = $1`, recent.ID)
	db.Cleanup(t.Context())
	for name, c := range map[string]struct {
		id   string
		kept bool
	}{"signed out 31 days ago": {signedOut.ID, false}, "idle for 45 days": {idle.ID, false},
		"in use": {live.ID, true}, "signed out 29 days ago": {recent.ID, true}} {
		if got := testutil.Count(t, `SELECT count(*) FROM session WHERE id = $1`, c.id) == 1; got != c.kept {
			t.Errorf("%s: kept = %v, want %v", name, got, c.kept)
		}
	}
}
