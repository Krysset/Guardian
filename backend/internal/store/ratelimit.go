package store

import "time"

// Fixed-window rate limiting in Postgres (UNLOGGED table, see migrations/00001_init.sql). Accurate across all replicas,
// no extra infrastructure. Intended for low-volume, expensive endpoints (login, sign-up), not per-request limits.

const windowStartSQL = `to_timestamp(floor(extract(epoch FROM now()) / $2) * $2)`

// RateLimitHit counts one event for key and returns the number of events in the current window.
func RateLimitHit(key string, window time.Duration) (int, error) {
	var hits int
	err := GetDatabaseConnection().QueryRow(
		`INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		 ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		 RETURNING hits`, key, window.Seconds()).Scan(&hits)
	return hits, err
}

// RateLimitCount returns the events counted so far in the current window without adding one.
func RateLimitCount(key string, window time.Duration) (int, error) {
	var hits int
	err := GetDatabaseConnection().QueryRow(
		`SELECT COALESCE(max(hits), 0) FROM rate_limit WHERE key = $1 AND window_start = `+windowStartSQL,
		key, window.Seconds()).Scan(&hits)
	return hits, err
}

// RateLimitReset forgets the current window for key (e.g. after a successful login).
func RateLimitReset(key string, window time.Duration) error {
	_, err := GetDatabaseConnection().Exec(
		`DELETE FROM rate_limit WHERE key = $1 AND window_start = `+windowStartSQL, key, window.Seconds())
	return err
}

// RateLimitRefund takes back one event counted in the current window, for an attempt that was counted
// before it was checked and turned out fine. more are further keys to refund the same way.
func RateLimitRefund(key string, window time.Duration, more ...string) error {
	_, err := GetDatabaseConnection().Exec(
		`UPDATE rate_limit SET hits = greatest(hits - 1, 0) WHERE key = ANY($1) AND window_start = `+windowStartSQL,
		strArray(append([]string{key}, more...)), window.Seconds())
	return err
}

// LoginCounts are the counters a password sign-in reads before checking the password.
type LoginCounts struct {
	IP           int // attempts from the address, this one included
	User         int // attempts for the typed name from the address, this one included (0 if not counted)
	Successes    int // right passwords for the account
	AccountFails int // failures against the account from every address
}

// CountLoginAttempt counts a password sign-in before it is checked, in one statement: one more attempt
// for ipKey, then, only while the address is within perIP, one more for userKey; and reads successKey and
// accountKey. The four keys must differ.
func CountLoginAttempt(ipKey, userKey, successKey, accountKey string, perIP int, window time.Duration) (LoginCounts, error) {
	var c LoginCounts
	err := GetDatabaseConnection().QueryRow(`WITH ip AS (
		    INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		    RETURNING hits, window_start),
		usr AS (
		    INSERT INTO rate_limit (key, window_start, hits) SELECT $3, window_start, 1 FROM ip WHERE hits <= $6
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		    RETURNING hits)
		SELECT ip.hits, COALESCE((SELECT hits FROM usr), 0),
		       COALESCE((SELECT hits FROM rate_limit r WHERE r.key = $4 AND r.window_start = ip.window_start), 0),
		       COALESCE((SELECT hits FROM rate_limit r WHERE r.key = $5 AND r.window_start = ip.window_start), 0)
		FROM ip`, ipKey, window.Seconds(), userKey, successKey, accountKey, perIP).
		Scan(&c.IP, &c.User, &c.Successes, &c.AccountFails)
	return c, err
}

// LoginSucceeded records a right password in one statement: one more success for successKey, the
// failures under userKey and accountKey forgotten, and the attempt counted under ipKey given back. The four
// keys must differ.
func LoginSucceeded(ipKey, userKey, successKey, accountKey string, window time.Duration) error {
	_, err := GetDatabaseConnection().Exec(`WITH ok AS (
		    INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1),
		forget AS (
		    DELETE FROM rate_limit WHERE key IN ($3, $4) AND window_start = `+windowStartSQL+`)
		UPDATE rate_limit SET hits = greatest(hits - 1, 0) WHERE key = $5 AND window_start = `+windowStartSQL,
		successKey, window.Seconds(), userKey, accountKey, ipKey)
	return err
}
