package store

import "context"

import "time"

// Sliding-window rate limiting in Postgres (UNLOGGED table, see migrations/00001_init.sql). Accurate across
// all replicas, no extra infrastructure. Intended for low-volume, expensive endpoints (login, sign-up), not
// per-request limits.
//
// Events are counted in fixed windows, but a limit reads the current window plus the previous one weighted by
// how much of it still lies within the last window length: with a 15-minute window, 5 minutes into the
// current one, two thirds of the previous one count. So a burst at the end of one window and another at the
// start of the next are counted together, not as two fresh windows, at the cost of reading one more row.
// The previous window's share is rounded up, so the estimate errs towards the limit.

// windowStartSQL is the start of the current window; $2 is the window in seconds.
const windowStartSQL = `to_timestamp(floor(extract(epoch FROM now()) / $2) * $2)`

// prevShareSQL is how much of the previous window still counts: 1 at the start of the current one, 0 at its end.
const prevShareSQL = `(1 - (extract(epoch FROM now()) - floor(extract(epoch FROM now()) / $2) * $2) / $2)`

// prevSQL is the weighted count of the previous window for the key in expr.
func prevSQL(expr string) string {
	return `COALESCE((SELECT ceil(p.hits * ` + prevShareSQL + `)::int FROM rate_limit p
		WHERE p.key = ` + expr + ` AND p.window_start = ` + windowStartSQL + ` - make_interval(secs => $2)), 0)`
}

// currentAndPreviousSQL matches the current and the previous window, for forgetting both.
const currentAndPreviousSQL = `window_start >= ` + windowStartSQL + ` - make_interval(secs => $2)`

// RateLimitHit counts one event for key and returns the number of events within the last window.
func RateLimitHit(ctx context.Context, key string, window time.Duration) (int, error) {
	var hits int
	err := pool(ctx).QueryRow(
		`WITH cur AS (
		    INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		    RETURNING hits)
		 SELECT cur.hits + `+prevSQL("$1")+` FROM cur`, key, window.Seconds()).Scan(&hits)
	return hits, err
}

// RateLimitFirst counts one event for key and says whether it is the first in the current fixed window:
// for doing something at most once per window (an audit entry), not for limits.
func RateLimitFirst(ctx context.Context, key string, window time.Duration) (bool, error) {
	var hits int
	err := pool(ctx).QueryRow(
		`INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		 ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		 RETURNING hits`, key, window.Seconds()).Scan(&hits)
	return hits == 1, err
}

// RateLimitCount returns the events counted within the last window without adding one.
func RateLimitCount(ctx context.Context, key string, window time.Duration) (int, error) {
	var hits int
	err := pool(ctx).QueryRow(
		`SELECT COALESCE((SELECT hits FROM rate_limit WHERE key = $1 AND window_start = `+windowStartSQL+`), 0) + `+prevSQL("$1"),
		key, window.Seconds()).Scan(&hits)
	return hits, err
}

// RateLimitReset forgets key's events within the last window (e.g. after a successful login).
func RateLimitReset(ctx context.Context, key string, window time.Duration) error {
	_, err := pool(ctx).Exec(
		`DELETE FROM rate_limit WHERE key = $1 AND `+currentAndPreviousSQL, key, window.Seconds())
	return err
}

// RateLimitRefund takes back one event counted in the current window, for an attempt that was counted
// before it was checked and turned out fine. more are further keys to refund the same way.
func RateLimitRefund(ctx context.Context, key string, window time.Duration, more ...string) error {
	_, err := pool(ctx).Exec(
		`UPDATE rate_limit SET hits = greatest(hits - 1, 0) WHERE key = ANY($1) AND window_start = `+windowStartSQL,
		strArray(append([]string{key}, more...)), window.Seconds())
	return err
}

// LoginCounts are the counters a password sign-in reads before checking the password, each within the
// last window.
type LoginCounts struct {
	IP           int // attempts from the address, this one included
	User         int // attempts for the typed name from the address, this one included (0 if not counted)
	Successes    int // right passwords for the account
	AccountFails int // failures against the account from every address
}

// CountLoginAttempt counts a password sign-in before it is checked, in one statement: one more attempt
// for ipKey, then, only while the address is within perIP, one more for userKey; and reads successKey and
// accountKey. The four keys must differ.
func CountLoginAttempt(ctx context.Context, ipKey, userKey, successKey, accountKey string, perIP int, window time.Duration) (LoginCounts, error) {
	var c LoginCounts
	err := pool(ctx).QueryRow(`WITH ip AS (
		    INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		    RETURNING hits + `+prevSQL("$1")+` AS hits),
		usr AS (
		    INSERT INTO rate_limit (key, window_start, hits) SELECT $3, `+windowStartSQL+`, 1 FROM ip WHERE hits <= $6
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1
		    RETURNING hits + `+prevSQL("$3")+` AS hits)
		SELECT ip.hits, COALESCE((SELECT hits FROM usr), 0),
		       COALESCE((SELECT hits FROM rate_limit r WHERE r.key = $4 AND r.window_start = `+windowStartSQL+`), 0) + `+prevSQL("$4")+`,
		       COALESCE((SELECT hits FROM rate_limit r WHERE r.key = $5 AND r.window_start = `+windowStartSQL+`), 0) + `+prevSQL("$5")+`
		FROM ip`, ipKey, window.Seconds(), userKey, successKey, accountKey, perIP).
		Scan(&c.IP, &c.User, &c.Successes, &c.AccountFails)
	return c, err
}

// LoginSucceeded records a right password in one statement: one more success for successKey, the
// failures under userKey and accountKey forgotten (the previous window's too), and the attempt counted under
// ipKey given back. The four keys must differ.
func LoginSucceeded(ctx context.Context, ipKey, userKey, successKey, accountKey string, window time.Duration) error {
	_, err := pool(ctx).Exec(`WITH ok AS (
		    INSERT INTO rate_limit (key, window_start, hits) VALUES ($1, `+windowStartSQL+`, 1)
		    ON CONFLICT (key, window_start) DO UPDATE SET hits = rate_limit.hits + 1),
		forget AS (
		    DELETE FROM rate_limit WHERE key IN ($3, $4) AND `+currentAndPreviousSQL+`)
		UPDATE rate_limit SET hits = greatest(hits - 1, 0) WHERE key = $5 AND window_start = `+windowStartSQL,
		successKey, window.Seconds(), userKey, accountKey, ipKey)
	return err
}
