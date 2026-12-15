package store

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

var ErrInvalidGrant = errors.New("invalid grant")

// ---- Authorization codes ----------------------------------------------------

func SaveAuthCode(ctx context.Context, codeHash string, c AuthCode, ttl time.Duration) error {
	_, err := pool(ctx).Exec(
		`INSERT INTO authorization_code
		   (code_hash, app_id, account_id, session_id, redirect_uri, scopes, nonce, code_challenge, code_challenge_method, auth_time, expires_at)
		 VALUES ($1, $2, $3, NULLIF($4, '')::uuid, $5, $6, NULLIF($7, ''), NULLIF($8, ''),
		         CASE WHEN $8 = '' THEN NULL ELSE 'S256' END, $9, $10)`,
		codeHash, c.AppID, c.AccountID, c.SessionID, c.RedirectURI, strArray(c.Scopes), c.Nonce, c.CodeChallenge,
		c.AuthTime, time.Now().Add(ttl))
	return err
}

// ErrCodeReused: an authorization code came back after it was redeemed. The refresh tokens it gave were
// revoked (RFC 6749 4.1.2): someone else had the code.
var ErrCodeReused = errors.New("authorization code reused")

// ConsumeAuthCode atomically marks the app's code used and returns it, with the refresh family its refresh
// tokens are to join. A code can only ever be redeemed once, and only by the app it was issued to: another
// app's attempt is ErrInvalidGrant and leaves the code alone, so it can neither burn the code nor end the
// sign-in it gave. A code the app already redeemed revokes the refresh tokens it gave and returns
// ErrCodeReused, with the code's account.
func ConsumeAuthCode(ctx context.Context, codeHash, appID string) (AuthCode, error) {
	if !IsUUID(appID) {
		return AuthCode{}, ErrInvalidGrant
	}
	var c AuthCode
	err := pool(ctx).QueryRow(
		`UPDATE authorization_code SET used_at = now(), refresh_family = gen_random_uuid()
		 WHERE code_hash = $1 AND app_id = $2 AND used_at IS NULL AND expires_at > now()
		 RETURNING app_id, account_id, COALESCE(session_id::text, ''), redirect_uri, scopes,
		           COALESCE(nonce, ''), COALESCE(code_challenge, ''), auth_time, refresh_family`, codeHash, appID).
		Scan(&c.AppID, &c.AccountID, &c.SessionID, &c.RedirectURI, scanArray(&c.Scopes), &c.Nonce, &c.CodeChallenge,
			&c.AuthTime, &c.RefreshFamily)
	if !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	// Not redeemable. If it was redeemed before, end what it gave.
	// The code is marked reused as well: the first redemption may not have saved its refresh token yet
	// (it signs two tokens first), and saving it then must not make a live token (bornRevoked).
	err = pool(ctx).QueryRow(
		`WITH used AS (UPDATE authorization_code SET reused_at = COALESCE(reused_at, now())
		               WHERE code_hash = $1 AND app_id = $2 AND used_at IS NOT NULL
		               RETURNING app_id, account_id, refresh_family),
		      revoked AS (UPDATE refresh_token SET revoked_at = now()
		                  WHERE id = (SELECT refresh_family FROM used) AND revoked_at IS NULL)
		 SELECT app_id, account_id FROM used`, codeHash, appID).Scan(&c.AppID, &c.AccountID)
	if errors.Is(err, sql.ErrNoRows) {
		return AuthCode{}, ErrInvalidGrant
	}
	if err != nil {
		return AuthCode{}, err
	}
	return c, ErrCodeReused
}

// ---- Refresh tokens ---------------------------------------------------------
//
// An app with a secret gets one refresh token per sign-in and keeps using it until the session ends. It
// is not replaced at each refresh, so several replicas of an app, or a retry after a lost answer, can
// use it at the same time. What a refresh may return is decided at refresh time, from the session,
// the account, the app and the groups as they are then.
//
// An app without a secret gets rotating tokens: "rt1.<sign-in id>.<seq>.<MAC>", the MAC (HMAC-SHA256) of
// "<sign-in id>.<seq>" under the sign-in's own key. One row per sign-in holds the key (sealed with the
// keyring) and the current seq, so a refresh changes that row in place and stores no token; and every token
// the sign-in ever had can still be recognised, so an old copy that comes back ends the sign-in, while a
// made-up one is merely unknown.

// SaveRefreshToken stores the stable refresh token of a new sign-in, as the sign-in familyID: the id the
// authorization code was given when it was redeemed, so the token can be found again if the code comes back
// ("" for a new id).
func SaveRefreshToken(ctx context.Context, tokenHash, familyID, appID, accountID, sessionID string, scopes []string) error {
	_, err := pool(ctx).Exec(
		`WITH f AS (SELECT COALESCE(NULLIF($2, '')::uuid, gen_random_uuid()) AS id)
		 INSERT INTO refresh_token (token_hash, id, app_id, account_id, session_id, scopes, revoked_at)
		 SELECT $1, f.id, $3, $4, $5, $6, `+bornRevoked+` FROM f`,
		tokenHash, familyID, appID, accountID, sessionID, strArray(scopes))
	return err
}

// bornRevoked is a new refresh token's revoked_at (f.id is its family): now, when the code that started
// the family came back before the token was saved (ConsumeAuthCode), so a race cannot leave it live.
const bornRevoked = `CASE WHEN EXISTS (SELECT 1 FROM authorization_code
	WHERE refresh_family = f.id AND reused_at IS NOT NULL) THEN now() END`

// RefreshKeys seal and open a rotating sign-in's key with the keyring, bound to its row (aad).
type RefreshKeys struct {
	Seal func(key []byte, aad string) (string, error)
	Open func(sealed, aad string) ([]byte, error)
}

// refreshKeyAAD binds a sign-in's sealed key to its row, as keyring values are.
func refreshKeyAAD(id string) string { return "refresh_token.key_sealed:" + id }

// rotatingToken is token number seq of the sign-in id, under its key.
func rotatingToken(id string, seq int, key []byte) string {
	return "rt1." + id + "." + strconv.Itoa(seq) + "." + base64.RawURLEncoding.EncodeToString(rotatingMAC(id, seq, key))
}

func rotatingMAC(id string, seq int, key []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + strconv.Itoa(seq)))
	return m.Sum(nil)
}

// parseRotatingToken splits a rotating token. ok is false for anything else (a stable token, or garbage).
func parseRotatingToken(token string) (id string, seq int, mac []byte, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != "rt1" || !IsUUID(parts[1]) {
		return "", 0, nil, false
	}
	seq, err := strconv.Atoi(parts[2])
	if err != nil || seq < 0 || strconv.Itoa(seq) != parts[2] {
		return "", 0, nil, false
	}
	mac, err = base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(mac) != sha256.Size {
		return "", 0, nil, false
	}
	return strings.ToLower(parts[1]), seq, mac, true
}

// NewRotatingRefresh starts the rotating refresh tokens of a new sign-in, as familyID ("" for a new id), and
// returns its first token.
func NewRotatingRefresh(ctx context.Context, familyID, appID, accountID, sessionID string, scopes []string, keys RefreshKeys) (string, error) {
	if familyID == "" {
		var err error
		if familyID, err = newUUID(); err != nil {
			return "", err
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	sealed, err := keys.Seal(key, refreshKeyAAD(familyID))
	if err != nil {
		return "", err
	}
	if _, err := pool(ctx).Exec(
		`WITH f AS (SELECT $1::uuid AS id)
		 INSERT INTO refresh_token (id, key_sealed, app_id, account_id, session_id, scopes, revoked_at)
		 SELECT f.id, $2, $3, $4, $5, $6, `+bornRevoked+` FROM f`,
		familyID, sealed, appID, accountID, sessionID, strArray(scopes)); err != nil {
		return "", err
	}
	return rotatingToken(familyID, 0, key), nil
}

// GetRefreshToken returns the app's stable refresh token with this hash if it has not been revoked. Whether
// its session is still live is for the caller to check.
func GetRefreshToken(ctx context.Context, tokenHash, appID string) (RefreshToken, error) {
	var rt RefreshToken
	err := pool(ctx).QueryRow(
		`SELECT id, app_id, account_id, session_id, scopes FROM refresh_token
		 WHERE token_hash = $1 AND app_id = $2 AND revoked_at IS NULL`, tokenHash, appID).
		Scan(&rt.ID, &rt.AppID, &rt.AccountID, &rt.SessionID, scanArray(&rt.Scopes))
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, ErrInvalidGrant
	}
	return rt, err
}

// ErrRefreshTokenReused: a rotating refresh token was used again after it was replaced (and past the grace
// period), so its sign-in's refresh tokens were revoked.
var ErrRefreshTokenReused = errors.New("refresh token reused")

// Rotation is what RotateRefreshToken did.
type Rotation struct {
	Token RefreshToken // the sign-in (its account, session and scopes)
	// Plain is the refresh token to give the app: the next one, or within the grace period the one an earlier
	// use of the same old token was already given.
	Plain string
	// Repeat is true when Plain was given before (a retry within the grace period).
	Repeat bool
}

// RotateRefreshToken replaces a rotating refresh token (apps without a secret) with the next one of its
// sign-in, in one transaction, and returns the token to give the app.
//   - The current token is replaced by the next.
//   - The one before, within grace of being replaced, gives back the current one again (a retry).
//   - Any other genuine token of the sign-in (older, or the one before after grace) revokes the sign-in's
//     refresh tokens and returns ErrRefreshTokenReused: two parties hold them.
//   - Anything else (made up, another app's, a revoked sign-in) is ErrInvalidGrant.
func RotateRefreshToken(ctx context.Context, token, appID string, grace time.Duration, keys RefreshKeys) (Rotation, error) {
	id, seq, mac, ok := parseRotatingToken(token)
	if !ok || !IsUUID(appID) {
		return Rotation{}, ErrInvalidGrant
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback()

	var rt RefreshToken
	var sealed sql.NullString
	var current int
	var revoked bool
	var withinGrace bool // by the database's clock, like rotated_at
	err = tx.QueryRow(
		`SELECT id, app_id, account_id, session_id, scopes, key_sealed, seq, revoked_at IS NOT NULL,
		        COALESCE(rotated_at >= now() - make_interval(secs => $3), FALSE)
		 FROM refresh_token WHERE id = $1 AND app_id = $2 FOR UPDATE`, id, appID, grace.Seconds()).
		Scan(&rt.ID, &rt.AppID, &rt.AccountID, &rt.SessionID, scanArray(&rt.Scopes), &sealed, &current, &revoked, &withinGrace)
	if errors.Is(err, sql.ErrNoRows) {
		return Rotation{}, ErrInvalidGrant
	}
	if err != nil {
		return Rotation{}, err
	}
	if !sealed.Valid || seq > current {
		return Rotation{}, ErrInvalidGrant
	}
	key, err := keys.Open(sealed.String, refreshKeyAAD(id))
	if err != nil {
		return Rotation{}, err
	}
	if !hmac.Equal(mac, rotatingMAC(id, seq, key)) {
		return Rotation{}, ErrInvalidGrant
	}
	switch {
	case revoked:
		return Rotation{}, ErrInvalidGrant
	case seq == current-1 && withinGrace:
		return Rotation{Token: rt, Plain: rotatingToken(id, current, key), Repeat: true}, nil
	case seq < current:
		if _, err := tx.Exec(`UPDATE refresh_token SET revoked_at = now() WHERE id = $1`, id); err != nil {
			return Rotation{}, err
		}
		if err := tx.Commit(); err != nil {
			return Rotation{}, err
		}
		return Rotation{Token: rt}, ErrRefreshTokenReused
	}
	if _, err := tx.Exec(`UPDATE refresh_token SET seq = seq + 1, rotated_at = now() WHERE id = $1`, id); err != nil {
		return Rotation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Rotation{}, err
	}
	return Rotation{Token: rt, Plain: rotatingToken(id, current+1, key)}, nil
}

// RevokeRefreshToken ends the app's sign-in that a refresh token belongs to (RFC 7009): any genuine token of
// a rotating sign-in, or the stable token (tokenHash is its hash). It reports whether a sign-in was revoked.
func RevokeRefreshToken(ctx context.Context, token, tokenHash, appID string, keys RefreshKeys) (bool, error) {
	if !IsUUID(appID) {
		return false, nil
	}
	id, seq, mac, ok := parseRotatingToken(token)
	if !ok {
		res, err := pool(ctx).Exec(
			`UPDATE refresh_token SET revoked_at = now() WHERE token_hash = $1 AND app_id = $2 AND revoked_at IS NULL`,
			tokenHash, appID)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}
	var sealed sql.NullString
	var current int
	err := pool(ctx).QueryRow(
		`SELECT key_sealed, seq FROM refresh_token WHERE id = $1 AND app_id = $2 AND revoked_at IS NULL`, id, appID).
		Scan(&sealed, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil || !sealed.Valid || seq > current {
		return false, err
	}
	key, err := keys.Open(sealed.String, refreshKeyAAD(id))
	if err != nil {
		return false, err
	}
	if !hmac.Equal(mac, rotatingMAC(id, seq, key)) {
		return false, nil
	}
	res, err := pool(ctx).Exec(`UPDATE refresh_token SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// newUUID is a random (version 4) UUID.
func newUUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
