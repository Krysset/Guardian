package store

import (
	"database/sql"
	"errors"
	"time"
)

var ErrInvalidGrant = errors.New("invalid grant")

// ---- Authorization codes ----------------------------------------------------

func SaveAuthCode(codeHash string, c AuthCode, ttl time.Duration) error {
	_, err := GetDatabaseConnection().Exec(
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
func ConsumeAuthCode(codeHash, appID string) (AuthCode, error) {
	if !IsUUID(appID) {
		return AuthCode{}, ErrInvalidGrant
	}
	var c AuthCode
	err := GetDatabaseConnection().QueryRow(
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
	err = GetDatabaseConnection().QueryRow(
		`WITH used AS (SELECT app_id, account_id, refresh_family FROM authorization_code
		               WHERE code_hash = $1 AND app_id = $2 AND used_at IS NOT NULL),
		      revoked AS (UPDATE refresh_token SET revoked_at = now(), successor_sealed = NULL
		                  WHERE family_id = (SELECT refresh_family FROM used) AND revoked_at IS NULL)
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

// SaveRefreshToken stores the refresh token of a new sign-in, in familyID: the family the authorization
// code was given when it was redeemed, so the token can be found again if the code comes back ("" for a
// family of its own).
func SaveRefreshToken(tokenHash, familyID, appID, accountID, sessionID string, scopes []string) error {
	_, err := GetDatabaseConnection().Exec(
		`INSERT INTO refresh_token (token_hash, family_id, app_id, account_id, session_id, scopes)
		 VALUES ($1, COALESCE(NULLIF($2, '')::uuid, gen_random_uuid()), $3, $4, $5, $6)`,
		tokenHash, familyID, appID, accountID, sessionID, strArray(scopes))
	return err
}

// GetRefreshToken returns the app's refresh token with this hash if it has not been revoked. Whether its
// session is still live is for the caller to check (GetLiveSession).
func GetRefreshToken(tokenHash, appID string) (RefreshToken, error) {
	var rt RefreshToken
	err := GetDatabaseConnection().QueryRow(
		`SELECT id, app_id, account_id, session_id, scopes FROM refresh_token
		 WHERE token_hash = $1 AND app_id = $2 AND revoked_at IS NULL`, tokenHash, appID).
		Scan(&rt.ID, &rt.AppID, &rt.AccountID, &rt.SessionID, scanArray(&rt.Scopes))
	if errors.Is(err, sql.ErrNoRows) {
		return RefreshToken{}, ErrInvalidGrant
	}
	return rt, err
}

// ErrRefreshTokenReused: a rotating refresh token was used again after its grace period, so its family
// was revoked.
var ErrRefreshTokenReused = errors.New("refresh token reused")

// Rotation is what RotateRefreshToken did.
type Rotation struct {
	Token RefreshToken // the token the app holds now (its account, session and scopes)
	// Plain is the refresh token to give the app: the new one, or within the grace period the one an
	// earlier use of the same old token was already given.
	Plain string
	// Repeat is true when Plain was given before (a retry within the grace period).
	Repeat bool
}

// RotateRefreshToken replaces a rotating refresh token (apps without a secret) with newPlain, in one
// transaction, and returns the token to give the app.
//   - A live token is replaced: newPlain joins its family, and the old one remembers newPlain, sealed, so a
//     retry within grace gets the same one.
//   - A token replaced less than grace ago gives back that same successor (if its family is still alive).
//   - An unknown or revoked token is ErrInvalidGrant (a family that ended, or a session that did).
//   - A token replaced longer ago revokes its whole family and returns ErrRefreshTokenReused.
//
// seal and open encrypt the successor (the keyring); a successor that cannot be opened is ErrInvalidGrant.
func RotateRefreshToken(oldHash, appID, newPlain, newHash string, grace time.Duration,
	seal func(string) (string, error), open func(string) (string, error)) (Rotation, error) {
	tx, err := GetDatabaseConnection().Begin()
	if err != nil {
		return Rotation{}, err
	}
	defer tx.Rollback()

	var rt RefreshToken
	var family string
	var replaced, revoked sql.NullTime
	var successor sql.NullString
	var withinGrace bool // by the database's clock, like replaced_at
	err = tx.QueryRow(
		`SELECT id, app_id, account_id, session_id, scopes, family_id, replaced_at, revoked_at, successor_sealed,
		        COALESCE(replaced_at >= now() - make_interval(secs => $3), FALSE)
		 FROM refresh_token WHERE token_hash = $1 AND app_id = $2 FOR UPDATE`, oldHash, appID, grace.Seconds()).
		Scan(&rt.ID, &rt.AppID, &rt.AccountID, &rt.SessionID, scanArray(&rt.Scopes), &family, &replaced, &revoked, &successor, &withinGrace)
	if errors.Is(err, sql.ErrNoRows) {
		return Rotation{}, ErrInvalidGrant
	}
	if err != nil {
		return Rotation{}, err
	}

	switch {
	case withinGrace && successor.Valid:
		// A retry: give back the same successor, while its family lives.
		plain, err := open(successor.String)
		if err != nil {
			return Rotation{}, ErrInvalidGrant
		}
		var alive bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM refresh_token WHERE family_id = $1 AND revoked_at IS NULL)`,
			family).Scan(&alive); err != nil {
			return Rotation{}, err
		}
		if !alive {
			return Rotation{}, ErrInvalidGrant
		}
		return Rotation{Token: rt, Plain: plain, Repeat: true}, nil

	case revoked.Valid:
		return Rotation{}, ErrInvalidGrant

	case replaced.Valid:
		// Used again after its grace period: two parties hold this sign-in's tokens. End all of them.
		if _, err := tx.Exec(`UPDATE refresh_token SET revoked_at = now(), successor_sealed = NULL
			WHERE family_id = $1 AND revoked_at IS NULL`, family); err != nil {
			return Rotation{}, err
		}
		if err := tx.Commit(); err != nil {
			return Rotation{}, err
		}
		return Rotation{Token: rt}, ErrRefreshTokenReused

	}

	sealed, err := seal(newPlain)
	if err != nil {
		return Rotation{}, err
	}
	if _, err := tx.Exec(`UPDATE refresh_token SET replaced_at = now(), successor_sealed = $2 WHERE id = $1`, rt.ID, sealed); err != nil {
		return Rotation{}, err
	}
	if _, err := tx.Exec(
		`INSERT INTO refresh_token (token_hash, family_id, app_id, account_id, session_id, scopes)
		 VALUES ($1, $2, $3, $4, $5, $6)`, newHash, family, rt.AppID, rt.AccountID, rt.SessionID, strArray(rt.Scopes)); err != nil {
		return Rotation{}, err
	}
	// Successors only matter within the grace period; clear the ones past it now rather than at the hourly
	// clean-up.
	if _, err := tx.Exec(`UPDATE refresh_token SET successor_sealed = NULL
		WHERE successor_sealed IS NOT NULL AND replaced_at < now() - make_interval(secs => $1)`, grace.Seconds()); err != nil {
		return Rotation{}, err
	}
	if err := tx.Commit(); err != nil {
		return Rotation{}, err
	}
	return Rotation{Token: rt, Plain: newPlain}, nil
}

// RevokeRefreshToken ends one refresh token of the app (RFC 7009). It reports whether a token was revoked.
func RevokeRefreshToken(tokenHash, appID string) (bool, error) {
	// A rotating token ends its whole family (the sign-in), whichever of its tokens was sent.
	res, err := GetDatabaseConnection().Exec(
		`UPDATE refresh_token SET revoked_at = now(), successor_sealed = NULL
		 WHERE family_id = (SELECT family_id FROM refresh_token WHERE token_hash = $1 AND app_id = $2)
		   AND revoked_at IS NULL`,
		tokenHash, appID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
