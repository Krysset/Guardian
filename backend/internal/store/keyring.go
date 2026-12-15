package store

import "context"

import "time"

// The values the encryption keyring protects. Each is stored as "v1:<key id>:...", with the table, column
// and row as associated data (auth.AAD). Re-encryption reads them all and rewrites those under an older key.

// EncryptedValue is one keyring value and where it is stored.
type EncryptedValue struct {
	Table, Column, Row string // Row is the signing key's kid, or the account id of an authenticator app
	Value              string
}

// encryptedValues is every keyring value in the database: table, column, row, value, and the id of the key
// it is encrypted with ("" for a value that is not a keyring value).
const encryptedValues = `SELECT t, c, r, v, CASE WHEN v LIKE 'v1:%' THEN split_part(v, ':', 2) ELSE '' END AS key_id FROM (
		SELECT 'signing_key' AS t, 'private_key_encrypted' AS c, kid AS r, private_key_encrypted AS v
		FROM signing_key WHERE private_key_encrypted IS NOT NULL
		UNION ALL
		SELECT 'account_mfa', 'secret', account_id::text, secret FROM account_mfa WHERE type = 'totp'
		UNION ALL
		SELECT 'refresh_token', 'key_sealed', id::text, key_sealed FROM refresh_token WHERE key_sealed IS NOT NULL) x`

// EncryptedValuesNotUnder returns the keyring values not encrypted with keyID: those re-encryption moves.
func EncryptedValuesNotUnder(ctx context.Context, keyID string) ([]EncryptedValue, error) {
	return queryEncryptedValues(ctx, `SELECT t, c, r, v FROM (`+encryptedValues+`) e WHERE key_id <> $1`, keyID)
}

// OneEncryptedValuePerKey returns one keyring value per key id, to check a keyring against.
func OneEncryptedValuePerKey(ctx context.Context) ([]EncryptedValue, error) {
	return queryEncryptedValues(ctx, `SELECT DISTINCT ON (key_id) t, c, r, v FROM (`+encryptedValues+`) e ORDER BY key_id`)
}

// ValuesPerKeyID counts the keyring values per key id, in the database: no value leaves it.
func ValuesPerKeyID(ctx context.Context) (map[string]int, error) {
	rows, err := pool(ctx).Query(`SELECT key_id, count(*) FROM (` + encryptedValues + `) e GROUP BY key_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

func queryEncryptedValues(ctx context.Context, q string, args ...any) ([]EncryptedValue, error) {
	rows, err := pool(ctx).Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EncryptedValue
	for rows.Next() {
		var v EncryptedValue
		if err := rows.Scan(&v.Table, &v.Column, &v.Row, &v.Value); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ReplaceEncryptedValue writes a re-encrypted value, only if the stored value is still the one that was
// read (another replica may have re-encrypted it, or the row changed).
func ReplaceEncryptedValue(ctx context.Context, v EncryptedValue, newValue string) (bool, error) {
	q := `UPDATE signing_key SET private_key_encrypted = $3 WHERE kid = $1 AND private_key_encrypted = $2`
	switch v.Table {
	case "account_mfa":
		q = `UPDATE account_mfa SET secret = $3 WHERE account_id = $1::uuid AND type = 'totp' AND secret = $2`
	case "refresh_token":
		q = `UPDATE refresh_token SET key_sealed = $3 WHERE id = $1::uuid AND key_sealed = $2`
	}
	res, err := pool(ctx).Exec(q, v.Row, v.Value, newValue)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// TOTPAccounts returns the accounts with an authenticator app, with their email address if they have one.
func TOTPAccounts(ctx context.Context) ([]Account, error) {
	rows, err := pool(ctx).Query(`SELECT ` + accountColumns + ` FROM account
		WHERE id IN (SELECT account_id FROM account_mfa WHERE type = 'totp') ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RemoveAllTOTP removes every authenticator app (`guardian mfa reset-totp --all`, after a keyring key leaked:
// the apps' secrets are encrypted with it). Security keys hold nothing secret and stay, and so do the recovery
// codes of accounts that keep a key; the codes of accounts left without a second factor go. It returns how
// many apps were removed.
func RemoveAllTOTP(ctx context.Context) (int, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM account_mfa WHERE type = 'totp'`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	// Accounts left without a second factor lose their recovery codes and their open reset links (a link
	// alone would take the account).
	if _, err := tx.Exec(`UPDATE account_token t SET used_at = now()
		WHERE t.purpose = 'password_reset' AND t.used_at IS NULL AND NOT EXISTS (
			SELECT 1 FROM account_mfa k WHERE k.account_id = t.account_id AND k.type = 'webauthn')`); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM account_mfa c WHERE c.type = 'recovery_code' AND NOT EXISTS (
		SELECT 1 FROM account_mfa k WHERE k.account_id = c.account_id AND k.type = 'webauthn')`); err != nil {
		return 0, err
	}
	return int(n), tx.Commit()
}

// replicaStaleAfter is how long a replica that stopped reporting still counts for ReportPrimaryKey.
const replicaStaleAfter = 3 * time.Minute

// ReportPrimaryKey records that replica encrypts with keyID, and reports whether every replica seen within
// replicaStaleAfter encrypts with that same key, so values may be moved to it.
func ReportPrimaryKey(ctx context.Context, replica, keyID string) (agreed bool, err error) {
	if _, err := pool(ctx).Exec(`INSERT INTO keyring_replica (replica, primary_key, seen_at) VALUES ($1, $2, now())
		ON CONFLICT (replica) DO UPDATE SET primary_key = EXCLUDED.primary_key, seen_at = now()`, replica, keyID); err != nil {
		return false, err
	}
	err = pool(ctx).QueryRow(`SELECT NOT EXISTS (SELECT 1 FROM keyring_replica
		WHERE primary_key <> $1 AND seen_at > now() - make_interval(secs => $2))`, keyID, replicaStaleAfter.Seconds()).Scan(&agreed)
	return agreed, err
}

// ReplicaPrimaryKeys returns the keyring key each replica seen within replicaStaleAfter encrypts with.
func ReplicaPrimaryKeys(ctx context.Context) (map[string]string, error) {
	rows, err := pool(ctx).Query(`SELECT replica, primary_key FROM keyring_replica
		WHERE seen_at > now() - make_interval(secs => $1) ORDER BY replica`, replicaStaleAfter.Seconds())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var r, k string
		if err := rows.Scan(&r, &k); err != nil {
			return nil, err
		}
		out[r] = k
	}
	return out, rows.Err()
}
