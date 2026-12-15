package store

import (
	"context"
	"database/sql"
	"errors"
)

// Passkey-only accounts (U22): an account may remove its password and sign in with passkeys alone. It
// keeps at least one security key or passkey while it has no password, an administrator cannot reset its
// two-factor (that would lock it out; a temporary password comes first), and a reset link adds a passkey
// instead of a password unless the person chooses one.

var (
	// ErrNoPasskey: the account has no security key or passkey, so it cannot give up its password.
	ErrNoPasskey = errors.New("the account has no passkey")
	// ErrNoPassword: the account has no password already.
	ErrNoPassword = errors.New("the account has no password")
	// ErrLastPasskey: the key is the last one of an account without a password.
	ErrLastPasskey = errors.New("the last passkey of an account without a password")
	// errPasswordless: the account signs in with passkeys only, so its keys cannot all be removed.
	errPasswordless = errors.New("the account signs in with passkeys only")
)

// RemovePassword removes the account's password. The caller has checked that one of its passkeys signs in
// on its own.
func RemovePassword(ctx context.Context, accountID string) error {
	if !IsUUID(accountID) {
		return sql.ErrNoRows
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// The account row is locked, so a key removed at the same time (RemoveFactor locks it too) cannot leave it
	// with neither.
	var hasPassword, hasKey bool
	err = tx.QueryRow(`SELECT password_hash IS NOT NULL,
		       EXISTS (SELECT 1 FROM account_mfa f WHERE f.account_id = account.id AND f.type = 'webauthn')
		FROM account WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`, accountID).Scan(&hasPassword, &hasKey)
	switch {
	case err != nil:
		return err
	case !hasPassword:
		return ErrNoPassword
	case !hasKey:
		return ErrNoPasskey
	}
	if _, err := tx.Exec(`UPDATE account SET password_hash = NULL, must_change_password = FALSE, updated_at = now()
		WHERE id = $1`, accountID); err != nil {
		return err
	}
	return tx.Commit()
}

// CredentialRegistered reports whether a security key or passkey with this credential id is registered to
// any account.
func CredentialRegistered(ctx context.Context, credentialID []byte) (bool, error) {
	var found bool
	err := pool(ctx).QueryRow(`SELECT EXISTS (SELECT 1 FROM account_mfa WHERE credential_id = $1)`, credentialID).Scan(&found)
	return found, err
}

// ResetWithPasskey uses a password reset link of an account without a password to add a passkey instead,
// in one transaction, and ends the account's sessions.
func ResetWithPasskey(ctx context.Context, tokenHash, name string, credentialID, credential []byte, signCount uint32) (AccountToken, []LogoutNotice, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return AccountToken{}, nil, err
	}
	defer tx.Rollback()
	t, err := useToken(tx, tokenHash, TokenPasswordReset)
	if err != nil {
		return t, nil, err
	}
	var ok bool
	if err := tx.QueryRow(`SELECT password_hash IS NULL FROM account
		WHERE id = $1 AND deleted_at IS NULL AND status = 'active' FOR UPDATE`, t.AccountID).Scan(&ok); errors.Is(err, sql.ErrNoRows) || !ok {
		return t, nil, ErrTokenInvalid
	} else if err != nil {
		return t, nil, err
	}
	res, err := tx.Exec(`INSERT INTO account_mfa (account_id, type, name, credential_id, credential, sign_count)
		VALUES ($1, 'webauthn', $2, $3, $4, $5) ON CONFLICT DO NOTHING`, t.AccountID, name, credentialID, credential, int64(signCount))
	if err != nil {
		return t, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return t, nil, ErrCredentialInUse
	}
	notices, err := revokeAccountSessions(tx, t.AccountID, "")
	if err != nil {
		return t, nil, err
	}
	return t, notices, tx.Commit()
}
