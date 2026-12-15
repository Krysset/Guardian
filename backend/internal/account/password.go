package account

import (
	"context"

	"guardian/internal/auth"
	db "guardian/internal/store"
)

// Saving a password the account chose itself.

// SetOwnPassword saves a new password the account chose itself, already checked against the rules: hashed,
// stored (which ends a temporary password and unused reset links), audited with detail, and the account
// told by email.
func SetOwnPassword(ctx context.Context, acct db.Account, password, ip string, detail map[string]any) error {
	hash, err := auth.HashPassword(password)
	if err == nil {
		err = db.UpdatePasswordHash(ctx, acct.ID, hash)
	}
	if err != nil {
		return err
	}
	db.Audit(ctx, "password.changed", acct.ID, "", ip, detail)
	NotifyPasswordChanged(ctx, acct)
	return nil
}
