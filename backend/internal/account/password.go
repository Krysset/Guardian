package account

import (
	"context"

	"guardian/internal/auth"
	db "guardian/internal/store"
)

// Saving a password the account chose itself.

// ChangeOwnPassword is SetOwnPassword from the account area: the new password and the end of every other
// session of the account (all but keepSessionID) happen together or not at all. It returns the
// back-channel logouts to send.
func ChangeOwnPassword(ctx context.Context, acct db.Account, password, ip, keepSessionID string) ([]db.LogoutNotice, error) {
	hash, err := auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	notices, err := db.ChangePasswordEndingOtherSessions(ctx, acct.ID, hash, keepSessionID)
	if err != nil {
		return nil, err
	}
	db.Audit(ctx, "password.changed", acct.ID, "", ip, map[string]any{"other_sessions_ended": true})
	NotifyPasswordChanged(ctx, acct)
	return notices, nil
}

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
