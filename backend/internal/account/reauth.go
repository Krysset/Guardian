package account

import (
	"context"
	"time"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// Confirming it's you (in the management UI, POST /me/reauth, or on the two-factor setup page) is limited to
// reauthLimit attempts per account in ReauthAttemptWindow, whichever way it is done. The account is already signed
// in, so this only slows down someone guessing at an unattended screen.
const (
	ReauthAttemptWindow = 15 * time.Minute
	reauthLimit         = 5
)

func reauthKey(accountID string) string { return "reauth:account:" + accountID }

// CountReauthAttempt counts an attempt to confirm it's you before it is checked, so attempts sent together
// cannot all slip under the limit. ErrTooManyAttempts: over the limit, and the attempt is not to be checked.
func CountReauthAttempt(ctx context.Context, accountID string) error {
	n, err := db.RateLimitHit(ctx, reauthKey(accountID), ReauthAttemptWindow)
	if err != nil {
		return err
	}
	if n > reauthLimit {
		httpx.CountRefused(ctx, "reauth")
		return ErrTooManyAttempts
	}
	return nil
}

// ReauthPasswordOK checks the account's password, after CountReauthAttempt. ErrBusy: the password hasher is
// full, so nothing was checked and the attempt is given back.
func ReauthPasswordOK(ctx context.Context, accountID, password string) (bool, error) {
	hash, err := db.GetPasswordHash(ctx, accountID)
	if err != nil {
		return false, err
	}
	if auth.Busy() {
		db.RateLimitRefund(ctx, reauthKey(accountID), ReauthAttemptWindow)
		return false, ErrBusy
	}
	return hash != "" && len(password) <= 1024 && auth.VerifyPassword(password, hash), nil
}

// ReauthSucceeded forgets the account's failed attempts once it has confirmed it's you.
func ReauthSucceeded(ctx context.Context, accountID string) {
	db.RateLimitReset(ctx, reauthKey(accountID), ReauthAttemptWindow)
}
