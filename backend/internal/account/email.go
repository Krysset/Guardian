package account

import (
	"context"
	"errors"
	"strings"
	"time"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// Confirmation links (E1) and the limit on how many links one account is sent.

const (
	confirmLinkLifetime = 24 * time.Hour
	mailsPerAccount     = 5 // links per account per hour; more are silently not sent
	mailWindow          = time.Hour
)

// ErrTooManyMails means the account was sent too many links this hour; the link was not sent.
var ErrTooManyMails = errors.New("too many emails for this account; try again in an hour")

// SendConfirmation emails a link that confirms address for the account (E1). At sign-up, browser is the
// hash of the browser's sign-up cookie and returnTo is where sign-in continues afterwards.
func SendConfirmation(ctx context.Context, acct db.Account, address string, signup bool, browser, returnTo string) error {
	if allowed, err := MailAllowed(ctx, acct.ID); err != nil {
		return err
	} else if !allowed {
		return ErrTooManyMails
	}
	// Neither sign-up nor an address change tells whether an address is in use, so both look the same
	// either way: the link is made (so the address shows as waiting), but the address's owner gets E9 or E11
	// instead of it. Nobody ever sees that link, and it could not confirm a taken address anyway.
	used, err := db.EmailInUse(ctx, address)
	if err != nil {
		return err
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return err
	}
	t, err := db.CreateAccountToken(ctx, acct.ID, db.TokenEmailVerify, auth.HashToken(token), confirmLinkLifetime,
		db.TokenMetadata{Email: address, Signup: signup, Browser: browser, ReturnTo: returnTo})
	if err != nil {
		return err
	}
	// Whoever asks chooses the address, so each address gets only a few of these an hour, whoever asked
	// and from how many accounts: Guardian must not be a way to flood someone's inbox. Over the limit,
	// nothing is sent and the answer stays the same.
	if !recipientAllowed(ctx, address) {
		return nil
	}
	if used && signup {
		mail.Enqueue(ctx, mail.AddressHasAccount(address, httpx.Issuer()+"/login", httpx.Issuer()+"/forgot"))
		return nil
	}
	if used {
		mail.Enqueue(ctx, mail.AddressAddedElsewhere(address))
		return nil
	}
	mail.Enqueue(ctx, mail.ConfirmAddress(address, httpx.Issuer()+"/confirm?token="+token, t.ExpiresAt, acct.Zoneinfo, signup))
	return nil
}

// mailsPerRecipient is how many address confirmations (E1, E9, E11) one address gets per mailWindow.
const mailsPerRecipient = 3

// recipientAllowed counts an email to address and reports whether it may still be sent this hour. The
// address is kept only as a keyed hash.
func recipientAllowed(ctx context.Context, address string) bool {
	n, err := db.RateLimitHit(ctx, "mail:to:"+auth.KeyedHash("mail-to", strings.ToLower(address)), mailWindow)
	if err != nil || n > mailsPerRecipient {
		httpx.CountRefused(ctx, "mail")
		return false
	}
	return true
}

// MailAllowed counts a link for the account and reports whether it may still be sent this hour, so nobody
// can flood an inbox through Guardian.
func MailAllowed(ctx context.Context, accountID string) (bool, error) {
	n, err := db.RateLimitHit(ctx, "mail:account:"+accountID, mailWindow)
	if err != nil {
		return false, err
	}
	if n > mailsPerAccount {
		httpx.CountRefused(ctx, "mail")
		return false, nil
	}
	return true, nil
}

// NotifyPasswordChanged sends E3 when the account has an email address.
func NotifyPasswordChanged(ctx context.Context, acct db.Account) {
	if acct.Email != "" {
		mail.Enqueue(ctx, mail.PasswordChanged(acct.Email, time.Now(), acct.Zoneinfo))
	}
}
