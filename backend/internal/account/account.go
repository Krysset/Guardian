package account

import (
	"errors"
	"net/http"
	netmail "net/mail"
	"regexp"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"guardian/internal/auth"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	"guardian/internal/settings"
	db "guardian/internal/store"
)

// The rules for usernames and passwords, shared by the sign-in pages and /api/v1.
var usernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

const (
	UsernameRule = "username must be 3-64 characters: letters, digits, '.', '_' or '-'"
	passwordRule = "The password must be 10-1024 characters, and not a common one"
)

// ValidUsername reports whether u follows UsernameRule. Usernames never contain "@", so a login that
// does is an email address.
func ValidUsername(u string) bool { return usernameRe.MatchString(u) }

// ValidEmail accepts a bare address such as alice@example.com, nothing else ("Alice <a@b>" is refused).
func ValidEmail(s string) bool {
	if len(s) > 254 {
		return false
	}
	a, err := netmail.ParseAddress(s)
	return err == nil && a.Address == s && a.Name == ""
}

// PasswordProblem says why p cannot be the password of the account username, as a sentence for the person
// choosing it, or "" when it can (passwordRule). The upper bound protects the hasher from huge inputs; common
// passwords are refused because attackers try them first (auth.CommonPassword).
func PasswordProblem(p, username string) string {
	if reason, bad := PasswordReason(p, username); bad {
		return reason.Message
	}
	return ""
}

// PasswordReason is PasswordProblem's reason, for the API.
func PasswordReason(p, username string) (fault.Reason, bool) {
	switch {
	case len(p) < 10:
		return fault.PasswordTooShort, true
	case len(p) > 1024:
		return fault.PasswordTooLong, true
	case auth.CommonPassword(p, username):
		return fault.PasswordCommon, true
	}
	return fault.Reason{}, false
}

const (
	signupLimit  = 10 // sign-ups per IP per window
	signupWindow = time.Hour
)

// SignupWindow is how long a client must wait after ErrTooManySignups.
const SignupWindow = signupWindow

var (
	errUsernameRule   = errors.New(UsernameRule)
	errPasswordRule   = errors.New(passwordRule)
	ErrUsernameTaken  = errors.New(fault.UsernameTaken.Message)
	ErrTooManySignups = errors.New(fault.TooManySignups.Message)
)

// ErrBusy: too many passwords are being hashed right now; try again in a moment (auth.Busy).
var ErrBusy = errors.New("too many sign-ins right now; try again in a moment")

// CreateAccount is open sign-up, for the sign-up page and POST /api/v1/signup alike. Only valid requests
// count towards the per-address limit, so typos in the form do not use it up. A pending account waits for
// its email address to be confirmed before it can sign in.
func CreateAccount(r *http.Request, username, password string, pending bool) (db.Account, error) {
	if !ValidUsername(username) {
		return db.Account{}, errUsernameRule
	}
	if PasswordProblem(password, username) != "" {
		return db.Account{}, errPasswordRule
	}
	n, err := db.RateLimitHit(r.Context(), "register:ip:"+httpx.LimitAddress(httpx.ClientIP(r)), signupWindow)
	if err != nil {
		return db.Account{}, err
	}
	if n > signupLimit {
		httpx.CountRefused(r.Context(), "register")
		return db.Account{}, ErrTooManySignups
	}
	if auth.Busy() {
		httpx.CountRefused(r.Context(), "busy")
		return db.Account{}, ErrBusy
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return db.Account{}, err
	}
	create := db.CreateAccount
	if pending {
		create = db.CreatePendingAccount
	}
	acct, err := create(r.Context(), username, hash)
	if db.IsUniqueViolation(err) {
		return db.Account{}, ErrUsernameTaken
	}
	if err != nil {
		return db.Account{}, err
	}
	db.Audit(r.Context(), "account.signed_up", acct.ID, "", httpx.ClientIP(r), nil)
	if pending {
		signups.WithLabelValues("awaiting_email").Inc()
	} else {
		signups.WithLabelValues("active").Inc()
	}
	return acct, nil
}

// signups counts self-service sign-ups. Accounts made by bots usually never confirm their address, so a
// growing gap between awaiting_email and confirmed is the sign of spam sign-ups (guardian_accounts{status=
// "pending"} shows the same from the other side, until unconfirmed sign-ups are cleaned up).
var signups = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "guardian", Name: "signups_total",
	Help: "Self-service sign-ups: awaiting_email (created, waiting for the link in the email), confirmed (the link " +
		"was followed) and active (created without an email address, usable at once).",
}, []string{"result"})

// CountSignup counts a sign-up's step in guardian_signups_total: awaiting_email, confirmed or active.
func CountSignup(result string) { signups.WithLabelValues(result).Inc() }

func init() {
	for _, r := range []string{"awaiting_email", "confirmed", "active"} {
		signups.WithLabelValues(r)
	}
}

// RequireEmail reports whether sign-up needs an email address: REQUIRE_EMAIL, while Guardian can send email.
func RequireEmail() bool { return settings.Get().Mail.RequireEmail && mail.Enabled() }
