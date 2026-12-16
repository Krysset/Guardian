package account

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"rsc.io/qr"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	"guardian/internal/passkey"
	db "guardian/internal/store"
)

// The second factor: checking an authenticator code, a recovery code or a security key, and setting them
// up. A setup carries its state in a sealed token (auth.SealJSON), so nothing waits in the database until
// it is finished.

const (
	setupLifetime = 15 * time.Minute

	mfaAttempts = 5 // wrong authenticator codes per account in mfaWindow
	// Wrong recovery codes per account in mfaWindow, counted apart from authenticator codes: someone who
	// knows the password and types five wrong codes must not also lock the owner out of their recovery
	// codes. A recovery code has 40 bits, so this many guesses are still hopeless.
	recoveryAttempts = 20
	mfaWindow        = 15 * time.Minute
	// mfaDailyAttempts bounds the authenticator codes checked per account in a day, whatever the window
	// allows: 5 per 15 minutes alone would be 480 guesses a day, without end, for whoever has the password
	// (3 codes in a million are right at any moment). Passkeys and recovery codes still work after it.
	mfaDailyAttempts = 20
	mfaDay           = 24 * time.Hour
)

// ErrTooManyAttempts means too many wrong codes; the account must wait.
var ErrTooManyAttempts = errors.New("too many wrong codes")

// ErrTooManyToday means too many authenticator codes were checked for the account today
// (mfaDailyAttempts); a passkey or a recovery code still works.
var ErrTooManyToday = errors.New("too many wrong codes today")

// VerifySecondFactor checks an authenticator code, or a recovery code, for the account. method is "totp"
// or "recovery_code"; left is how many recovery codes remain after one was used.
func VerifySecondFactor(ctx context.Context, accountID, code string, recovery bool) (ok bool, method string, left int, err error) {
	// Counted before it is checked, so codes sent together cannot all slip under the limit; a right one
	// clears the count.
	key, limit := "mfa:account:"+accountID, mfaAttempts
	if recovery {
		key, limit = "mfa-recovery:account:"+accountID, recoveryAttempts
	}
	n, err := db.RateLimitHit(ctx, key, mfaWindow)
	if err != nil {
		return false, "", 0, err
	}
	if n > limit {
		httpx.CountRefused(ctx, "mfa")
		return false, "", 0, ErrTooManyAttempts
	}
	dayKey := "mfa-day:account:" + accountID
	if !recovery {
		day, err := db.RateLimitHit(ctx, dayKey, mfaDay)
		if err != nil {
			return false, "", 0, err
		}
		if day > mfaDailyAttempts {
			httpx.CountRefused(ctx, "mfa")
			return false, "", 0, ErrTooManyToday
		}
	}
	if recovery {
		method = "recovery_code"
		ok, left, err = db.UseRecoveryCode(ctx, accountID, auth.HashRecoveryCode(accountID, code))
	} else {
		method = "totp"
		ok, err = verifyTOTP(ctx, accountID, code)
	}
	if err != nil {
		return false, method, 0, err
	}
	if !ok {
		return false, method, 0, nil
	}
	db.RateLimitReset(ctx, key, mfaWindow)
	if !recovery {
		db.RateLimitReset(ctx, dayKey, mfaDay)
	}
	return true, method, left, nil
}

// WrongSecondFactorAfterPassword tells the account's owner, by email and at most once a day, that a sign-in
// got its password right and then failed the second factor: someone may know the password, and should be
// stopped by changing it before they guess a code. browser and ip describe the sign-in.
func WrongSecondFactorAfterPassword(ctx context.Context, accountID, browser, ip string) {
	ctx = context.WithoutCancel(ctx)
	n, err := db.RateLimitHit(ctx, "mfa-alert:account:"+accountID, mfaDay)
	if err != nil {
		slog.ErrorContext(ctx, "failed to count a two-factor alert", "error", err)
		return
	}
	if n != 1 {
		return
	}
	acct, err := db.GetAccount(ctx, accountID)
	if err != nil || acct.Email == "" {
		return
	}
	mail.Enqueue(ctx, mail.PasswordRightCodeWrong(acct.Email, browser, ip, httpx.Issuer()+"/account/security", time.Now(), acct.Zoneinfo))
}

// VerifyKey checks a security key's answer (see passkey.BeginLogin) for the account and returns the key's
// name. A key that is not recognised is passkey.ErrNotRecognised; a
// stale or reused token passkey.ErrExpired.
func VerifyKey(ctx context.Context, accountID, token string, response []byte) (string, error) {
	// A key's answer is a signature nobody can guess, so wrong codes never lock keys out: the owner can
	// always get in with their key, however many codes someone else typed.
	name, err := passkey.FinishLogin(ctx, accountID, token, response)
	if err == nil {
		db.RateLimitReset(ctx, "mfa:account:"+accountID, mfaWindow)
	}
	return name, err
}

func verifyTOTP(ctx context.Context, accountID, code string) (bool, error) {
	f, err := db.GetTOTP(ctx, accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	secret, err := auth.Decrypt(f.SealedSecret, totpSecretAAD(accountID))
	if err != nil {
		return false, err
	}
	step, ok := auth.VerifyTOTP(string(secret), code, time.Now(), f.LastStep)
	if !ok {
		return false, nil
	}
	return db.UseTOTPStep(ctx, f.ID, step)
}

// totpSecretAAD is the associated data of an account's stored authenticator-app secret.
func totpSecretAAD(accountID string) string { return auth.AAD("account_mfa", "secret", accountID) }

// totpSetup is the state of a setup between its steps, sealed into a token. A security key added as the
// first second factor waits here too, checked but not saved, while its recovery codes are shown.
type totpSetup struct {
	Account string      `json:"a"`
	Secret  string      `json:"s,omitempty"`
	Codes   []string    `json:"c,omitempty"` // the recovery codes shown, once the app or key is confirmed
	Step    int64       `json:"n,omitempty"` // the time step of the confirming code
	Stage   string      `json:"g"`           // "scan", "codes" (app or key confirmed, codes shown) or "renew" (new codes only)
	Key     *pendingKey `json:"k,omitempty"`
	Expires int64       `json:"e"`
}

// pendingKey is a checked security key waiting for its recovery codes to be saved.
type pendingKey struct {
	Name      string `json:"n"`
	ID        []byte `json:"i"`
	Cred      []byte `json:"c"`
	SignCount uint32 `json:"s"`
}

// TOTPSetupView is what the first step shows: the QR code, the secret for typing in by hand, and the token
// to send back with the first code.
type TOTPSetupView struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	QRCode     string `json:"qr_code"` // a data: URI of a PNG image
	SetupToken string `json:"setup_token"`
}

var (
	ErrSetupExpired = errors.New("the setup has expired; start again")
	ErrWrongCode    = errors.New("the code is wrong")
)

func sealSetup(s totpSetup) (string, error) {
	s.Expires = time.Now().Add(setupLifetime).Unix()
	return auth.SealJSON("totp-setup", s)
}

func openSetup(token, accountID, stage string) (totpSetup, error) {
	var s totpSetup
	if !auth.OpenJSON("totp-setup", token, &s) || s.Account != accountID || s.Stage != stage || time.Now().Unix() > s.Expires {
		return totpSetup{}, ErrSetupExpired
	}
	return s, nil
}

// NewTOTPSetup starts setting up an authenticator app for the account.
func NewTOTPSetup(acct db.Account) (TOTPSetupView, error) {
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		return TOTPSetupView{}, err
	}
	uri := auth.OTPAuthURI(mail.SiteName(), acct.Username, secret)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return TOTPSetupView{}, err
	}
	code.Scale = 6
	token, err := sealSetup(totpSetup{Account: acct.ID, Secret: secret, Stage: "scan"})
	if err != nil {
		return TOTPSetupView{}, err
	}
	return TOTPSetupView{Secret: secret, OTPAuthURI: uri, SetupToken: token,
		QRCode: "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())}, nil
}

// TOTPSetupFor shows the setup of the token given, while it is still valid (a page shown again after a wrong
// password), or a new one.
func TOTPSetupFor(acct db.Account, token ...string) (TOTPSetupView, error) {
	if len(token) == 0 || token[0] == "" {
		return NewTOTPSetup(acct)
	}
	s, err := openSetup(token[0], acct.ID, "scan")
	if err != nil {
		return NewTOTPSetup(acct)
	}
	uri := auth.OTPAuthURI(mail.SiteName(), acct.Username, s.Secret)
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return TOTPSetupView{}, err
	}
	code.Scale = 6
	return TOTPSetupView{Secret: s.Secret, OTPAuthURI: uri, SetupToken: token[0],
		QRCode: "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())}, nil
}

// ConfirmTOTPSetup checks the first code from the app and returns the recovery codes to show, with the
// token for the last step. Nothing is saved yet.
func ConfirmTOTPSetup(accountID, token, code string) (codes []string, next string, err error) {
	s, err := openSetup(token, accountID, "scan")
	if err != nil {
		return nil, "", err
	}
	step, ok := auth.VerifyTOTP(s.Secret, code, time.Now(), 0)
	if !ok {
		return nil, "", ErrWrongCode
	}
	if codes, err = auth.NewRecoveryCodes(); err != nil {
		return nil, "", err
	}
	next, err = sealSetup(totpSetup{Account: accountID, Secret: s.Secret, Codes: codes, Step: step, Stage: "codes"})
	return codes, next, err
}

// SetupCodes returns the recovery codes a token carries, to show them again after a wrong answer.
func SetupCodes(accountID, token string) []string {
	for _, stage := range []string{"codes", "renew"} {
		if s, err := openSetup(token, accountID, stage); err == nil {
			return s.Codes
		}
	}
	return nil
}

// FinishSetup checks that one recovery code was saved (typed back), then saves the authenticator app or the
// security key with the codes, replacing any earlier codes, and tells the account by email (E4). It returns
// the amr value the new method stands for ("otp" or "hwk").
func FinishSetup(ctx context.Context, acct db.Account, token, typed, ip string) (string, error) {
	s, err := openSetup(token, acct.ID, "codes")
	if err != nil {
		return "", err
	}
	if !typedOneOf(typed, s.Codes) {
		return "", ErrWrongCode
	}
	if s.Key != nil {
		_, err := saveKey(ctx, acct, s.Key, hashCodes(acct.ID, s.Codes), ip)
		return "hwk", err
	}
	sealed, err := auth.Encrypt([]byte(s.Secret), totpSecretAAD(acct.ID))
	if err != nil {
		return "", err
	}
	if err := db.SaveTOTP(ctx, acct.ID, sealed, hashCodes(acct.ID, s.Codes), s.Step); err != nil {
		return "", err
	}
	db.Audit(ctx, "mfa.totp_added", acct.ID, "", ip, nil)
	if acct.Email != "" {
		mail.Enqueue(ctx, mail.TwoFactorChanged(acct.Email, true, "Authenticator app", time.Now(), acct.Zoneinfo))
	}
	return "otp", nil
}

// KeyMethod names a security key in emails.
func KeyMethod(name string) string { return "Security key or passkey “" + name + "”" }

func saveKey(ctx context.Context, acct db.Account, k *pendingKey, codeHashes []string, ip string) (db.SecurityKey, error) {
	saved, err := db.AddSecurityKey(ctx, acct.ID, k.Name, k.ID, k.Cred, k.SignCount, codeHashes)
	if err != nil {
		return db.SecurityKey{}, err
	}
	db.Audit(ctx, "mfa.key_added", acct.ID, "", ip, map[string]any{"key_name": k.Name, "passkey": saved.Passkey})
	if acct.Email != "" {
		mail.Enqueue(ctx, mail.TwoFactorChanged(acct.Email, true, KeyMethod(k.Name), time.Now(), acct.Zoneinfo))
	}
	return saved, nil
}

// AddKey stores a security key checked by passkey.FinishRegistration. An account that already has a second
// factor gets it saved at once (saved). For the first one, the recovery codes come first: AddKey returns
// them with a token for FinishSetup, and nothing is saved until one code is typed back.
func AddKey(ctx context.Context, acct db.Account, name string, k passkey.NewKey, ip string) (saved *db.SecurityKey, codes []string, token string, err error) {
	pk := &pendingKey{Name: name, ID: k.ID, Cred: k.Credential, SignCount: k.SignCount}
	has, err := db.HasSecondFactor(ctx, acct.ID)
	if err != nil {
		return nil, nil, "", err
	}
	if has {
		s, err := saveKey(ctx, acct, pk, nil, ip)
		return &s, nil, "", err
	}
	if codes, err = auth.NewRecoveryCodes(); err != nil {
		return nil, nil, "", err
	}
	token, err = sealSetup(totpSetup{Account: acct.ID, Codes: codes, Stage: "codes", Key: pk})
	return nil, codes, token, err
}

// KeyName checks the name a user gives a security key: 1-64 characters, "Security key" when left empty.
func KeyName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Security key", true
	}
	// No control or invisible formatting characters (a direction override could disguise the name where it
	// is shown, the audit log included).
	return name, utf8.RuneCountInString(name) <= 64 && mail.PlainText(name) == name
}

// NewRecoveryCodeSet makes new recovery codes to show; they replace the old ones only when one is typed
// back (FinishRecoveryCodes).
func NewRecoveryCodeSet(accountID string) (codes []string, token string, err error) {
	if codes, err = auth.NewRecoveryCodes(); err != nil {
		return nil, "", err
	}
	token, err = sealSetup(totpSetup{Account: accountID, Codes: codes, Stage: "renew"})
	return codes, token, err
}

// FinishRecoveryCodes replaces the account's recovery codes with the new set, once one is typed back.
func FinishRecoveryCodes(ctx context.Context, accountID, token, typed, ip string) error {
	s, err := openSetup(token, accountID, "renew")
	if err != nil {
		return err
	}
	if !typedOneOf(typed, s.Codes) {
		return ErrWrongCode
	}
	if err := db.ReplaceRecoveryCodes(ctx, accountID, hashCodes(accountID, s.Codes)); err != nil {
		return err
	}
	db.Audit(ctx, "mfa.recovery_codes_renewed", accountID, "", ip, nil)
	return nil
}

// typedOneOf reports whether typed is one of the codes just shown (they are in the sealed setup, so they
// are compared as typed, not hashed).
func typedOneOf(typed string, codes []string) bool {
	t := auth.NormalizeRecoveryCode(typed)
	return t != "" && slices.ContainsFunc(codes, func(c string) bool { return auth.NormalizeRecoveryCode(c) == t })
}

func hashCodes(accountID string, codes []string) []string {
	out := make([]string, len(codes))
	for i, c := range codes {
		out[i] = auth.HashRecoveryCode(accountID, c)
	}
	return out
}
