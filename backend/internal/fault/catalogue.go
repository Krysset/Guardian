package fault

import "net/http"

// The catalogue. Messages are for people: what happened, then what to do, in a sentence or two, ending with
// a full stop. They never name API fields or internals; what a developer needs goes into a Problem's
// Detail at the call site. Codes are stable: clients (and the management UI) branch on them.
//
// One situation has one reason, wherever it happens: the sign-in pages, the API and the management UI show
// the same words for it. TestCatalogue checks the rules above.

// ---- General ------------------------------------------------------------------------------------------

var (
	// Invalid: the request itself is wrong (a field out of range, a malformed body). The detail says what.
	Invalid = Reason{"invalid_request", http.StatusBadRequest, "Some of what was sent is not valid. Check it and try again."}
	// Unauthorized: no valid session (the API) or token (userinfo, the machine API).
	Unauthorized = Reason{"unauthorized", http.StatusUnauthorized, "Sign in first."}
	InvalidToken = Reason{"invalid_token", http.StatusUnauthorized, "The access token is missing, not valid or expired."}
	Forbidden    = Reason{"forbidden", http.StatusForbidden, "Your account may not do this. Ask an administrator if you need to."}
	NotFound     = Reason{"not_found", http.StatusNotFound, "That does not exist, or it was removed."}
	NoRoute      = Reason{"not_found", http.StatusNotFound, "There's nothing at this address."}
	BadMethod    = Reason{"method_not_allowed", http.StatusMethodNotAllowed, "This address does not take that kind of request."}
	CrossSite    = Reason{"cross_site", http.StatusForbidden, "The request came from another site, so it was blocked."}
	// Internal: something failed on Guardian's side. People give an administrator the reference (trace id).
	Internal = Reason{"server_error", http.StatusInternalServerError,
		"It's not you, it's us. Try again in a few minutes. If it keeps happening, give an administrator the reference."}
	Unavailable  = Reason{"unavailable", http.StatusServiceUnavailable, "Not ready to answer yet. Try again in a moment."}
	Busy         = Reason{"busy", http.StatusServiceUnavailable, "Too many people are signing in right now. Try again in a moment."}
	TooLarge     = Reason{"too_large", http.StatusRequestEntityTooLarge, "What was sent is too large. Send something smaller."}
	FormExpired  = Reason{"form_expired", http.StatusForbidden, "The form had expired. Fill it in again and send it."}
	TookTooLong  = Reason{"setup_expired", http.StatusBadRequest, "That took too long. Start again."}
	TypeToVerify = Reason{"confirmation_required", http.StatusBadRequest, "Type the username to confirm."}
)

// ---- The error pages of the sign-in pages (S9) ----------------------------------------------------------

var (
	// BrokenLink: an app sent the browser here with a sign-in link Guardian cannot use: an unknown or
	// disabled app, or a return address that is not registered.
	BrokenLink = Reason{"broken_link", http.StatusBadRequest,
		"The app sent you here with a sign-in link that doesn't work. Tell whoever runs the app; the details below help them."}
	// SignInExpired: the sign-in session ended halfway through a sign-in.
	SignInExpired = Reason{"sign_in_expired", http.StatusUnauthorized, "Your sign-in took too long. Start again from the app you were signing in to."}
	// PageFormExpired: a form posted without a valid CSRF token, where there is no form to show again.
	PageFormExpired = Reason{"form_expired", http.StatusForbidden, "This form has expired. Go back, reload the page and try again."}
	PageNotFound    = Reason{"not_found", http.StatusNotFound, "There's nothing at this address."}
)

// ---- Signing in, passwords and sessions -----------------------------------------------------------------

var (
	WrongLogin       = Reason{"wrong_login", http.StatusUnauthorized, "Wrong username or password."}
	WrongPassword    = Reason{"wrong_password", http.StatusForbidden, "That password is wrong."}
	ConfirmFirst     = Reason{"reauth_required", http.StatusForbidden, "Confirm it's you first, then try again."}
	MFASessionNeeded = Reason{"mfa_required", http.StatusForbidden, "Sign in again with two-factor to do this."}
	PasswordChange   = Reason{"password_change_required", http.StatusForbidden, "Choose a new password first."}
	TemporaryReused  = Reason{"temporary_password", http.StatusBadRequest, "That's the temporary password. Choose a new one."}
	PasswordsDiffer  = Reason{"passwords_differ", http.StatusBadRequest, "The passwords don't match."}
	PasswordTooShort = Reason{"password_rule", http.StatusBadRequest, "Use at least 10 characters."}
	PasswordTooLong  = Reason{"password_rule", http.StatusBadRequest, "Use at most 1024 characters."}
	PasswordCommon   = Reason{"password_rule", http.StatusBadRequest, "That password is too common. Choose one nobody would guess."}
	UsernameRule     = Reason{"username_rule", http.StatusBadRequest, "Use 3–64 letters, digits, dots, dashes or underscores."}
	UsernameTaken    = Reason{"username_taken", http.StatusConflict, "That username is taken."}
	NeedsJavaScript  = Reason{"check_failed", http.StatusBadRequest, "This form needs JavaScript, which checks that a person and not a program sends it. Turn it on and try again."}
	CheckFailed      = Reason{"check_failed", http.StatusBadRequest, "The check that a person sends this form failed or took too long. Try again."}
	PuzzleNeeded     = Reason{"check_needed", http.StatusBadRequest, "After several failed sign-ins, a quick check is needed. Sign in again."}
	EmailUnconfirmed = Reason{"email_unconfirmed", http.StatusForbidden, "Confirm your email address first: open the link we sent you."}
	PasskeyUnknown   = Reason{"passkey_unknown", http.StatusUnauthorized, "That passkey isn't registered here. Sign in with your password instead."}
	PasskeyElsewhere = Reason{"key_registered_elsewhere", http.StatusBadRequest, "That passkey belongs to another account. Use one of this account's passkeys."}
	SignupFailed     = Reason{"signup_failed", http.StatusBadRequest, "We couldn't create the account. Try again."}
	SessionNotFound  = Reason{"not_found", http.StatusNotFound, "That session has ended already."}
	NoPassword       = Reason{"no_password", http.StatusConflict, "Your account has no password."}
	NoPasskey        = Reason{"no_passkey", http.StatusConflict, "Add a passkey first."}
	LastPasskey      = Reason{"last_passkey", http.StatusConflict,
		"This is your last passkey, and your account has no password. Add another passkey or set a password first."}
	Passwordless = Reason{"passwordless", http.StatusConflict,
		"This account signs in with passkeys only, so resetting two-factor would lock it out. Set a temporary password first."}
)

// ---- Two-factor and security keys ------------------------------------------------------------------------

var (
	WrongCode         = Reason{"wrong_code", http.StatusForbidden, "That code is wrong. Use the current code from your authenticator app, or a recovery code."}
	WrongSetupCode    = Reason{"wrong_setup_code", http.StatusBadRequest, "That code is wrong. Codes change every 30 seconds."}
	NewQRCode         = Reason{"wrong_setup_code", http.StatusBadRequest, "That code is wrong. Scan this new QR code and try again."}
	WrongRecoveryCode = Reason{"wrong_code", http.StatusForbidden, "That recovery code is wrong or was used already."}
	NotARecoveryCode  = Reason{"wrong_setup_code", http.StatusBadRequest, "That is not one of the codes above."}
	KeyNotYours       = Reason{"key_not_recognised", http.StatusForbidden, "That security key isn't one of yours. Try another, or use another method."}
	KeyNotChecked     = Reason{"key_not_checked", http.StatusBadRequest, "The security key's answer could not be checked. Try again."}
	KeyNotAdded       = Reason{"key_not_added", http.StatusBadRequest, "The security key could not be added. Try again."}
	PasskeyNotAdded   = Reason{"key_not_added", http.StatusBadRequest, "The passkey was not added. Try again."}
	KeyRegistered     = Reason{"key_registered", http.StatusConflict, "That security key is already registered. Use another one."}
	KeyNotFound       = Reason{"not_found", http.StatusNotFound, "That security key was removed already."}
	KeyNameTooLong    = Reason{"invalid_request", http.StatusBadRequest, "Use at most 64 characters."}
	NoTOTP            = Reason{"no_totp", http.StatusConflict, "The account has no authenticator app."}
	NoFactors         = Reason{"no_totp", http.StatusConflict, "The account has no two-factor methods."}
	NoKeys            = Reason{"no_keys", http.StatusConflict, "The account has no security keys."}
	NoSecondFactor    = Reason{"no_second_factor", http.StatusConflict, "Set up an authenticator app or a security key first."}
	LastFactor        = Reason{"last_factor", http.StatusConflict, "Keep at least one two-factor method."}
	SendOneProof      = Reason{"invalid_request", http.StatusBadRequest, "Confirm with your password, a code or a security key."}
)

// ---- Email and links ------------------------------------------------------------------------------------

var (
	EmailRule      = Reason{"invalid_email", http.StatusBadRequest, "Enter an email address such as name@example.com."}
	EmailMissing   = Reason{"invalid_email", http.StatusBadRequest, "Enter your email address."}
	EmailTaken     = Reason{"email_taken", http.StatusConflict, "That email address is in use."}
	SameEmail      = Reason{"same_email", http.StatusConflict, "That is already your address."}
	EmailOff       = Reason{"email_off", http.StatusConflict, "Email is off here, so addresses cannot be confirmed."}
	EmailRequired  = Reason{"email_required", http.StatusConflict, "Every account here needs an email address."}
	NoPendingEmail = Reason{"not_found", http.StatusNotFound, "No address is waiting for confirmation."}
)

// ---- Rate limits (the wait is part of the message) -------------------------------------------------------

var (
	TooManyFailures      = Reason{"rate_limited", http.StatusTooManyRequests, "Too many failed attempts. Try again in a few minutes."}
	TooManyForAccount    = Reason{"rate_limited", http.StatusTooManyRequests, "Too many sign-ins to this account. Try again in a few minutes."}
	TooManyPasswords     = Reason{"rate_limited", http.StatusTooManyRequests, "Too many wrong passwords. Try again in 15 minutes."}
	TooManyCodes         = Reason{"rate_limited", http.StatusTooManyRequests, "Too many wrong codes. Try again in 15 minutes."}
	TooManyCodesSignIn   = Reason{"rate_limited", http.StatusTooManyRequests, "Too many wrong codes. Wait 15 minutes, or use a recovery code or a security key."}
	TooManyCodesToday    = Reason{"rate_limited", http.StatusTooManyRequests, "Too many wrong codes today. Use a recovery code or a security key, or try again tomorrow."}
	TooManyRecoveryCodes = Reason{"rate_limited", http.StatusTooManyRequests, "Too many wrong recovery codes. Try again in 15 minutes."}
	TooManyAttempts      = Reason{"rate_limited", http.StatusTooManyRequests, "Too many attempts. Try again in 15 minutes."}
	TooManyFromNetwork   = Reason{"rate_limited", http.StatusTooManyRequests, "Too many attempts from your network. Try again in an hour."}
	TooManySignups       = Reason{"rate_limited", http.StatusTooManyRequests, "Too many accounts were created from your network. Try again in an hour."}
	TooManyLinks         = Reason{"too_many_emails", http.StatusTooManyRequests, "We have sent several links already. Wait an hour, then try again."}
	TooManyEmails        = Reason{"too_many_emails", http.StatusTooManyRequests, "Too many emails for this account. Try again in an hour."}
	TooManyLookups       = Reason{"rate_limited", http.StatusTooManyRequests, "Too many usernames or email addresses that match no account. Try again in an hour."}
	TooManyRequests      = Reason{"rate_limited", http.StatusTooManyRequests, "You have asked too many times in the last hour. Try again later."}
	BusySignup           = Reason{"busy", http.StatusServiceUnavailable, "Too many people are signing up right now. Try again in a moment."}
)

// ---- Accounts --------------------------------------------------------------------------------------------

var (
	AccountNotFound  = Reason{"account_not_found", http.StatusNotFound, "No account has that username."}
	NoSuchLogin      = Reason{"not_found", http.StatusNotFound, "No account has that username or email address."}
	AccountGone      = Reason{"not_found", http.StatusNotFound, "That account does not exist, or it was erased."}
	LoginTaken       = Reason{"conflict", http.StatusConflict, "That username or email address is already in use."}
	LastAdmin        = Reason{"last_admin", http.StatusConflict, "There must always be at least one active administrator whose membership does not expire. Make someone else an administrator first."}
	NotUsedApp       = Reason{"not_found", http.StatusNotFound, "You have not used this app."}
	RequesterGone    = Reason{"requester_unavailable", http.StatusConflict, "The account that asked is disabled or deleted. Deny the request instead."}
	ImageTooLarge    = Reason{"image_too_large", http.StatusRequestEntityTooLarge, "The image is too large: up to 5 MB and about 16 megapixels."}
	ImageBusy        = Reason{"busy", http.StatusServiceUnavailable, "Other images are being processed right now. Try again in a moment."}
	TooManyUploads   = Reason{"rate_limited", http.StatusTooManyRequests, "You have uploaded too many images in the last hour. Try again later."}
	ImageUnsupported = Reason{"unsupported_image", http.StatusUnsupportedMediaType, "The file must be a PNG, JPEG or GIF image."}
)

// ---- Groups ----------------------------------------------------------------------------------------------

var (
	GroupNotFound    = Reason{"not_found", http.StatusNotFound, "That group does not exist, or it was deleted."}
	GroupKeyTaken    = Reason{"group_key_taken", http.StatusConflict, "A group with that key already exists."}
	GroupKeyFixed    = Reason{"invalid_request", http.StatusBadRequest, "A group's key cannot be changed."}
	BuiltInGroup     = Reason{"built_in_group", http.StatusForbidden, "Built-in groups cannot be changed or deleted."}
	InvalidOwner     = Reason{"invalid_owner", http.StatusBadRequest, "The owner group must be another existing group."}
	OwnerJoinsAll    = Reason{"owner_joins_by_default", http.StatusBadRequest, "A group that every new account joins cannot own groups or apps. Choose another owner group, or turn off \"New accounts join\"."}
	NotRequestable   = Reason{"not_requestable", http.StatusBadRequest, "You cannot ask for access to that app, or you can use it already."}
	NoLongerOpen     = Reason{"not_requestable", http.StatusBadRequest, "That app can no longer be asked for."}
	AlreadyRequested = Reason{"already_requested", http.StatusConflict, "You have asked for access to that app already. You get an email when it is decided."}
	RequestNotOpen   = Reason{"request_not_open", http.StatusConflict, "The request was decided or withdrawn already."}
	NoOpenRequest    = Reason{"not_found", http.StatusNotFound, "That request was decided or withdrawn already."}
	RequestNotFound  = Reason{"not_found", http.StatusNotFound, "That request does not exist, or you do not decide it."}
	GroupNotOffered  = Reason{"group_not_offered", http.StatusBadRequest, "Choose one of the app's groups that you can add people to."}
	AlreadyBound     = Reason{"already_bound", http.StatusConflict, "The group is already bound to an app. A binding cannot be changed."}
	LinkedElsewhere  = Reason{"linked_elsewhere", http.StatusConflict, "The group is linked to another app. Unlink it there first."}
	GroupBound       = Reason{"group_bound", http.StatusConflict, "One of the groups is bound to another app."}
	UnknownGroup     = Reason{"invalid_request", http.StatusBadRequest, "One of the groups does not exist."}
	NotGroupOwner    = Reason{"not_group_owner", http.StatusForbidden, "App admins may only link and unlink groups they own."}
	NotLinkedGroup   = Reason{"not_found", http.StatusNotFound, "No group with that key is linked to this app."}
)

// ---- Apps ------------------------------------------------------------------------------------------------

var (
	AppNotFound        = Reason{"not_found", http.StatusNotFound, "That app does not exist, or it was deleted."}
	AppNameTaken       = Reason{"app_name_taken", http.StatusConflict, "An app with that name already exists."}
	BindTargetGone     = Reason{"invalid_request", http.StatusBadRequest, "The app to bind the group to does not exist."}
	NoSecret           = Reason{"invalid_request", http.StatusBadRequest, "Only apps with a secret have one to rotate."}
	MachineNeedsSecret = Reason{"invalid_request", http.StatusBadRequest, "Only apps with a secret can have machine API access."}
	MemberDetailsLinks = Reason{"member_details_links", http.StatusForbidden,
		"This app gets its members' details, so only Guardian administrators link or unlink its groups."}
	UserNotFound = Reason{"not_found", http.StatusNotFound, "No such user is visible to this app."}
)
