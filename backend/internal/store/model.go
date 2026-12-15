package store

import "time"

type Account struct {
	ID                 string     `json:"id"`
	Username           string     `json:"username"`
	DisplayName        string     `json:"display_name,omitempty"`
	GivenName          string     `json:"given_name,omitempty"`
	FamilyName         string     `json:"family_name,omitempty"`
	PictureURL         string     `json:"picture_url,omitempty"` // /media/<id>, uploaded to Guardian
	Locale             string     `json:"locale,omitempty"`
	Zoneinfo           string     `json:"zoneinfo,omitempty"`
	Email              string     `json:"email,omitempty"`
	EmailVerified      bool       `json:"email_verified"` // always true with an email: only confirmed addresses are stored
	Status             string     `json:"status"`
	MustChangePassword bool       `json:"must_change_password"`
	HasPassword        bool       `json:"has_password"` // false: signs in with passkeys only
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
	LastLoginAt        *time.Time `json:"last_login_at,omitempty"`
}

// App is an OIDC client. Secrets are never part of this struct (see app_secret).
type App struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	PrettyName             string   `json:"pretty_name"`
	Description            string   `json:"description"`
	LogoURL                string   `json:"logo_url,omitempty"` // /media/<id>, uploaded to Guardian
	HomepageURL            string   `json:"homepage_url,omitempty"`
	ClientID               string   `json:"client_id"`
	ClientType             string   `json:"client_type"`
	MachineAPI             bool     `json:"machine_api"` // the app's own tokens for the machine API (apps with a secret)
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	BackchannelLogoutURIs  []string `json:"backchannel_logout_uris"` // every one gets each back-channel logout
	IsFirstParty           bool     `json:"is_first_party"`
	AccessTokenTTL         int      `json:"access_token_ttl_seconds"` // lifetime of access and ID tokens; also how stale the app's view of a user can get
	RefreshMode            string   `json:"refresh_mode"`             // "stable" (apps with a secret); "rotating" or "none" (apps without)
	Enabled                bool     `json:"enabled"`
	AccessRule             string   `json:"access_rule"`              // "groups" (only members of linked groups may sign in) or "anyone"
	RequireMFA             bool     `json:"require_mfa"`              // signing in to the app needs two-factor
	RequirePKCE            bool     `json:"require_pkce"`             // sign-ins must use PKCE (always for apps without a secret)
	MemberDetails          bool     `json:"member_details"`           // the machine API gives every listed member's full claims
	Requestable            bool     `json:"requestable"`              // people who may not sign in may ask for access
	SigningAlg             string   `json:"signing_alg"`              // RS256 or ES256: the algorithm of the app's tokens
	OwnerGroupID           string   `json:"owner_group_id,omitempty"` // its members are the app's admins
	GroupIDs               []string `json:"group_ids"`                // groups linked to the app
	Scopes                 []string `json:"scopes,omitempty"`         // scopes the app may request (filled by GetAppByClientID)
}

// AllowsGrant reports whether the app may use the OAuth grant: every app the authorization code (always
// with PKCE), refresh tokens unless its refresh mode is "none", and client_credentials with the machine API.
func (a App) AllowsGrant(grant string) bool {
	switch grant {
	case "authorization_code":
		return true
	case "refresh_token":
		return a.RefreshMode != "none"
	case "client_credentials":
		return a.MachineAPI
	}
	return false
}

type Scope struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Claims      []string `json:"claims"`
}

type Session struct {
	ID        string
	AccountID string
	AuthTime  time.Time // the last full sign-in (the OIDC auth_time)
	// ConfirmedAt is the last time the user confirmed it's them: a sign-in, or reauth in the management UI.
	// It opens the window for protected changes. Reauth does not move AuthTime: apps asking for a fresh
	// sign-in (max_age, prompt=login) get one, not a code typed into the account area.
	ConfirmedAt time.Time
	AMR         []string  // how the user proved who they are, for the OIDC amr claim
	ExpiresAt   time.Time // absolute end of the session
	LastSeenAt  time.Time
	// MustChangePassword: the account has a temporary password, so it may do nothing else until it chooses one.
	MustChangePassword bool
	Username           string // the account's username, read with the session for the pages that show it
	// IsAdmin: the account is a Guardian admin, read live with the session (not by GetGrant).
	IsAdmin bool
}

type AuthCode struct {
	AppID         string
	AccountID     string
	SessionID     string
	RedirectURI   string
	Scopes        []string
	Nonce         string
	CodeChallenge string
	AuthTime      time.Time
	// RefreshFamily is set when the code is redeemed: the refresh tokens issued for it belong to this family.
	RefreshFamily string
}

type RefreshToken struct {
	ID        string
	AppID     string
	AccountID string
	SessionID string
	Scopes    []string
}

type SigningKey struct {
	KID                 string     `json:"kid"`
	Alg                 string     `json:"alg"`
	PublicJWK           []byte     `json:"-"`
	PrivateKeyEncrypted string     `json:"-"`
	Status              string     `json:"status"` // pending, active, retiring or retired
	CreatedAt           time.Time  `json:"created_at"`
	ActivatedAt         *time.Time `json:"activated_at,omitempty"`
	RetireAt            *time.Time `json:"retire_at,omitempty"`
	RetiredAt           *time.Time `json:"retired_at,omitempty"`
}

// LogoutTarget is an app that must be told (back-channel) that a session ended.
type LogoutTarget struct {
	ClientID   string
	URI        string
	SigningAlg string // the app's token algorithm, for its logout token
}

// LogoutNotice is one back-channel logout to send: this app must drop what it holds for this session.
type LogoutNotice struct {
	LogoutTarget
	AccountID string
	SessionID string
}
