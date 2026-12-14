// Package config reads Guardian's configuration from environment variables, in one place, and validates it
// before anything else starts. Load reports every problem at once, so a broken deployment shows the whole
// list instead of failing on one variable at a time.
package config

import (
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"guardian/internal/theme"
)

// Config is everything Guardian needs to start.
type Config struct {
	// PublicAddr serves browsers and apps (sign-in pages, OIDC endpoints, /api/v1). It sits behind the ingress.
	PublicAddr string
	// InternalAddr serves /metrics, /healthz and /readyz. It must only be reachable in the cluster.
	InternalAddr string

	// IssuerURL is the public base URL of Guardian as browsers see it, without a trailing slash.
	// https:// turns on Secure and __Host- cookies.
	IssuerURL string
	// AllowedOrigins are extra browser origins allowed to send state-changing requests to /api.
	// IssuerURL is always allowed.
	AllowedOrigins []string
	// TrustedProxyHops is how many reverse proxies in front of Guardian append to X-Forwarded-For.
	// 0 ignores the header.
	TrustedProxyHops int
	// TrustedProxies are the addresses (IPs or CIDRs) of those proxies: X-Forwarded-For counts only on
	// requests that come from one of them. Empty trusts every peer, which lets anything that reaches the pod
	// directly (another pod in the cluster) claim any address.
	TrustedProxies []netip.Prefix
	// SessionIdleTimeout ends a sign-in session that has not been used for this long. Using Guardian's
	// pages or refreshing an app's tokens counts as use. The time of last use is saved at most every half
	// timeout (and at least every hour), so a session left alone may last up to that much longer.
	SessionIdleTimeout time.Duration
	// SessionMaxLifetime ends a sign-in session this long after sign-in, however active it is.
	SessionMaxLifetime time.Duration
	// DeletionGrace is how long a deleted account waits before it is erased; an administrator can restore
	// it until then.
	DeletionGrace time.Duration
	// RefreshReuseGrace is how long a replaced rotating refresh token (apps without a secret) still gives back
	// its successor, so a retry after a lost answer works; used later, it ends its sign-in's tokens. 0 is
	// strict. At most 5 minutes.
	RefreshReuseGrace time.Duration
	// AuditRetention is how long audit entries are kept. A single-app group whose app was deleted is removed
	// once this has passed too, since its history is gone by then.
	AuditRetention time.Duration
	// LoginLimits are the failed sign-ins allowed before Guardian refuses more.
	LoginLimits LoginLimits
	// Theme is the look: a title, colours, a background, a logo and a favicon (THEME_*). See
	// docs/INSTALL.md, "Look".
	Theme theme.Settings

	// RequireRoleMFA makes administrators, group owners and app admins use two-factor (REQUIRE_ROLE_MFA,
	// default true): they set it up at sign-in, and their rights work only in a session that passed it.
	// Off, those without a second factor use their rights with a password alone; those with one are still
	// asked for it at every sign-in.
	RequireRoleMFA bool

	// PostQuantumTLS is the key exchange of the TLS connections Guardian opens (Postgres, SMTP, back-channel
	// logouts): "prefer" (default) offers post-quantum ML-KEM-1024 first and falls back to classical key
	// exchange; "require" accepts only TLS 1.3 with ML-KEM-1024, and then every such connection must use TLS.
	PostQuantumTLS string

	// HelpURL and PrivacyURL are the Help and Privacy links in the footer of the sign-in pages.
	// Each link is left out when its address is empty.
	HelpURL    string
	PrivacyURL string

	// Keyring is the text of the encryption keyring ("k2:<base64>,k1:<base64>"), from KEY_ENCRYPTION_KEYS_FILE
	// or KEY_ENCRYPTION_KEYS. The auth package parses it (auth.ParseKeyring).
	Keyring string
	// KeyringFile is KEY_ENCRYPTION_KEYS_FILE; Guardian reloads it every minute. Empty when the keyring
	// came from KEY_ENCRYPTION_KEYS, which cannot change while Guardian runs.
	KeyringFile string
	// SigningKeyLifetime is how long a signing key signs before the next one takes over.
	SigningKeyLifetime time.Duration
	// AdminInitialPassword sets the seeded admin's first password. Empty means: generate one and log it once.
	AdminInitialPassword string

	DB   Database
	Log  Log
	Mail Mail
}

// Mail is how Guardian sends email. Without SMTP_HOST, email is off: sign-up has no email field and only
// an administrator can reset a forgotten password.
type Mail struct {
	Host     string // SMTP_HOST
	Port     int    // SMTP_PORT, default 587
	Username string // SMTP_USERNAME; empty means no authentication
	Password string // SMTP_PASSWORD
	// Security is starttls (default), tls or disabled (only for a local mail catcher).
	Security string // SMTP_SECURITY
	// From is the sender, such as "Hyrule Guardian <no-reply@auth.example.com>". Its name is also the name
	// the emails use for this Guardian.
	From *mail.Address // MAIL_FROM
	// RequireEmail makes an email address mandatory at sign-up.
	RequireEmail bool // REQUIRE_EMAIL
}

// Enabled reports whether email is configured.
func (m Mail) Enabled() bool { return m.Host != "" }

// Database is how to reach PostgreSQL.
type Database struct {
	Host     string
	Port     int
	User     string
	Password string
	Name     string
	SSLMode  string
	// SSLRootCert is a file with the certificate authority that signed the server's certificate
	// (DB_SSLROOTCERT), for verify-ca and verify-full. Empty uses the system's.
	SSLRootCert string
	// MaxConns bounds the connection pool of this process. Replicas times MaxConns must stay below
	// Postgres max_connections.
	MaxConns int
	// Migrate is "startup" (default): apply pending migrations when connecting; or "wait": leave them to
	// `guardian migrate` (the chart's init container) and wait until the schema is the one this binary needs.
	Migrate string
	// GrantTo is the role that `guardian migrate` gives its rights to after migrating (DB_MIGRATE_GRANT_TO):
	// reading and writing rows, emptying tables (restore) and using sequences, but not changing the schema.
	// Empty when one role does both.
	GrantTo string
	// Timeouts bound every statement on this pool, so a held lock or a slow query fails the request
	// instead of holding one of the pool's few connections until it is free. Zero means no limit.
	Timeouts DBTimeouts
}

// DBTimeouts are the Postgres session limits Guardian sets on its connections.
type DBTimeouts struct {
	Statement         time.Duration // DB_STATEMENT_TIMEOUT: any one statement
	Lock              time.Duration // DB_LOCK_TIMEOUT: waiting for a lock
	IdleInTransaction time.Duration // DB_IDLE_IN_TRANSACTION_TIMEOUT: an open transaction doing nothing
}

// defaultDBTimeouts suit requests: Guardian's queries take milliseconds.
var defaultDBTimeouts = DBTimeouts{Statement: 15 * time.Second, Lock: 5 * time.Second, IdleInTransaction: time.Minute}

// maintenanceTimeouts are for migrations, backups, restores and the other commands an operator runs:
// they may read or change every row, and a backup holds its transaction open while it writes. Only lock
// waits stay bounded, so a restore or migration that cannot get its locks fails with a clear error
// instead of hanging, while requests queued behind it fail after their own lock timeout.
var maintenanceTimeouts = DBTimeouts{Lock: 30 * time.Second}

// ForMaintenance is this database with maintenanceTimeouts.
func (d Database) ForMaintenance() Database {
	d.Timeouts = maintenanceTimeouts
	return d
}

// Log controls log output.
type Log struct {
	// Format is "json" (default) or "text".
	Format string
	// Level is "debug", "info" (default), "warn" or "error".
	Level string
}

// DSN returns the connection string in libpq keyword/value form, which the pgx driver accepts.
func (d Database) DSN() string {
	dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		quoteDSN(d.Host), d.Port, quoteDSN(d.User), quoteDSN(d.Password), quoteDSN(d.Name), d.SSLMode)
	if d.SSLRootCert != "" {
		dsn += " sslrootcert=" + quoteDSN(d.SSLRootCert)
	}
	return dsn
}

// quoteDSN quotes a value for a key=value connection string. Every value is quoted, so no character in a
// password (spaces, tabs, quotes, backslashes, "=") can end it early or add a setting.
func quoteDSN(v string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v) + "'"
}

// LoginLimits are the failed sign-ins allowed within Window: per account and address together, and per
// address across all accounts. Accounts are never locked; only the address is refused, for the rest of the window.
type LoginLimits struct {
	Window          time.Duration // LOGIN_FAILURE_WINDOW
	PerAccountAndIP int           // LOGIN_MAX_FAILURES_PER_ACCOUNT_IP
	PerIP           int           // LOGIN_MAX_FAILURES_PER_IP
}

// defaultLoginLimits: 5 failures for one account from one address, or 50 from one address, in 15 minutes.
var defaultLoginLimits = LoginLimits{Window: 15 * time.Minute, PerAccountAndIP: 5, PerIP: 50}

// defaultRefreshReuseGrace covers retries over a poor mobile connection and two refreshes at once.
const defaultRefreshReuseGrace = 30 * time.Second

// defaultAuditRetention is about six months (183 days).
const defaultAuditRetention = 183 * 24 * time.Hour

// Load reads and validates the whole configuration. On failure the error lists every problem found.
// The returned Config always has usable Log settings, so the caller can report the error in the right format.
// Defaults is the configuration with Guardian's defaults and nothing from the environment: no issuer, no
// database, no keyring. Load starts from it; it is also what package settings holds before startup sets
// the real one (unit tests that never load a configuration see these values).
func Defaults() Config {
	return Config{
		PublicAddr:         ":3001",
		InternalAddr:       ":3002",
		SessionIdleTimeout: 7 * 24 * time.Hour,
		SessionMaxLifetime: 30 * 24 * time.Hour,
		DeletionGrace:      30 * 24 * time.Hour,
		AuditRetention:     defaultAuditRetention,
		RefreshReuseGrace:  defaultRefreshReuseGrace,
		SigningKeyLifetime: 90 * 24 * time.Hour,
		LoginLimits:        defaultLoginLimits,
		PostQuantumTLS:     "prefer",
		RequireRoleMFA:     true,
		DB:                 Database{Port: 5432, MaxConns: 10, Migrate: "startup", Timeouts: defaultDBTimeouts},
	}
}

func Load() (Config, error) {
	var problems []error
	fail := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	cfg := Defaults()
	cfg.PublicAddr = envOr("PUBLIC_ADDR", cfg.PublicAddr)
	cfg.InternalAddr = envOr("INTERNAL_ADDR", cfg.InternalAddr)
	cfg.AdminInitialPassword = os.Getenv("ADMIN_INITIAL_PASSWORD")
	cfg.PostQuantumTLS = strings.ToLower(envOr("TLS_POST_QUANTUM", cfg.PostQuantumTLS))
	switch v := strings.ToLower(os.Getenv("REQUIRE_ROLE_MFA")); v {
	case "", "true", "1", "yes":
	case "false", "0", "no":
		cfg.RequireRoleMFA = false
	default:
		fail("REQUIRE_ROLE_MFA must be true or false, got %q", v)
	}

	var err error
	if cfg.Log, err = loadLog(); err != nil {
		problems = append(problems, err)
	}
	if cfg.DB, err = LoadDatabase(); err != nil {
		problems = append(problems, err)
	}

	cfg.IssuerURL = strings.TrimRight(os.Getenv("ISSUER_URL"), "/")
	switch u, err := url.Parse(cfg.IssuerURL); {
	case cfg.IssuerURL == "":
		fail("ISSUER_URL is not set (for example https://auth.example.com, or http://localhost:3001 for development)")
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "":
		fail("ISSUER_URL must be an http:// or https:// URL, got %q", cfg.IssuerURL)
	case u.RawQuery != "" || u.Fragment != "":
		fail("ISSUER_URL must not contain a query or a fragment, got %q", cfg.IssuerURL)
	case u.Scheme == "http" && !loopbackHost(u.Hostname()) && os.Getenv("ALLOW_INSECURE_ISSUER") != "true":
		// Over http, cookies lose Secure and the __Host- prefix and anyone on the network reads every
		// password: only for a machine's own development setup, or on purpose.
		fail("ISSUER_URL must be https:// outside this machine (http://localhost works for development; ALLOW_INSECURE_ISSUER=true allows any http:// host), got %q", cfg.IssuerURL)
	}

	for _, o := range strings.Split(os.Getenv("ALLOWED_ORIGINS"), ",") {
		if o = strings.TrimRight(strings.TrimSpace(o), "/"); o != "" {
			cfg.AllowedOrigins = append(cfg.AllowedOrigins, o)
		}
	}

	loadTheme(&cfg.Theme, fail)

	for _, s := range []struct {
		key  string
		into *string
	}{{"HELP_URL", &cfg.HelpURL}, {"PRIVACY_URL", &cfg.PrivacyURL}} {
		key, into := s.key, s.into
		v := strings.TrimSpace(os.Getenv(key))
		if v == "" {
			continue
		}
		if u, err := url.Parse(v); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			fail("%s must be an http:// or https:// URL, got %q", key, v)
			continue
		}
		*into = v
	}

	duration := func(key string, into *time.Duration) {
		if v := os.Getenv(key); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d <= 0 {
				fail("%s must be a positive Go duration such as 168h, got %q", key, v)
			} else {
				*into = d
			}
		}
	}
	duration("SESSION_IDLE_TIMEOUT", &cfg.SessionIdleTimeout)
	duration("SESSION_MAX_LIFETIME", &cfg.SessionMaxLifetime)
	duration("DELETION_GRACE_PERIOD", &cfg.DeletionGrace)
	duration("AUDIT_RETENTION", &cfg.AuditRetention)
	if cfg.AuditRetention < 24*time.Hour {
		fail("AUDIT_RETENTION must be at least 24h, got %s", cfg.AuditRetention)
	}
	if v := os.Getenv("REFRESH_REUSE_GRACE"); v != "" {
		if d, err := time.ParseDuration(v); err != nil || d < 0 || d > 5*time.Minute {
			fail("REFRESH_REUSE_GRACE must be a Go duration from 0s to 5m, such as 30s, got %q", v)
		} else {
			cfg.RefreshReuseGrace = d
		}
	}
	duration("SIGNING_KEY_LIFETIME", &cfg.SigningKeyLifetime)
	duration("LOGIN_FAILURE_WINDOW", &cfg.LoginLimits.Window)
	if w := cfg.LoginLimits.Window; w < time.Second || w > 24*time.Hour {
		fail("LOGIN_FAILURE_WINDOW must be from 1s to 24h, got %s", w)
	}
	if cfg.SigningKeyLifetime < 24*time.Hour {
		fail("SIGNING_KEY_LIFETIME must be at least 24h, got %s", cfg.SigningKeyLifetime)
	}
	if cfg.SessionIdleTimeout > cfg.SessionMaxLifetime {
		fail("SESSION_IDLE_TIMEOUT (%s) must not be longer than SESSION_MAX_LIFETIME (%s)", cfg.SessionIdleTimeout, cfg.SessionMaxLifetime)
	}

	for _, s := range []struct {
		key  string
		into *int
	}{{"LOGIN_MAX_FAILURES_PER_ACCOUNT_IP", &cfg.LoginLimits.PerAccountAndIP}, {"LOGIN_MAX_FAILURES_PER_IP", &cfg.LoginLimits.PerIP}} {
		if v := os.Getenv(s.key); v != "" {
			if n, err := strconv.Atoi(v); err != nil || n < 1 {
				fail("%s must be a whole number of at least 1, got %q", s.key, v)
			} else {
				*s.into = n
			}
		}
	}

	if v := os.Getenv("TRUSTED_PROXY_HOPS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			fail("TRUSTED_PROXY_HOPS must be a non-negative whole number, got %q", v)
		} else {
			cfg.TrustedProxyHops = n
		}
	}

	for _, v := range strings.FieldsFunc(os.Getenv("TRUSTED_PROXY_CIDRS"), func(r rune) bool { return r == ',' || r == ' ' }) {
		if p, err := netip.ParsePrefix(v); err == nil {
			cfg.TrustedProxies = append(cfg.TrustedProxies, p.Masked())
		} else if a, err := netip.ParseAddr(v); err == nil {
			cfg.TrustedProxies = append(cfg.TrustedProxies, netip.PrefixFrom(a, a.BitLen()))
		} else {
			fail("TRUSTED_PROXY_CIDRS must list IP addresses or CIDRs separated by commas, got %q", v)
		}
	}

	if cfg.Mail, err = loadMail(); err != nil {
		problems = append(problems, err)
	}
	switch cfg.PostQuantumTLS {
	case "prefer":
	case "require":
		// Without TLS there is no key exchange to require.
		if cfg.DB.SSLMode != "require" && cfg.DB.SSLMode != "verify-ca" && cfg.DB.SSLMode != "verify-full" {
			fail("TLS_POST_QUANTUM=require needs DB_SSLMODE require, verify-ca or verify-full, got %q", cfg.DB.SSLMode)
		}
		if cfg.Mail.Host != "" && cfg.Mail.Security == "disabled" {
			fail("TLS_POST_QUANTUM=require needs SMTP_SECURITY starttls or tls, got disabled")
		}
	default:
		fail("TLS_POST_QUANTUM must be prefer or require, got %q", cfg.PostQuantumTLS)
	}

	cfg.KeyringFile = strings.TrimSpace(os.Getenv("KEY_ENCRYPTION_KEYS_FILE"))
	inline := os.Getenv("KEY_ENCRYPTION_KEYS")
	switch {
	case cfg.KeyringFile != "" && inline != "":
		fail("set KEY_ENCRYPTION_KEYS_FILE or KEY_ENCRYPTION_KEYS, not both")
	case cfg.KeyringFile != "":
		if b, err := os.ReadFile(cfg.KeyringFile); err != nil {
			fail("KEY_ENCRYPTION_KEYS_FILE: %v", err)
		} else {
			cfg.Keyring = string(b)
		}
	case inline != "":
		cfg.Keyring = inline
	default:
		fail("KEY_ENCRYPTION_KEYS_FILE or KEY_ENCRYPTION_KEYS is not set (a keyring such as k1:<base64>; generate the key with: openssl rand -base64 32)")
	}

	return cfg, errors.Join(problems...)
}

// LoadDatabase reads and validates only the database settings. Tests use it to connect without the rest
// of the configuration.
func LoadDatabase() (Database, error) {
	var problems []error
	fail := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }

	d := Database{
		Host:        os.Getenv("DB_HOST"),
		Port:        5432,
		User:        os.Getenv("DB_USER"),
		Password:    os.Getenv("DB_PASSWORD"),
		Name:        os.Getenv("DB_NAME"),
		SSLMode:     os.Getenv("DB_SSLMODE"),
		SSLRootCert: os.Getenv("DB_SSLROOTCERT"),
		MaxConns:    10,
		Migrate:     envOr("DB_MIGRATE", "startup"),
		Timeouts:    defaultDBTimeouts,
	}
	for key, value := range map[string]string{"DB_HOST": d.Host, "DB_USER": d.User, "DB_NAME": d.Name} {
		if value == "" {
			fail("%s is not set", key)
		}
	}
	if v := os.Getenv("DB_PORT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			fail("DB_PORT must be a port number between 1 and 65535, got %q", v)
		} else {
			d.Port = n
		}
	}
	// Unset, a database on this machine is reached without TLS and any other with full verification: the
	// password never crosses a network in clear text unless DB_SSLMODE says so.
	if d.SSLMode == "" {
		d.SSLMode = "verify-full"
		if loopbackHost(d.Host) || strings.HasPrefix(d.Host, "/") {
			d.SSLMode = "disable"
		}
	}
	switch d.SSLMode {
	case "disable", "allow", "prefer", "require", "verify-ca", "verify-full":
	default:
		fail("DB_SSLMODE must be one of disable, allow, prefer, require, verify-ca or verify-full, got %q", d.SSLMode)
	}
	if d.Migrate != "startup" && d.Migrate != "wait" {
		fail("DB_MIGRATE must be startup or wait, got %q", d.Migrate)
	}
	if v := os.Getenv("DB_MIGRATE_GRANT_TO"); v != "" {
		switch {
		case !roleName.MatchString(v):
			fail("DB_MIGRATE_GRANT_TO must be a plain lowercase role name, got %q", v)
		case v == d.User:
			fail("DB_MIGRATE_GRANT_TO is the role in DB_USER, %q: leave it empty when one role does both", v)
		default:
			d.GrantTo = v
		}
	}
	for _, t := range []struct {
		key  string
		into *time.Duration
	}{
		{"DB_STATEMENT_TIMEOUT", &d.Timeouts.Statement},
		{"DB_LOCK_TIMEOUT", &d.Timeouts.Lock},
		{"DB_IDLE_IN_TRANSACTION_TIMEOUT", &d.Timeouts.IdleInTransaction},
	} {
		if v := os.Getenv(t.key); v != "" {
			if dur, err := time.ParseDuration(v); err != nil || dur < 0 || (dur > 0 && dur < time.Millisecond) {
				fail("%s must be a Go duration such as 15s, or 0 for no limit, got %q", t.key, v)
			} else {
				*t.into = dur
			}
		}
	}
	if v := os.Getenv("DB_MAX_CONNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			fail("DB_MAX_CONNS must be a positive whole number, got %q", v)
		} else {
			d.MaxConns = n
		}
	}
	return d, errors.Join(problems...)
}

func loadMail() (Mail, error) {
	var problems []error
	fail := func(format string, args ...any) { problems = append(problems, fmt.Errorf(format, args...)) }
	m := Mail{
		Host:     strings.TrimSpace(os.Getenv("SMTP_HOST")),
		Port:     587,
		Username: os.Getenv("SMTP_USERNAME"),
		Password: os.Getenv("SMTP_PASSWORD"),
		Security: strings.ToLower(envOr("SMTP_SECURITY", "starttls")),
	}
	switch v := strings.ToLower(os.Getenv("REQUIRE_EMAIL")); v {
	case "", "false", "0", "no":
	case "true", "1", "yes":
		m.RequireEmail = true
	default:
		fail("REQUIRE_EMAIL must be true or false, got %q", v)
	}
	if m.Host == "" {
		if m.RequireEmail {
			fail("REQUIRE_EMAIL needs email: set SMTP_HOST and MAIL_FROM")
		}
		return m, errors.Join(problems...)
	}
	if v := os.Getenv("SMTP_PORT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 65535 {
			fail("SMTP_PORT must be a port number between 1 and 65535, got %q", v)
		} else {
			m.Port = n
		}
	}
	switch m.Security {
	case "starttls", "tls", "disabled":
	default:
		fail("SMTP_SECURITY must be starttls, tls or disabled, got %q", m.Security)
	}
	if v := os.Getenv("MAIL_FROM"); v == "" {
		fail("MAIL_FROM is not set (the sender address of Guardian's emails, such as no-reply@auth.example.com)")
	} else if a, err := mail.ParseAddress(v); err != nil {
		fail("MAIL_FROM must be an email address, got %q", v)
	} else if a.Name != "" {
		fail("MAIL_FROM is only the address (emails are sent in the name of THEME_TITLE), got %q", v)
	} else {
		m.From = a
	}
	return m, errors.Join(problems...)
}

// loadTheme reads THEME_*. File paths are only checked to be absolute here: commands and jobs read the same
// settings without the files mounted. The server checks the files when it builds the theme at startup.
func loadTheme(t *theme.Settings, fail func(string, ...any)) {
	if v := os.Getenv("THEME_TITLE"); v != "" {
		if err := theme.CheckTitle(v); err != nil {
			fail("THEME_TITLE %s, got %q", err, v)
		} else {
			t.Title = strings.TrimSpace(v)
		}
	}
	if v := os.Getenv("THEME_COLORS"); v != "" {
		colors, err := theme.ParseColors(v)
		if err != nil {
			fail("THEME_COLORS: %s", strings.ReplaceAll(err.Error(), "\n", "; "))
		} else {
			t.Colors = colors
		}
	}
	if v := strings.TrimSpace(os.Getenv("THEME_BACKGROUND_COLOR")); v != "" {
		if err := theme.CheckColor(v); err != nil {
			fail("THEME_BACKGROUND_COLOR: %s", err)
		} else {
			t.BackgroundColor = v
		}
	}
	for _, f := range []struct {
		key  string
		into *string
	}{{"THEME_BACKGROUND_IMAGE", &t.BackgroundImage}, {"THEME_LOGO", &t.Logo}, {"THEME_FAVICON", &t.Favicon}} {
		v := strings.TrimSpace(os.Getenv(f.key))
		if v == "" {
			continue
		}
		if !filepath.IsAbs(v) {
			fail("%s must be the absolute path of a mounted file, got %q", f.key, v)
			continue
		}
		*f.into = v
	}
}

// roleName is a Postgres role name that needs no quoting.
var roleName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

func loadLog() (Log, error) {
	l := Log{Format: strings.ToLower(envOr("LOG_FORMAT", "json")), Level: strings.ToLower(envOr("LOG_LEVEL", "info"))}
	var problems []error
	if l.Format != "json" && l.Format != "text" {
		problems = append(problems, fmt.Errorf("LOG_FORMAT must be json or text, got %q", l.Format))
		l.Format = "json"
	}
	switch l.Level {
	case "debug", "info", "warn", "error":
	default:
		problems = append(problems, fmt.Errorf("LOG_LEVEL must be debug, info, warn or error, got %q", l.Level))
		l.Level = "info"
	}
	return l, errors.Join(problems...)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// loopbackHost reports whether host is this machine: localhost (or a name under .localhost) or a loopback
// address.
func loopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(h)
	return err == nil && ip.IsLoopback()
}
