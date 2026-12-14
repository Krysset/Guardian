package config

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var validKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))

// setValid sets the smallest configuration that Load accepts and clears every optional variable.
func setValid(t *testing.T) {
	t.Helper()
	for k, v := range map[string]string{
		"DB_HOST": "db", "DB_USER": "guardian", "DB_NAME": "guardian", "DB_PASSWORD": "",
		"DB_PORT": "", "DB_SSLMODE": "", "DB_SSLROOTCERT": "", "DB_MAX_CONNS": "", "DB_MIGRATE": "", "DB_STATEMENT_TIMEOUT": "", "DB_LOCK_TIMEOUT": "", "DB_IDLE_IN_TRANSACTION_TIMEOUT": "",
		"ISSUER_URL": "https://auth.example.com", "ALLOW_INSECURE_ISSUER": "", "KEY_ENCRYPTION_KEYS": "k1:" + validKey,
		"KEY_ENCRYPTION_KEYS_FILE": "", "SIGNING_KEY_LIFETIME": "",
		"PUBLIC_ADDR": "", "INTERNAL_ADDR": "", "ALLOWED_ORIGINS": "",
		"SESSION_IDLE_TIMEOUT": "", "SESSION_MAX_LIFETIME": "", "DELETION_GRACE_PERIOD": "", "AUDIT_RETENTION": "",
		"REFRESH_REUSE_GRACE": "", "TRUSTED_PROXY_CIDRS": "", "TRUSTED_PROXY_HOPS": "", "ADMIN_INITIAL_PASSWORD": "",
		"LOGIN_FAILURE_WINDOW": "", "LOGIN_MAX_FAILURES_PER_ACCOUNT_IP": "", "LOGIN_MAX_FAILURES_PER_IP": "",
		"LOG_FORMAT": "", "LOG_LEVEL": "",
		"SMTP_HOST": "", "SMTP_PORT": "", "SMTP_USERNAME": "", "SMTP_PASSWORD": "", "SMTP_SECURITY": "",
		"MAIL_FROM": "", "REQUIRE_EMAIL": "", "TLS_POST_QUANTUM": "", "REQUIRE_ROLE_MFA": "",
		"THEME_TITLE": "", "THEME_COLORS": "", "THEME_BACKGROUND_COLOR": "", "THEME_BACKGROUND_IMAGE": "", "THEME_LOGO": "", "THEME_FAVICON": "",
	} {
		t.Setenv(k, v)
	}
}

func TestLoadAppliesDefaults(t *testing.T) {
	setValid(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PublicAddr != ":3001" || cfg.InternalAddr != ":3002" {
		t.Errorf("addresses = %q, %q", cfg.PublicAddr, cfg.InternalAddr)
	}
	if cfg.SessionIdleTimeout != 7*24*time.Hour || cfg.SessionMaxLifetime != 30*24*time.Hour || cfg.TrustedProxyHops != 0 {
		t.Errorf("session idle = %v, max = %v, hops = %d", cfg.SessionIdleTimeout, cfg.SessionMaxLifetime, cfg.TrustedProxyHops)
	}
	if cfg.DB.Port != 5432 || cfg.DB.SSLMode != "verify-full" || cfg.DB.MaxConns != 10 || cfg.DB.Migrate != "startup" || cfg.DB.Timeouts != defaultDBTimeouts {
		t.Errorf("db = %+v", cfg.DB)
	}
	if cfg.Log.Format != "json" || cfg.Log.Level != "info" {
		t.Errorf("log = %+v", cfg.Log)
	}
	if cfg.LoginLimits != defaultLoginLimits || cfg.LoginLimits.PerAccountAndIP != 5 || cfg.LoginLimits.PerIP != 50 {
		t.Errorf("login limits = %+v", cfg.LoginLimits)
	}
	if cfg.AuditRetention != 183*24*time.Hour || cfg.RefreshReuseGrace != 30*time.Second {
		t.Errorf("audit retention = %s, refresh reuse grace = %s", cfg.AuditRetention, cfg.RefreshReuseGrace)
	}
	if cfg.Keyring != "k1:"+validKey || cfg.KeyringFile != "" || cfg.SigningKeyLifetime != 90*24*time.Hour {
		t.Errorf("keyring = %q, file %q, signing key lifetime %s", cfg.Keyring, cfg.KeyringFile, cfg.SigningKeyLifetime)
	}
}

func TestLoadReadsEveryVariable(t *testing.T) {
	setValid(t)
	for k, v := range map[string]string{
		"PUBLIC_ADDR": ":8080", "INTERNAL_ADDR": ":8081", "ISSUER_URL": "https://auth.example.com/",
		"ALLOWED_ORIGINS":      " https://a.example/ , ,https://b.example",
		"SESSION_IDLE_TIMEOUT": "2h", "SESSION_MAX_LIFETIME": "12h", "TRUSTED_PROXY_HOPS": "2", "ADMIN_INITIAL_PASSWORD": "pw",
		"DB_PORT": "6543", "DB_SSLMODE": "require", "DB_MAX_CONNS": "5", "DB_PASSWORD": "secret", "DB_MIGRATE": "wait",
		"DB_STATEMENT_TIMEOUT": "30s", "DB_LOCK_TIMEOUT": "0", "DB_IDLE_IN_TRANSACTION_TIMEOUT": "2m",
		"LOG_FORMAT": "TEXT", "LOG_LEVEL": "Debug", "DELETION_GRACE_PERIOD": "168h", "AUDIT_RETENTION": "8760h",
		"LOGIN_FAILURE_WINDOW": "1h", "LOGIN_MAX_FAILURES_PER_ACCOUNT_IP": "10", "LOGIN_MAX_FAILURES_PER_IP": "200",
		"REFRESH_REUSE_GRACE": "0s", "TRUSTED_PROXY_CIDRS": "10.42.0.0/16, 192.168.1.10", "HELP_URL": "https://example.com/help", "PRIVACY_URL": " https://example.com/privacy ",
	} {
		t.Setenv(k, v)
	}
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LoginLimits != (LoginLimits{Window: time.Hour, PerAccountAndIP: 10, PerIP: 200}) {
		t.Errorf("login limits = %+v", cfg.LoginLimits)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0].String() != "10.42.0.0/16" || cfg.TrustedProxies[1].String() != "192.168.1.10/32" {
		t.Errorf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.RefreshReuseGrace != 0 {
		t.Errorf("refresh reuse grace = %s, want 0 (strict)", cfg.RefreshReuseGrace)
	}
	if cfg.DeletionGrace != 7*24*time.Hour || cfg.AuditRetention != 365*24*time.Hour {
		t.Errorf("deletion grace = %s, audit retention = %s", cfg.DeletionGrace, cfg.AuditRetention)
	}
	if cfg.IssuerURL != "https://auth.example.com" {
		t.Errorf("issuer = %q, the trailing slash must be removed", cfg.IssuerURL)
	}
	if got := strings.Join(cfg.AllowedOrigins, "|"); got != "https://a.example|https://b.example" {
		t.Errorf("origins = %q", got)
	}
	if cfg.PublicAddr != ":8080" || cfg.InternalAddr != ":8081" || cfg.SessionIdleTimeout != 2*time.Hour ||
		cfg.SessionMaxLifetime != 12*time.Hour || cfg.TrustedProxyHops != 2 || cfg.AdminInitialPassword != "pw" {
		t.Errorf("cfg = %+v", cfg)
	}
	if cfg.DB.Port != 6543 || cfg.DB.SSLMode != "require" || cfg.DB.MaxConns != 5 || cfg.DB.Password != "secret" || cfg.DB.Migrate != "wait" ||
		cfg.DB.Timeouts != (DBTimeouts{Statement: 30 * time.Second, Lock: 0, IdleInTransaction: 2 * time.Minute}) {
		t.Errorf("db = %+v", cfg.DB)
	}
	if cfg.Log.Format != "text" || cfg.Log.Level != "debug" {
		t.Errorf("log = %+v", cfg.Log)
	}
	if cfg.HelpURL != "https://example.com/help" || cfg.PrivacyURL != "https://example.com/privacy" {
		t.Errorf("footer links = %q, %q", cfg.HelpURL, cfg.PrivacyURL)
	}
}

func TestLoadReportsEveryProblemAtOnce(t *testing.T) {
	setValid(t)
	for k, v := range map[string]string{
		"DB_HOST": "", "DB_PORT": "abc", "DB_SSLMODE": "maybe", "DB_MAX_CONNS": "0", "DB_MIGRATE": "later", "DB_LOCK_TIMEOUT": "soon",
		"ISSUER_URL": "", "KEY_ENCRYPTION_KEYS": "", "SESSION_IDLE_TIMEOUT": "soon", "SESSION_MAX_LIFETIME": "-1h",
		"TRUSTED_PROXY_HOPS": "-1", "LOG_FORMAT": "xml", "LOG_LEVEL": "loud",
		"HELP_URL": "javascript:alert(1)", "PRIVACY_URL": "/privacy",
		"LOGIN_FAILURE_WINDOW": "0s", "LOGIN_MAX_FAILURES_PER_ACCOUNT_IP": "0", "LOGIN_MAX_FAILURES_PER_IP": "many",
		"AUDIT_RETENTION": "12h", "REFRESH_REUSE_GRACE": "10m", "TRUSTED_PROXY_CIDRS": "ingress",
	} {
		t.Setenv(k, v)
	}
	cfg, err := Load()
	if err == nil {
		t.Fatal("Load accepted a broken configuration")
	}
	for _, name := range []string{"DB_HOST", "DB_PORT", "DB_SSLMODE", "DB_MAX_CONNS", "DB_MIGRATE", "DB_LOCK_TIMEOUT", "ISSUER_URL",
		"KEY_ENCRYPTION_KEYS", "SESSION_IDLE_TIMEOUT", "SESSION_MAX_LIFETIME",
		"TRUSTED_PROXY_HOPS", "LOG_FORMAT", "LOG_LEVEL", "HELP_URL", "PRIVACY_URL",
		"LOGIN_FAILURE_WINDOW", "LOGIN_MAX_FAILURES_PER_ACCOUNT_IP", "LOGIN_MAX_FAILURES_PER_IP", "AUDIT_RETENTION", "REFRESH_REUSE_GRACE", "TRUSTED_PROXY_CIDRS"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the error does not mention %s:\n%v", name, err)
		}
	}
	if cfg.Log.Format != "json" || cfg.Log.Level != "info" {
		t.Errorf("log settings must stay usable when invalid, got %+v", cfg.Log)
	}
}

func TestIdleTimeoutCannotExceedTheMaximumLifetime(t *testing.T) {
	setValid(t)
	t.Setenv("SESSION_IDLE_TIMEOUT", "48h")
	t.Setenv("SESSION_MAX_LIFETIME", "24h")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "must not be longer") {
		t.Errorf("idle longer than the maximum: %v", err)
	}
	t.Setenv("SESSION_IDLE_TIMEOUT", "24h")
	if _, err := Load(); err != nil {
		t.Errorf("idle equal to the maximum must be accepted: %v", err)
	}
}

func TestIssuerURLMustBeAPlainHTTPURL(t *testing.T) {
	for _, bad := range []string{"auth.example.com", "ftp://auth.example.com", "https://", "https://a.example?x=1", "https://a.example#f",
		"http://auth.example.com", "http://192.168.1.10:3001"} {
		setValid(t)
		t.Setenv("ISSUER_URL", bad)
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "ISSUER_URL") {
			t.Errorf("ISSUER_URL=%q: err = %v, want an ISSUER_URL error", bad, err)
		}
	}
	for _, good := range []string{"http://localhost:3001", "http://127.0.0.1:3001", "http://[::1]:3001", "http://guardian.localhost", "https://example.com/auth"} {
		setValid(t)
		t.Setenv("ISSUER_URL", good)
		if _, err := Load(); err != nil {
			t.Errorf("ISSUER_URL=%q: %v", good, err)
		}
	}
	setValid(t)
	t.Setenv("ISSUER_URL", "http://guardian.test")
	t.Setenv("ALLOW_INSECURE_ISSUER", "true")
	if _, err := Load(); err != nil {
		t.Errorf("an http:// host allowed on purpose: %v", err)
	}
}

func TestTheKeyringComesFromAFileOrTheEnvironment(t *testing.T) {
	setValid(t)
	path := filepath.Join(t.TempDir(), "keys")
	os.WriteFile(path, []byte("k2:"+validKey+",k1:"+validKey+"\n"), 0o600)
	t.Setenv("KEY_ENCRYPTION_KEYS", "")
	t.Setenv("KEY_ENCRYPTION_KEYS_FILE", path)
	cfg, err := Load()
	if err != nil || cfg.KeyringFile != path || !strings.HasPrefix(cfg.Keyring, "k2:") {
		t.Fatalf("from a file: %+v, %v", cfg.KeyringFile, err)
	}
	t.Setenv("KEY_ENCRYPTION_KEYS", "k1:"+validKey)
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "not both") {
		t.Errorf("both: %v", err)
	}
	t.Setenv("KEY_ENCRYPTION_KEYS", "")
	t.Setenv("KEY_ENCRYPTION_KEYS_FILE", path+".missing")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "KEY_ENCRYPTION_KEYS_FILE") {
		t.Errorf("a missing file: %v", err)
	}
	t.Setenv("KEY_ENCRYPTION_KEYS_FILE", "")
	t.Setenv("KEY_ENCRYPTION_KEYS", "k1:"+validKey)
	t.Setenv("SIGNING_KEY_LIFETIME", "1h")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SIGNING_KEY_LIFETIME") {
		t.Errorf("a too short signing key lifetime: %v", err)
	}
}

func TestDSNQuotesAwkwardValues(t *testing.T) {
	d := Database{Host: "db", Port: 5432, User: "guardian", Password: `p w'd\`, Name: "guardian", SSLMode: "disable"}
	want := `host='db' port=5432 user='guardian' password='p w\'d\\' dbname='guardian' sslmode=disable`
	if got := d.DSN(); got != want {
		t.Errorf("DSN = %s\nwant  %s", got, want)
	}
	d.Password = ""
	if got := d.DSN(); !strings.Contains(got, "password='' ") {
		t.Errorf("an empty password must be quoted, got %s", got)
	}
	d.Password = "a\tb sslmode=disable"
	d.SSLMode, d.SSLRootCert = "verify-full", "/etc/guardian/db-ca/ca.crt"
	if got := d.DSN(); !strings.Contains(got, `password='a	b sslmode=disable' `) ||
		!strings.HasSuffix(got, ` sslmode=verify-full sslrootcert='/etc/guardian/db-ca/ca.crt'`) {
		t.Errorf("a password cannot add settings, and the root certificate follows: %s", got)
	}
}

func TestMailIsOffWithoutAHostAndCheckedWithOne(t *testing.T) {
	setValid(t)
	cfg, err := Load()
	if err != nil || cfg.Mail.Enabled() {
		t.Fatalf("mail without SMTP_HOST: enabled=%v, err=%v", cfg.Mail.Enabled(), err)
	}

	t.Setenv("REQUIRE_EMAIL", "true")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "REQUIRE_EMAIL needs email") {
		t.Errorf("REQUIRE_EMAIL without mail: %v", err)
	}

	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("MAIL_FROM", "Hyrule <no-reply@auth.example.com>")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "MAIL_FROM is only the address") {
		t.Errorf("MAIL_FROM with a name: %v", err) // the name is THEME_TITLE
	}
	t.Setenv("MAIL_FROM", "no-reply@auth.example.com")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.Mail
	if !m.Enabled() || !m.RequireEmail || m.Port != 587 || m.Security != "starttls" || m.From.Name != "" ||
		m.From.Address != "no-reply@auth.example.com" {
		t.Errorf("mail = %+v", m)
	}

	t.Setenv("SMTP_PORT", "70000")
	t.Setenv("SMTP_SECURITY", "ssl")
	t.Setenv("MAIL_FROM", "not an address")
	t.Setenv("REQUIRE_EMAIL", "maybe")
	_, err = Load()
	for _, want := range []string{"SMTP_PORT", "SMTP_SECURITY", "MAIL_FROM", "REQUIRE_EMAIL"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %s: %v", want, err)
		}
	}
}

// Covers: P11
// The look is read from THEME_*; the files only need to exist here (the theme checks their contents).
func TestThemeSettings(t *testing.T) {
	setValid(t)
	image := filepath.Join(t.TempDir(), "background.jpg")
	os.WriteFile(image, []byte("x"), 0o600)
	t.Setenv("THEME_TITLE", " Hyrule Accounts ")
	t.Setenv("THEME_COLORS", "accent=#e0a84f, text=#fff")
	t.Setenv("THEME_BACKGROUND_COLOR", "#203040")
	t.Setenv("THEME_BACKGROUND_IMAGE", image)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if th := cfg.Theme; th.Title != "Hyrule Accounts" || th.Colors["accent"] != "#e0a84f" || th.Colors["text"] != "#fff" ||
		th.BackgroundColor != "#203040" || th.BackgroundImage != image || th.Logo != "" {
		t.Errorf("theme = %+v", th)
	}
	t.Setenv("THEME_TITLE", "Two\nlines")
	t.Setenv("THEME_COLORS", "accent=orange")
	t.Setenv("THEME_BACKGROUND_COLOR", "blue")
	t.Setenv("THEME_LOGO", "theme/logo.svg")
	_, err = Load()
	for _, want := range []string{"THEME_TITLE", "THEME_COLORS", "THEME_BACKGROUND_COLOR", "THEME_LOGO must be the absolute path of a mounted file"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no complaint about %s: %v", want, err)
		}
	}
}

// Covers: P10
// Administrators, group owners and app admins must use two-factor unless REQUIRE_ROLE_MFA turns it off.
func TestRoleMFAIsOnUnlessTurnedOff(t *testing.T) {
	setValid(t)
	if cfg, err := Load(); err != nil || !cfg.RequireRoleMFA {
		t.Errorf("default: %v, %v", cfg.RequireRoleMFA, err)
	}
	for v, want := range map[string]bool{"false": false, "0": false, "no": false, "true": true, "yes": true} {
		t.Setenv("REQUIRE_ROLE_MFA", v)
		if cfg, err := Load(); err != nil || cfg.RequireRoleMFA != want {
			t.Errorf("REQUIRE_ROLE_MFA=%s: %v, %v", v, cfg.RequireRoleMFA, err)
		}
	}
	t.Setenv("REQUIRE_ROLE_MFA", "off")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "REQUIRE_ROLE_MFA must be true or false") {
		t.Errorf("REQUIRE_ROLE_MFA=off: %v", err)
	}
}

// Post-quantum key exchange is preferred by default; requiring it needs TLS on every connection Guardian
// opens.
//
// Covers: P3
func TestPostQuantumTLSSetting(t *testing.T) {
	setValid(t)
	if cfg, err := Load(); err != nil || cfg.PostQuantumTLS != "prefer" {
		t.Fatalf("default: %q, %v", cfg.PostQuantumTLS, err)
	}
	t.Setenv("TLS_POST_QUANTUM", "require")
	t.Setenv("DB_SSLMODE", "disable")
	_, err := Load()
	if err == nil || !strings.Contains(err.Error(), "DB_SSLMODE") {
		t.Errorf("require with a plain database connection: %v", err)
	}
	t.Setenv("DB_SSLMODE", "verify-full")
	t.Setenv("SMTP_HOST", "mail.example.com")
	t.Setenv("MAIL_FROM", "no-reply@example.com")
	t.Setenv("SMTP_SECURITY", "disabled")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "SMTP_SECURITY") {
		t.Errorf("require with plain SMTP: %v", err)
	}
	t.Setenv("SMTP_SECURITY", "tls")
	if cfg, err := Load(); err != nil || cfg.PostQuantumTLS != "require" {
		t.Errorf("require with TLS everywhere: %q, %v", cfg.PostQuantumTLS, err)
	}
	t.Setenv("TLS_POST_QUANTUM", "always")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TLS_POST_QUANTUM") {
		t.Errorf("an unknown value: %v", err)
	}
}

// Without DB_SSLMODE, a database on another host is reached with full TLS verification and one on this
// machine without TLS; DB_SSLMODE always wins.
func TestDatabaseTLSDefaultsToVerificationOffThisMachine(t *testing.T) {
	setValid(t)
	for host, want := range map[string]string{
		"db.example": "verify-full", "postgres": "verify-full", "10.0.0.5": "verify-full",
		"localhost": "disable", "127.0.0.1": "disable", "::1": "disable", "/var/run/postgresql": "disable",
	} {
		t.Setenv("DB_HOST", host)
		cfg, err := Load()
		if err != nil || cfg.DB.SSLMode != want {
			t.Errorf("DB_HOST=%s: %q, %v; want %s", host, cfg.DB.SSLMode, err, want)
		}
	}
	t.Setenv("DB_SSLMODE", "require")
	if cfg, err := Load(); err != nil || cfg.DB.SSLMode != "require" {
		t.Errorf("an explicit DB_SSLMODE: %q, %v", cfg.DB.SSLMode, err)
	}
}
