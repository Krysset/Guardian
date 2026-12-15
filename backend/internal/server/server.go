// Package server wires Guardian together: it opens the database, loads the signing keys, builds the two

// HTTP routers and runs them until the context is cancelled.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"guardian/internal/account"
	"guardian/internal/api"
	"guardian/internal/auth"
	"guardian/internal/config"
	"guardian/internal/httpx"
	"guardian/internal/internalapi"
	"guardian/internal/mail"
	"guardian/internal/oidc"
	"guardian/internal/passkey"
	"guardian/internal/settings"
	db "guardian/internal/store"
	"guardian/internal/theme"
	"guardian/internal/web"
)

// Migrate connects to the database, applies pending migrations, grants DB_MIGRATE_GRANT_TO its rights and
// returns. It backs "guardian migrate", which the chart runs in an init container before each backend pod
// starts (with DB_MIGRATE=startup, starting the server migrates too).
func Migrate(ctx context.Context, cfg config.Config) error {
	cfg.DB.Migrate = "startup" // this command is what applies them
	conn, err := db.Open(ctx, cfg.DB.ForMaintenance())
	if err != nil || cfg.DB.GrantTo == "" {
		return err
	}
	return db.GrantRuntimeRole(ctx, conn, cfg.DB.GrantTo)
}

// warnIfSuperuser logs a warning when Guardian's database role is a superuser (docs/INSTALL.md: give it a
// role that owns its database and nothing more). It does not stop Guardian.
func warnIfSuperuser(ctx context.Context) {
	if super, err := db.IsSuperuser(ctx); err == nil && super {
		slog.Warn("Guardian's database role is a Postgres superuser; it needs only to own its database. " +
			"A superuser can also run commands on the database server, so a database bug would reach further. " +
			"See docs/INSTALL.md, \"Securing the installation\".")
	}
}

// Run starts Guardian and blocks until ctx is cancelled or a listener fails.
func Run(ctx context.Context, cfg config.Config) error {
	// Connect and apply pending migrations up front. This waits for the database, until ctx is cancelled.
	if _, err := db.Open(ctx, cfg.DB); err != nil {
		return err
	}
	warnIfSuperuser(ctx)

	if err := UseKeyring(ctx, cfg); err != nil {
		return err
	}
	keys, err := auth.LoadKeys(ctx)
	if err != nil {
		return fmt.Errorf("load signing keys: %w", err)
	}
	schedule := auth.DefaultSchedule
	schedule.Lifetime = cfg.SigningKeyLifetime
	auth.MaintainKeys(ctx, keys, schedule, cfg.KeyringFile) // re-encrypts and sets the metrics at once
	auth.RunKeyMaintenance(ctx, keys, schedule, cfg.KeyringFile)
	look, err := theme.Build(cfg.Theme)
	if err != nil {
		return fmt.Errorf("theme: %w", err)
	}
	Configure(cfg, keys)
	ApplyTheme(look, cfg)
	if cfg.TrustedProxyHops > 0 && len(cfg.TrustedProxies) == 0 {
		slog.WarnContext(ctx, "TRUSTED_PROXY_HOPS is set without TRUSTED_PROXY_CIDRS: X-Forwarded-For is believed from any "+
			"peer, so anything that reaches Guardian directly can choose the address its rate limits count")
	}
	if m := cfg.Mail; m.Enabled() {
		from := *m.From
		from.Name = look.Title
		mail.Configure(mail.SMTP{Host: m.Host, Port: m.Port, Username: m.Username, Password: m.Password,
			Security: m.Security, From: from})
	} else {
		slog.WarnContext(ctx, "email is off (no SMTP_HOST): sign-up has no email field and only administrators can reset passwords")
	}
	if err := BootstrapAdmin(ctx, cfg.AdminInitialPassword); err != nil {
		return err
	}
	httpx.RegisterDBMetrics(schedule.Lifetime)
	db.StartMaintenance(ctx)
	account.StartSummaries(ctx)

	// Two listeners: the public one goes through the ingress; the internal one (metrics and probes) is only exposed as a ClusterIP Service and protected by a NetworkPolicy.
	public := newServer(cfg.PublicAddr, PublicRouter())
	internal := newServer(cfg.InternalAddr, InternalRouter())

	errs := make(chan error, 2)
	go func() { errs <- public.ListenAndServe() }()
	go func() { errs <- internal.ListenAndServe() }()
	slog.InfoContext(ctx, "Guardian ready", "version", Version, "public", public.Addr, "internal", internal.Addr, "issuer", httpx.Issuer())

	var runErr error
	select {
	case <-ctx.Done():
		slog.InfoContext(ctx, "shutting down")
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			runErr = fmt.Errorf("listener failed: %w", err)
		}
	}
	// Kubernetes sends SIGTERM on rollouts. In this order:
	//  1. readiness fails, and new requests keep being served for drainDelay while load balancers and
	//     kube-proxy notice the pod is going (they take a few seconds);
	//  2. the listeners stop taking connections, and requests in flight get up to 15 seconds to finish;
	//  3. emails still queued get up to 10 seconds to go out (a reset link must not be lost).
	// The chart's terminationGracePeriodSeconds (45) covers all three.
	internalapi.Drain()
	if runErr == nil && drainDelay > 0 {
		slog.InfoContext(ctx, "draining before shutdown", "delay", drainDelay.String())
		time.Sleep(drainDelay)
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := public.Shutdown(shutdownCtx); err != nil {
		slog.WarnContext(ctx, "requests were still running when the public listener stopped", "error", err)
	}
	internal.Shutdown(shutdownCtx)
	mailCtx, cancelMail := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelMail()
	// What handlers left running (a reset link being made) may still queue an email: first that, then the
	// queue.
	if err := account.WaitBackground(mailCtx); err != nil {
		slog.WarnContext(ctx, "work after answers was still running at shutdown", "error", err)
	}
	if err := mail.Wait(mailCtx); err != nil {
		slog.WarnContext(ctx, "emails were still queued at shutdown and are lost", "error", err)
	}
	slog.InfoContext(ctx, "stopped")
	return runErr
}

// drainDelay is how long Guardian keeps serving after SIGTERM, with readiness failing, before it stops
// taking connections.
var drainDelay = 5 * time.Second

// UseKeyring parses the configured keyring and makes it the encryption keyring. It refuses one that lacks
// a key the stored values need: Guardian would fail to decrypt its signing keys or authenticator apps.
func UseKeyring(ctx context.Context, cfg config.Config) error {
	ring, err := auth.ParseKeyring(cfg.Keyring)
	if err != nil {
		return fmt.Errorf("the encryption keyring: %w", err)
	}
	if err := auth.CheckKeyring(ctx, ring); err != nil {
		return err
	}
	auth.SetKeyring(ring)
	return nil
}

// Version is the release this binary was built from, set by the release build
// (-ldflags "-X guardian/internal/server.Version=1.2.3"); "dev" otherwise. /metrics shows it as
// guardian_build_info{version}.
var Version = "dev"

var buildInfo = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Namespace: "guardian", Name: "build_info", Help: "Always 1; the version label says which release is running.",
}, []string{"version"})

func init() { buildInfo.WithLabelValues(Version).Set(1) }

// ApplyTheme makes look the look of the pages and emails, and its title the name authenticator apps show.
func ApplyTheme(look *theme.Theme, cfg config.Config) {
	web.SetTheme(look)
	mail.SetSite(mail.Site{Name: look.Title, Host: issuerHost(cfg.IssuerURL), Colors: look.Email})
}

// Configure makes cfg the settings every package reads (package settings) and sets up what is built from
// them: the WebAuthn relying party and the signing keys. Call it once at startup, before serving; the
// configuration is already validated. The e2e tests call it too.
func Configure(cfg config.Config, keys *auth.Keys) {
	settings.Set(cfg)
	if err := passkey.Configure(cfg.IssuerURL, cfg.AllowedOrigins, settings.Title()); err != nil {
		slog.Error("security keys and passkeys are off", "error", err)
	}
	oidc.SetKeys(keys)
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// Guardian's own URLs and cookies are short; 64 KiB leaves room for long authorization requests
		// without letting each request hold a megabyte of headers.
		MaxHeaderBytes: 64 << 10,
		ReadTimeout:    30 * time.Second,
		WriteTimeout:   30 * time.Second,
		IdleTimeout:    120 * time.Second,
	}
}

// PublicRouter serves browsers and apps: sign-in pages, the OIDC endpoints and /api/v1.
func PublicRouter() http.Handler {
	r := chi.NewRouter()
	// No request logger on purpose: it would log authorization codes found in query strings. Trace first, so
	// everything after it (a panic too) is logged under the request's trace id; Metrics before Recover, so a
	// panic's 500 is counted.
	r.Use(httpx.Trace, httpx.Metrics("public"), httpx.Recover, httpx.HSTS, httpx.MaxBody, httpx.FinishChanges)
	oidc.Mount(r) // /authorize /consent /token /revoke /userinfo /logout /jwks.json /.well-known/...
	web.Mount(r)  // / /login /signup /password /static/
	r.Mount("/api/v1", api.Router())
	r.NotFound(web.NotFoundHandler)
	return r
}

// InternalRouter serves /metrics, /healthz and /readyz. It must only be reachable in the cluster.
func InternalRouter() http.Handler {
	return internalapi.Router()
}

// BootstrapAdmin gives the seeded admin account its first password (the schema script can't hash one).
// It uses the given password, or generates one and logs it once. It does nothing once the admin has a password.
// A given password must follow the same rule as every other (account.PasswordProblem), but only while it is
// still to be used: once the admin has a password, ADMIN_INITIAL_PASSWORD is ignored.
func BootstrapAdmin(ctx context.Context, password string) error {
	// Usually the admin has a password already: then nothing is hashed (a hash costs 64 MiB at every start).
	unset, err := db.AdminPasswordUnset(ctx)
	if err != nil || !unset {
		return err
	}
	generated := false
	if password != "" {
		if msg := account.PasswordProblem(password, "admin"); msg != "" {
			return fmt.Errorf("ADMIN_INITIAL_PASSWORD cannot be the first admin's password: %s", msg)
		}
	}
	if password == "" {
		p, err := auth.RandomToken(18)
		if err != nil {
			return err
		}
		password, generated = p, true
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	set, err := db.SetAdminPasswordIfUnset(ctx, hash)
	if err != nil {
		return fmt.Errorf("set the initial admin password: %w", err)
	}
	if set && generated {
		// Logged on purpose, once: there is no other way to learn a generated password.
		slog.Warn("initial admin password generated; it is shown only once, change it after signing in", "password", password)
	}
	return nil
}

func issuerHost(issuer string) string {
	if u, err := url.Parse(issuer); err == nil {
		return u.Host
	}
	return ""
}
