// Command guardian runs the Guardian server.
//
//	guardian            start the server (the default)
//	guardian serve      the same
//	guardian migrate    apply pending database migrations, then exit
//	guardian backup     write an encrypted backup to stdout (see backup.go)
//	guardian restore    restore a backup into a new installation
//	guardian deletions  export the deletion log (ids of erased accounts), for restores
//	guardian apps       create an app from a file (see apps.go)
//	guardian keys       signing keys and the encryption keyring (see keys.go)
//	guardian mfa        reset-totp --all, after a keyring key leaked
//	guardian version    print the version
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	// Time zone data inside the binary: emails show times in each account's zone, and the image has none.
	_ "time/tzdata"

	"github.com/joho/godotenv"

	"guardian/internal/config"
	"guardian/internal/server"
	"guardian/internal/settings"
	"guardian/internal/tlspolicy"
	"guardian/internal/trace"
)

func main() {
	command := "serve"
	if len(os.Args) > 1 {
		command = os.Args[1]
	}

	if command == "version" {
		fmt.Println(server.Version)
		return
	}

	// .env is optional: in containers the variables are injected directly.
	envErr := godotenv.Load()
	// Before anything hashes a password: keep Go's garbage under the container's memory limit.
	server.SetMemoryLimit()

	if command == "keys" || command == "mfa" {
		os.Exit(runKeysCommand(context.Background(), os.Args[1:], os.Stdout, os.Stderr, func() (config.Config, error) {
			cfg, err := loadConfig()
			slog.SetDefault(newLogger(cfg.Log, os.Stderr))
			return cfg, err
		}))
	}
	if command == "apps" {
		os.Exit(runAppsCommand(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr, func() (config.Config, error) {
			cfg, err := loadConfig()
			slog.SetDefault(newLogger(cfg.Log, os.Stderr))
			return cfg, err
		}))
	}
	if command == "backup" || command == "restore" || command == "deletions" {
		// stdout carries the backup, so log lines go to stderr.
		os.Exit(runBackupCommand(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, func() (config.Config, error) {
			cfg, err := loadConfig()
			slog.SetDefault(newLogger(cfg.Log, os.Stderr))
			return cfg, err
		}))
	}
	if len(os.Args) > 2 || (command != "serve" && command != "migrate") {
		fmt.Fprintln(os.Stderr, "usage: guardian [serve|migrate|apps|backup|restore|deletions|keys|mfa|version]")
		os.Exit(2)
	}

	cfg, err := loadConfig()
	slog.SetDefault(newLogger(cfg.Log, os.Stdout))
	if envErr != nil {
		slog.Debug("no .env file loaded", "error", envErr)
	}
	if err != nil {
		// Load joins every problem it found; log one line for each.
		for _, p := range flatten([]error{err}) {
			slog.Error("invalid configuration", "problem", p.Error())
		}
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if command == "migrate" {
		err = server.Migrate(ctx, cfg)
	} else {
		err = server.Run(ctx, cfg)
	}
	if errors.Is(err, context.Canceled) {
		// Asked to stop before startup finished, for example while waiting for the database.
		slog.Info("stopped during startup")
		return
	}
	if err != nil {
		slog.Error("Guardian stopped with an error", "command", command, "error", err)
		os.Exit(1)
	}
}

func newLogger(cfg config.Log, w io.Writer) *slog.Logger {
	level := slog.LevelInfo
	switch cfg.Level {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	// LogHandler adds the trace id of the request a line was logged for (httpx.Trace).
	if cfg.Format == "text" {
		return slog.New(trace.LogHandler{Handler: slog.NewTextHandler(w, opts)})
	}
	return slog.New(trace.LogHandler{Handler: slog.NewJSONHandler(w, opts)})
}

// flatten expands joined errors, so nested lists of problems become one flat list.
func flatten(errs []error) []error {
	var out []error
	for _, e := range errs {
		if joined, ok := e.(interface{ Unwrap() []error }); ok {
			out = append(out, flatten(joined.Unwrap())...)
		} else {
			out = append(out, e)
		}
	}
	return out
}

// loadConfig reads the configuration and applies what every command needs before it connects anywhere:
// the TLS key exchange (TLS_POST_QUANTUM).
func loadConfig() (config.Config, error) {
	cfg, err := config.Load()
	if err == nil {
		// Every command runs with the installation's settings (the issuer in emails' links, retention, ...).
		settings.Set(cfg)
		err = tlspolicy.Configure(cfg.PostQuantumTLS)
	}
	return cfg, err
}
