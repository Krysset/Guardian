package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"guardian/internal/auth"
	"guardian/internal/backup"
	"guardian/internal/config"
	db "guardian/internal/store"
)

// What the runbook commands (keys, mfa, backup, restore, deletions) share: how they report, the rules for
// a change (a dry run without --execute; --reason with it; --confirm with the issuer host for the
// destructive ones), and the steps before the work (configuration, database, keyring).

// cli reports for one command family: errors exit 1, usage mistakes 2 with the family's usage text.
type cli struct {
	stderr    io.Writer
	usageText string
}

func (c cli) fail(err error) int {
	fmt.Fprintln(c.stderr, "error:", err)
	return 1
}

func (c cli) usage(msg string) int {
	if msg != "" {
		fmt.Fprintln(c.stderr, msg)
	}
	fmt.Fprintln(c.stderr, c.usageText)
	return 2
}

// change holds the flags of a command that changes something.
type change struct {
	execute         bool
	reason, confirm string
}

// flags registers --execute and --reason, and --confirm when the command can be destructive.
func (ch *change) flags(fs *flag.FlagSet, confirm bool) {
	fs.BoolVar(&ch.execute, "execute", false, "")
	fs.StringVar(&ch.reason, "reason", "", "")
	if confirm {
		fs.StringVar(&ch.confirm, "confirm", "", "")
	}
}

// problem is what is wrong with the flags before anything is loaded: --execute needs a --reason.
func (ch change) problem() string {
	if ch.execute && strings.TrimSpace(ch.reason) == "" {
		return "--reason is required with --execute: it goes into the audit log"
	}
	return ""
}

// confirmed checks --confirm against this installation's issuer host, for a destructive change that runs.
func (ch change) confirmed(cfg config.Config) error {
	if host := backup.IssuerHost(cfg.IssuerURL); ch.execute && ch.confirm != host {
		return fmt.Errorf("--confirm must be this installation's issuer host, %q", host)
	}
	return nil
}

// audit records what the command did, with how (the command line) and why (--reason).
func (ch change) audit(ctx context.Context, event string, meta map[string]any) {
	e := ch.event(event, meta)
	db.Audit(ctx, e.Event, "", "", "", e.Meta)
}

// event is the audit entry for a change the store writes in its own transaction.
func (ch change) event(event string, meta map[string]any) db.AuditEvent {
	meta["via"], meta["reason"] = "cli", ch.reason
	return db.Event(event, "", "", "", meta)
}

// newFlags is a flag set that reports nothing itself: parse errors go through cli.usage.
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

// connect opens the database (waiting up to 30 s), with the limits for maintenance rather than requests
// (a backup holds its transaction open while it writes), and sets the keyring from the configuration.
func connect(cfg config.Config) (*sql.DB, *auth.Keyring, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := db.Open(ctx, cfg.DB.ForMaintenance())
	if err != nil {
		return nil, nil, err
	}
	ring, err := auth.ParseKeyring(cfg.Keyring)
	if err != nil {
		return nil, nil, fmt.Errorf("the encryption keyring: %w", err)
	}
	// As the server does at startup: a keyring that cannot open what is stored would have a command write
	// values (a new signing key, a backup's secrets) that the server could not read.
	if err := auth.CheckKeyring(ctx, ring); err != nil {
		return nil, nil, fmt.Errorf("the encryption keyring: %w", err)
	}
	auth.SetKeyring(ring)
	return conn, ring, nil
}
