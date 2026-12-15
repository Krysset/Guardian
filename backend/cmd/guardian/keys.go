package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"guardian/internal/auth"
	"guardian/internal/backup"
	"guardian/internal/config"
	"guardian/internal/mail"
	db "guardian/internal/store"
	"guardian/internal/theme"
)

// The runbook commands for keys (docs/INSTALL.md, "Keys"):
//
//	guardian keys list                        the signing keys and their stages, and the keyring
//	guardian keys rotate                      publish a new signing key now; it signs after an hour
//	guardian keys rotate --now --revoke-current   the emergency path: a new key signs at once, the old one is withdrawn
//	guardian keys reencrypt                   move every encrypted value to the keyring's first key now
//	guardian mfa reset-totp --all             remove every authenticator app (after a keyring key leaked)
//
// Like backup and restore, the changing ones are dry runs without --execute and need --reason; the
// emergency rotation and the reset also need --confirm with the issuer host. Each run is audited.

// keysUsage names the algorithms from db.SigningAlgs, so a new one is never left out.
var keysUsage = strings.ReplaceAll(`usage:
  guardian keys list
  guardian keys rotate [--alg RS256|ES256] [--execute --reason TEXT]
  guardian keys rotate --now --revoke-current [--alg RS256|ES256] [--execute --reason TEXT --confirm HOST]
  guardian keys reencrypt [--execute --reason TEXT]
  guardian mfa reset-totp --all [--execute --reason TEXT --confirm HOST]

Without --execute, the commands only show what they would do. See docs/INSTALL.md, "Keys".`, "RS256|ES256", strings.Join(db.SigningAlgs, "|"))

func runKeysCommand(ctx context.Context, args []string, stdout, stderr io.Writer, loadConfig func() (config.Config, error)) int {
	c := cli{stderr, keysUsage}
	if len(args) < 2 {
		return c.usage("")
	}
	command := args[0] + " " + args[1]
	fs := newFlags(command)
	var (
		ch             change
		now, revoke    bool
		all            bool
		alg            string
		run            func(cfg config.Config, ring *auth.Keyring) int
		destructiveRun bool
	)
	switch command {
	case "keys list":
		run = func(_ config.Config, ring *auth.Keyring) int { return listKeys(ctx, stdout, ring) }
	case "keys rotate":
		fs.BoolVar(&now, "now", false, "")
		fs.BoolVar(&revoke, "revoke-current", false, "")
		fs.StringVar(&alg, "alg", "", "")
		ch.flags(fs, true)
		run = func(_ config.Config, _ *auth.Keyring) int { return rotateKeys(ctx, c, ch, now, algsFor(alg)) }
	case "keys reencrypt":
		ch.flags(fs, true)
		run = func(_ config.Config, ring *auth.Keyring) int { return reencrypt(ctx, c, ch, ring) }
	case "mfa reset-totp":
		fs.BoolVar(&all, "all", false, "")
		ch.flags(fs, true)
		destructiveRun = true
		run = func(cfg config.Config, _ *auth.Keyring) int { return resetAllTOTP(ctx, c, ch, cfg) }
	default:
		return c.usage("unknown command: " + command)
	}
	if err := fs.Parse(args[2:]); err != nil {
		return c.usage(err.Error())
	}
	switch {
	case fs.NArg() > 0:
		return c.usage("unexpected arguments: " + strings.Join(fs.Args(), " "))
	case now != revoke:
		return c.usage("the emergency path takes both --now and --revoke-current")
	case alg != "" && !slices.Contains(db.SigningAlgs, alg):
		return c.usage("--alg must be one of " + strings.Join(db.SigningAlgs, ", "))
	case command == "mfa reset-totp" && !all:
		return c.usage("reset-totp only works on every account: add --all (one account is reset in the admin area)")
	}
	if msg := ch.problem(); msg != "" {
		return c.usage(msg)
	}

	cfg, err := loadConfig()
	if err != nil {
		return c.fail(fmt.Errorf("invalid configuration: %w", err))
	}
	if now || destructiveRun {
		if err := ch.confirmed(cfg); err != nil {
			return c.fail(err)
		}
	}
	_, ring, err := connect(cfg)
	if err != nil {
		return c.fail(err)
	}
	return run(cfg, ring)
}

// algsFor is the algorithm --alg names, or every algorithm without it.
func algsFor(alg string) []string {
	if alg == "" {
		return db.SigningAlgs
	}
	return []string{alg}
}

// reencrypt moves every encrypted value to the keyring's first key (keys reencrypt).
func reencrypt(ctx context.Context, c cli, ch change, ring *auth.Keyring) int {
	counts, err := auth.ValuesPerKey(ctx) // connect checked the keyring opens them
	if err != nil {
		return c.fail(err)
	}
	left := 0
	for id, n := range counts {
		if id != ring.Primary().ID {
			left += n
		}
	}
	// Only once every running replica encrypts with this key too: otherwise one still on the old key
	// would move the values back, and removing the old key then would break it.
	replicas, err := db.ReplicaPrimaryKeys(ctx)
	if err != nil {
		return c.fail(err)
	}
	var behind []string
	for replica, key := range replicas {
		if key != ring.Primary().ID {
			behind = append(behind, replica+" ("+key+")")
		}
	}
	if len(behind) > 0 {
		sort.Strings(behind)
		fmt.Fprintf(c.stderr, "Not yet: these replicas still encrypt with another key: %s. Wait a minute for the Secret to reach them, then try again.\n", strings.Join(behind, ", "))
		return 1
	}
	if !ch.execute {
		fmt.Fprintf(c.stderr, "Dry run: %d values would move to key %s. Guardian also does this by itself every minute.\n", left, ring.Primary().ID)
		return 0
	}
	n, err := auth.Reencrypt(ctx)
	if err != nil {
		return c.fail(err)
	}
	ch.audit(ctx, "keyring.reencrypted", map[string]any{"values": n, "key_id": ring.Primary().ID})
	fmt.Fprintf(c.stderr, "Re-encrypted %d values with key %s.\n", n, ring.Primary().ID)
	return 0
}

// rotateKeys publishes a new signing key for each algorithm (keys rotate), or with now makes it sign at
// once and withdraws the current one (the emergency path).
func rotateKeys(ctx context.Context, c cli, ch change, now bool, algs []string) int {
	actives, err := db.GetActiveSigningKeys(ctx)
	if err != nil {
		return c.fail(err)
	}
	current := map[string]string{}
	for _, k := range actives {
		current[k.Alg] = k.KID
	}
	if !ch.execute {
		for _, a := range algs {
			if now {
				fmt.Fprintf(c.stderr, "Dry run: a new %s key would sign at once, and the current one, %s, would be withdrawn at once.\n", a, current[a])
			} else {
				fmt.Fprintf(c.stderr, "Dry run: a new %s key would be published now and sign in about an hour; %s would then retire.\n", a, current[a])
			}
		}
		if now {
			fmt.Fprint(c.stderr, "Tokens a withdrawn key signed stop verifying wherever Guardian's keys are fetched again; apps that cache\n"+
				"them keep accepting such tokens until their cache expires. Restart or refresh the apps afterwards.\n")
		}
		return 0
	}
	for _, a := range algs {
		k, err := auth.NewSigningKey(a)
		if err != nil {
			return c.fail(err)
		}
		if now {
			retired, err := db.EmergencyRotate(ctx, k)
			if err != nil {
				return c.fail(err)
			}
			ch.audit(ctx, "signing_key.revoked", map[string]any{"kid": k.KID, "alg": a, "retired": retired, "by": "emergency"})
			fmt.Fprintf(c.stderr, "%s key %s signs now; withdrawn: %s.\n", a, k.KID, strings.Join(retired, ", "))
			continue
		}
		if err := db.AddPendingSigningKey(ctx, k); errors.Is(err, db.ErrKeyPending) {
			fmt.Fprintf(c.stderr, "A new %s key is already pending; it signs within the hour.\n", a)
			continue
		} else if err != nil {
			return c.fail(err)
		}
		ch.audit(ctx, "signing_key.created", map[string]any{"kid": k.KID, "alg": a, "by": "hand"})
		fmt.Fprintf(c.stderr, "%s key %s is published and signs in about an hour; %s then retires.\n", a, k.KID, current[a])
	}
	if now {
		fmt.Fprint(c.stderr, "Every replica follows within a minute. Now restart or refresh the apps, so they drop the withdrawn keys\n"+
			"from their caches.\n")
	}
	return 0
}

// resetAllTOTP removes every authenticator app and emails the accounts (mfa reset-totp --all).
func resetAllTOTP(ctx context.Context, c cli, ch change, cfg config.Config) int {
	accounts, err := db.TOTPAccounts(ctx)
	if err != nil {
		return c.fail(err)
	}
	if !ch.execute {
		fmt.Fprintf(c.stderr, "Dry run: %d accounts would lose their authenticator app, and be emailed. Security keys stay, and\n"+
			"so do the recovery codes of accounts that keep one. Administrators and group owners without a key set\n"+
			"two-factor up again at their next sign-in.\n", len(accounts))
		return 0
	}
	if m := cfg.Mail; m.Enabled() {
		from, look := *m.From, theme.EmailFor(cfg.Theme)
		from.Name = look.Title
		mail.Configure(mail.SMTP{Host: m.Host, Port: m.Port, Username: m.Username, Password: m.Password,
			Security: m.Security, From: from})
		mail.SetSite(mail.Site{Name: look.Title, Host: backup.IssuerHost(cfg.IssuerURL), Colors: look.Email})
	}
	n, err := db.RemoveAllTOTP(ctx)
	if err != nil {
		return c.fail(err)
	}
	ch.audit(ctx, "mfa.reset_all", map[string]any{"accounts": len(accounts), "removed": n})
	emailed := 0
	for _, a := range accounts {
		if a.Email != "" {
			mail.Enqueue(context.Background(), mail.TwoFactorResetForAll(a.Email, ch.reason, time.Now(), a.Zoneinfo))
			emailed++
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := mail.Wait(ctx); err != nil {
		fmt.Fprintln(c.stderr, "warning: not every email was sent in time")
	}
	fmt.Fprintf(c.stderr, "Removed the authenticator apps of %d accounts; %d were emailed.\n", len(accounts), emailed)
	return 0
}

func listKeys(ctx context.Context, w io.Writer, ring *auth.Keyring) int {
	keys, err := db.ListSigningKeys(ctx)
	if err != nil {
		fmt.Fprintln(w, "error:", err)
		return 1
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SIGNING KEY\tALG\tSTAGE\tCREATED\tSIGNS FROM\tUNPUBLISHED FROM")
	day := func(t *time.Time) string {
		if t == nil {
			return "-"
		}
		return t.UTC().Format("2006-01-02 15:04")
	}
	for _, k := range keys {
		until := k.RetireAt
		if k.RetiredAt != nil {
			until = k.RetiredAt
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", k.KID, k.Alg, k.Status, day(&k.CreatedAt), day(k.ActivatedAt), day(until))
	}
	tw.Flush()
	counts, err := auth.ValuesPerKey(ctx)
	if err != nil {
		fmt.Fprintln(w, "error:", err)
		return 1
	}
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "KEYRING KEY\tFINGERPRINT\tROLE\tVALUES")
	for i, k := range ring.Keys() {
		role := "decrypts"
		if i == 0 {
			role = "encrypts"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\n", k.ID, k.Fingerprint(), role, counts[k.ID])
		delete(counts, k.ID)
	}
	for id, n := range counts {
		fmt.Fprintf(tw, "%s\t(missing)\t-\t%d\n", id, n)
	}
	tw.Flush()
	return 0
}
