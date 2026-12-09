package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"guardian/internal/auth"
	"guardian/internal/backup"
	"guardian/internal/config"
	"guardian/internal/s3"
	db "guardian/internal/store"
)

// The backup commands write data to stdout and everything meant for people to stderr, so that
// `kubectl exec ... -- guardian backup ... > file` captures only the backup.

const backupUsage = `usage:
  guardian backup [--execute --reason TEXT] (--recipient KEY ... | --recipients-file FILE) [--without-audit]
                  [--out FILE | --out-dir DIR [--keep N] | --s3 [--keep N]]
  guardian backup list --s3
  guardian backup download --s3 [--out FILE] [latest|NAME|deletions]
  guardian backup verify [--identity-file FILE] [FILE|-]
  guardian backup decrypt --identity-file FILE [--out FILE] [FILE|-]
  guardian restore [--execute --reason TEXT --confirm HOST] [--identity-file FILE] [--allow-other-issuer] [--allow-unsigned]
                   [--apply-deletions FILE|-|s3] [FILE|- | --from-s3 NAME|latest]
  guardian deletions export [--out FILE]

Without --execute, backup and restore only show what they would do. --s3 and --from-s3 use the S3 store in
BACKUP_S3_NAME, _ENDPOINT, _REGION, _BUCKET, _PREFIX, _PATH_STYLE, _STORAGE_CLASS, _ACCESS_KEY_ID and
_SECRET_ACCESS_KEY. See docs/INSTALL.md, "Backup and restore".`

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// backupFlags are the flags of the backup, restore and deletions commands.
type backupFlags struct {
	change
	withoutAudit, otherIssuer   bool
	unsigned                    bool
	recipientsFile, out, outDir string
	identityFile, deletionsFile string
	// The times in the names of a backup and a deletion log chosen as the newest (--from-s3 latest,
	// --apply-deletions s3): their signed times must not be older.
	namedAt, deletionsNamedAt time.Time
	recipients                listFlag
	keep                      int
	s3, fromS3                string    // --s3 (as "on"), --from-s3 NAME
	identities                io.Reader // read from identityFile
	in                        io.Reader // the file named on the command line, or stdin
	fileNamed                 bool      // a file other than - was named
}

// runBackupCommand runs `guardian backup ...` or `guardian restore ...` and returns the exit code.
func runBackupCommand(args []string, stdin io.Reader, stdout, stderr io.Writer, loadConfig func() (config.Config, error)) int {
	c := cli{stderr, backupUsage}
	command, args := args[0], args[1:]
	if command == "backup" && len(args) > 0 && (args[0] == "verify" || args[0] == "decrypt" || args[0] == "list" || args[0] == "download") {
		command, args = "backup "+args[0], args[1:]
	}
	if command == "deletions" {
		if len(args) == 0 || args[0] != "export" {
			return c.usage("")
		}
		command, args = "deletions export", args[1:]
	}
	fs := newFlags(command)
	var f backupFlags
	switch command {
	case "backup":
		f.change.flags(fs, false)
		fs.Var(&f.recipients, "recipient", "")
		fs.StringVar(&f.recipientsFile, "recipients-file", "", "")
		fs.BoolVar(&f.withoutAudit, "without-audit", false, "")
		fs.StringVar(&f.out, "out", "", "")
		fs.StringVar(&f.outDir, "out-dir", "", "")
		fs.IntVar(&f.keep, "keep", 0, "")
		fs.BoolFunc("s3", "", func(string) error { f.s3 = "on"; return nil })
	case "backup list":
		fs.BoolFunc("s3", "", func(string) error { f.s3 = "on"; return nil })
	case "backup download":
		fs.BoolFunc("s3", "", func(string) error { f.s3 = "on"; return nil })
		fs.StringVar(&f.out, "out", "", "")
	case "backup verify":
		fs.StringVar(&f.identityFile, "identity-file", "", "")
	case "backup decrypt":
		fs.StringVar(&f.identityFile, "identity-file", "", "")
		fs.StringVar(&f.out, "out", "", "")
	case "restore":
		f.change.flags(fs, true)
		fs.StringVar(&f.identityFile, "identity-file", "", "")
		fs.BoolVar(&f.otherIssuer, "allow-other-issuer", false, "")
		fs.BoolVar(&f.unsigned, "allow-unsigned", false, "")
		fs.StringVar(&f.deletionsFile, "apply-deletions", "", "")
		fs.StringVar(&f.fromS3, "from-s3", "", "")
	case "deletions export":
		fs.StringVar(&f.out, "out", "", "")
	}
	if err := fs.Parse(args); err != nil {
		return c.usage(err.Error())
	}
	rest := fs.Args()
	if f.outDir != "" && (f.out != "" || !f.execute) {
		return c.usage("--out-dir needs --execute, and not --out")
	}
	if f.s3 != "" && command == "backup" && (f.out != "" || f.outDir != "" || !f.execute) {
		return c.usage("--s3 needs --execute, and not --out or --out-dir")
	}
	if f.keep < 0 || (f.keep > 0 && f.outDir == "" && f.s3 == "") {
		return c.usage("--keep needs --out-dir or --s3 and a number of backups to keep")
	}
	if (command == "backup list" || command == "backup download") && f.s3 == "" {
		return c.usage(command + " works on an S3 store: --s3")
	}
	wantsFile := command != "backup" && command != "deletions export" && command != "backup list" && command != "backup download" && f.fromS3 == ""
	if command == "backup download" {
		if len(rest) > 1 {
			return c.usage("unexpected arguments: " + strings.Join(rest[1:], " "))
		}
		f.fromS3 = "latest"
		if len(rest) == 1 {
			f.fromS3, rest = rest[0], nil
		}
	}
	if f.deletionsFile == "s3" && f.fromS3 == "" {
		return c.usage("--apply-deletions s3 takes the newest deletion log from the store of --from-s3")
	}
	if (!wantsFile && len(rest) > 0) || len(rest) > 1 {
		if f.fromS3 != "" {
			return c.usage("--from-s3 restores from the store: no file as well")
		}
		return c.usage("unexpected arguments: " + strings.Join(rest, " "))
	}
	if f.identityFile != "" {
		b, err := os.ReadFile(f.identityFile)
		if err != nil {
			return c.fail(err)
		}
		f.identities = strings.NewReader(string(b))
	}
	f.in = stdin
	if wantsFile && len(rest) == 1 && rest[0] != "-" {
		file, err := os.Open(rest[0])
		if err != nil {
			return c.fail(err)
		}
		defer file.Close()
		f.in, f.fileNamed = file, true
	}

	var store *s3.Client
	if f.s3 != "" || f.fromS3 != "" {
		cfg, err := s3.ConfigFromEnv()
		if err != nil {
			return c.fail(err)
		}
		if store, err = s3.New(cfg); err != nil {
			return c.fail(err)
		}
		if store.Insecure() {
			fmt.Fprintf(stderr, "Warning: %s is reached without TLS. The backups are encrypted and signed, but the network can see and drop them.\n", store.Describe())
		}
	}

	// verify, decrypt and list run on the operator's machine: no configuration, no database.
	switch command {
	case "backup list":
		return listS3(c, store, stdout)
	case "backup download":
		return downloadS3(c, store, f, stdout)
	case "backup verify":
		if _, err := backup.Verify(f.in, f.identities, stderr); err != nil {
			return c.fail(err)
		}
		return 0
	case "backup decrypt":
		if f.identities == nil {
			return c.usage("decrypt needs --identity-file")
		}
		w, finish, err := output(f.out, stdout)
		if err != nil {
			return c.fail(err)
		}
		if err := finish(backup.DecryptFile(f.in, f.identities, w)); err != nil {
			return c.fail(err)
		}
		return 0
	}

	cfg, err := loadConfig()
	if err != nil {
		return c.fail(fmt.Errorf("invalid configuration: %w", err))
	}
	conn, ring, err := connect(cfg)
	if err != nil {
		return c.fail(err)
	}
	opt := backup.Options{Issuer: cfg.IssuerURL, Keyring: ring, Execute: f.execute, Reason: f.reason}
	switch command {
	case "deletions export":
		return exportDeletions(c, conn, ring, f.out, stdout)
	case "restore":
		if store != nil {
			return restoreFromS3(c, conn, opt, f, store)
		}
		return restore(c, conn, opt, f, stdin)
	}
	if store != nil {
		return backupToS3(c, conn, opt, f, store)
	}
	return runBackup(c, conn, opt, f, stdout)
}

// exportDeletions writes the deletion log to path, or stdout (deletions export).
func exportDeletions(c cli, conn *sql.DB, ring *auth.Keyring, path string, stdout io.Writer) int {
	w, finish, err := output(path, stdout)
	if err != nil {
		return c.fail(err)
	}
	n, err := backup.ExportDeletions(context.Background(), conn, ring, w)
	if err := finish(err); err != nil {
		return c.fail(err)
	}
	fmt.Fprintf(c.stderr, "Wrote %d deletion log entries.\n", n)
	return 0
}

// restore restores a backup, with the deletion log applied after it when one is given.
func restore(c cli, conn *sql.DB, opt backup.Options, f backupFlags, stdin io.Reader) int {
	var deletions []db.Deletion
	// The log is signed like the backup; --allow-unsigned takes both unsigned (and the audit entry says so).
	ring := opt.Keyring
	if f.unsigned {
		ring = nil
	}
	in := f.in
	if f.deletionsFile == "-" {
		// The log, then the backup, both on stdin.
		if f.fileNamed {
			return c.usage("--apply-deletions - reads the deletion log from stdin, so the backup must follow it there too (-)")
		}
		log, rest, err := backup.SplitDeletions(stdin, ring)
		if err != nil {
			return c.fail(err)
		}
		deletions, in = log.Entries, rest
	} else if f.deletionsFile != "" {
		file, err := os.Open(f.deletionsFile)
		if err != nil {
			return c.fail(err)
		}
		log, err := backup.ReadDeletions(file, ring)
		file.Close()
		if err != nil {
			return c.fail(err)
		}
		if backup.OlderThanItsName(log.WrittenAt, f.deletionsNamedAt) {
			return c.fail(fmt.Errorf("the deletion log was written %s, but its name says %s: it was renamed, so it is not the newest",
				log.WrittenAt.Format(time.RFC3339), f.deletionsNamedAt.Format(time.RFC3339)))
		}
		deletions = log.Entries
	}
	err := backup.Restore(context.Background(), conn, backup.RestoreOptions{
		Options: opt, Confirm: f.confirm, Identities: f.identities, AllowOtherIssuer: f.otherIssuer, AllowUnsigned: f.unsigned, Deletions: deletions,
		NamedAt: f.namedAt,
	}, in, c.stderr)
	if err != nil {
		return c.fail(err)
	}
	return 0
}

// runBackup writes an encrypted backup (backup). With --out-dir, as the chart's scheduled backup does, its
// deletion log goes next to it and backups beyond --keep are removed.
func runBackup(c cli, conn *sql.DB, opt backup.Options, f backupFlags, stdout io.Writer) int {
	list, err := recipientList(f)
	if err != nil {
		return c.fail(err)
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	out := f.out
	if f.outDir != "" {
		out = filepath.Join(f.outDir, "guardian-"+stamp+".gbk")
	}
	ctx := context.Background()
	w, finish := io.Writer(io.Discard), func(err error) error { return err }
	if f.execute {
		var err error
		if w, finish, err = output(out, stdout); err != nil {
			return c.fail(err)
		}
	}
	destination := "manual"
	if f.outDir != "" {
		destination = "local"
	}
	if err := finish(backup.Backup(ctx, conn, backup.BackupOptions{Options: opt, Recipients: list, WithAudit: !f.withoutAudit,
		Destination: destination}, w, c.stderr)); err != nil {
		return c.fail(err)
	}
	if f.outDir == "" {
		return 0
	}
	dw, finishDeletions, err := output(filepath.Join(f.outDir, "deletions-"+stamp+".log"), stdout)
	if err != nil {
		return c.fail(err)
	}
	n, err := backup.ExportDeletions(ctx, conn, opt.Keyring, dw)
	if err := finishDeletions(err); err != nil {
		return c.fail(err)
	}
	fmt.Fprintf(c.stderr, "Wrote %s and its deletion log (%d entries).\n", out, n)
	removed, err := pruneBackups(f.outDir, f.keep)
	for _, name := range removed {
		fmt.Fprintf(c.stderr, "Removed the old backup %s.\n", name)
	}
	if err != nil {
		return c.fail(err)
	}
	return 0
}

// recipientList is the --recipient keys and the --recipients-file, one per line.
func recipientList(f backupFlags) (string, error) {
	list := strings.Join(f.recipients, "\n")
	if f.recipientsFile != "" {
		b, err := os.ReadFile(f.recipientsFile)
		if err != nil {
			return "", err
		}
		list += "\n" + string(b)
	}
	return list, nil
}

// pruneBackups keeps the newest keep backups in dir (guardian-<time>.gbk, with their deletions-<time>.log)
// and removes the rest. keep 0 keeps everything. The names sort by time.
func pruneBackups(dir string, keep int) ([]string, error) {
	if keep == 0 {
		return nil, nil
	}
	backups, err := filepath.Glob(filepath.Join(dir, "guardian-*.gbk"))
	if err != nil || len(backups) <= keep {
		return nil, err
	}
	sort.Strings(backups)
	var removed []string
	for _, b := range backups[:len(backups)-keep] {
		stamp := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(b), "guardian-"), ".gbk")
		if err := os.Remove(b); err != nil {
			return removed, err
		}
		if err := os.Remove(filepath.Join(dir, "deletions-"+stamp+".log")); err != nil && !os.IsNotExist(err) {
			return removed, err
		}
		removed = append(removed, filepath.Base(b))
	}
	return removed, nil
}

// output opens the file to write to, or stdout. finish closes the file, and removes it when the command
// failed, so a half-written backup never looks like a finished one.
func output(path string, stdout io.Writer) (io.Writer, func(error) error, error) {
	if path == "" || path == "-" {
		return stdout, func(err error) error { return err }, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return f, func(err error) error {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(path)
		}
		return err
	}, nil
}
