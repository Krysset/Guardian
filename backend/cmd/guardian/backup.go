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

	"guardian/internal/backup"
	"guardian/internal/config"
	db "guardian/internal/store"
)

// The backup commands write data to stdout and everything meant for people to stderr, so that
// `kubectl exec ... -- guardian backup ... > file` captures only the backup.

const backupUsage = `usage:
  guardian backup [--execute --reason TEXT] (--recipient KEY ... | --recipients-file FILE) [--without-audit]
                  [--out FILE | --out-dir DIR [--keep N]]
  guardian backup verify [--identity-file FILE] [FILE|-]
  guardian backup decrypt --identity-file FILE [--out FILE] [FILE|-]
  guardian restore [--execute --reason TEXT --confirm HOST] [--identity-file FILE] [--allow-other-issuer] [--allow-unsigned]
                   [--apply-deletions FILE|-] [FILE|-]
  guardian deletions export [--out FILE]

Without --execute, backup and restore only show what they would do. See docs/INSTALL.md, "Backup and restore".`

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
	recipients                  listFlag
	keep                        int
	identities                  io.Reader // read from identityFile
	in                          io.Reader // the file named on the command line, or stdin
	fileNamed                   bool      // a file other than - was named
}

// runBackupCommand runs `guardian backup ...` or `guardian restore ...` and returns the exit code.
func runBackupCommand(args []string, stdin io.Reader, stdout, stderr io.Writer, loadConfig func() (config.Config, error)) int {
	c := cli{stderr, backupUsage}
	command, args := args[0], args[1:]
	if command == "backup" && len(args) > 0 && (args[0] == "verify" || args[0] == "decrypt") {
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
	if f.keep < 0 || (f.keep > 0 && f.outDir == "") {
		return c.usage("--keep needs --out-dir and a number of backups to keep")
	}
	wantsFile := command != "backup" && command != "deletions export"
	if (!wantsFile && len(rest) > 0) || len(rest) > 1 {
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

	// verify and decrypt run on the operator's machine: no configuration, no database.
	switch command {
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
		return exportDeletions(c, conn, f.out, stdout)
	case "restore":
		return restore(c, conn, opt, f, stdin)
	}
	return runBackup(c, conn, opt, f, stdout)
}

// exportDeletions writes the deletion log to path, or stdout (deletions export).
func exportDeletions(c cli, conn *sql.DB, path string, stdout io.Writer) int {
	w, finish, err := output(path, stdout)
	if err != nil {
		return c.fail(err)
	}
	n, err := backup.ExportDeletions(context.Background(), conn, w)
	if err := finish(err); err != nil {
		return c.fail(err)
	}
	fmt.Fprintf(c.stderr, "Wrote %d deletion log entries.\n", n)
	return 0
}

// restore restores a backup, with the deletion log applied after it when one is given.
func restore(c cli, conn *sql.DB, opt backup.Options, f backupFlags, stdin io.Reader) int {
	var deletions []db.Deletion
	in := f.in
	if f.deletionsFile == "-" {
		// The log, then the backup, both on stdin.
		if f.fileNamed {
			return c.usage("--apply-deletions - reads the deletion log from stdin, so the backup must follow it there too (-)")
		}
		var err error
		if deletions, in, err = backup.SplitDeletions(stdin); err != nil {
			return c.fail(err)
		}
	} else if f.deletionsFile != "" {
		file, err := os.Open(f.deletionsFile)
		if err != nil {
			return c.fail(err)
		}
		deletions, err = backup.ReadDeletions(file)
		file.Close()
		if err != nil {
			return c.fail(err)
		}
	}
	err := backup.Restore(context.Background(), conn, backup.RestoreOptions{
		Options: opt, Confirm: f.confirm, Identities: f.identities, AllowOtherIssuer: f.otherIssuer, AllowUnsigned: f.unsigned, Deletions: deletions,
	}, in, c.stderr)
	if err != nil {
		return c.fail(err)
	}
	return 0
}

// runBackup writes an encrypted backup (backup). With --out-dir, as the chart's scheduled backup does, its
// deletion log goes next to it and backups beyond --keep are removed.
func runBackup(c cli, conn *sql.DB, opt backup.Options, f backupFlags, stdout io.Writer) int {
	list := strings.Join(f.recipients, "\n")
	if f.recipientsFile != "" {
		b, err := os.ReadFile(f.recipientsFile)
		if err != nil {
			return c.fail(err)
		}
		list += "\n" + string(b)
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
	if err := finish(backup.Backup(ctx, conn, backup.BackupOptions{Options: opt, Recipients: list, WithAudit: !f.withoutAudit}, w, c.stderr)); err != nil {
		return c.fail(err)
	}
	if f.outDir == "" {
		return 0
	}
	dw, finishDeletions, err := output(filepath.Join(f.outDir, "deletions-"+stamp+".log"), stdout)
	if err != nil {
		return c.fail(err)
	}
	n, err := backup.ExportDeletions(ctx, conn, dw)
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
