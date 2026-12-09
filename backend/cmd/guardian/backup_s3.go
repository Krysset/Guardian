package main

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"guardian/internal/backup"
	"guardian/internal/s3"
)

// Backups in an S3 store are named as on a volume, under the store's prefix: guardian-<time>.gbk and its
// deletions-<time>.log, so a listing sorts them by time.

// backupToS3 takes a backup into a temporary file, uploads it and its deletion log, and removes those
// beyond --keep. Nothing is removed unless both uploads were checked.
func backupToS3(c cli, conn *sql.DB, opt backup.Options, f backupFlags, store *s3.Client) int {
	list, err := recipientList(f)
	if err != nil {
		return c.fail(err)
	}
	ctx := context.Background()
	stamp := time.Now().UTC().Format("20060102T150405Z")
	name, logName := "guardian-"+stamp+".gbk", "deletions-"+stamp+".log"

	file, err := os.CreateTemp("", "guardian-backup-*")
	if err != nil {
		return c.fail(fmt.Errorf("a temporary file for the backup (TMPDIR must be writable): %w", err))
	}
	defer os.Remove(file.Name())
	defer file.Close()
	// Recorded as taken (backup.created, the metric of the last backup) only once the store holds it.
	stored := func() error { return upload(ctx, store, name, file) }
	if err := backup.Backup(ctx, conn, backup.BackupOptions{Options: opt, Recipients: list, WithAudit: !f.withoutAudit,
		Destination: "s3:" + store.Name(), Stored: stored}, file, c.stderr); err != nil {
		return c.fail(err)
	}

	logFile, err := os.CreateTemp("", "guardian-deletions-*")
	if err != nil {
		return c.fail(err)
	}
	defer os.Remove(logFile.Name())
	defer logFile.Close()
	n, err := backup.ExportDeletions(ctx, conn, opt.Keyring, logFile)
	if err != nil {
		return c.fail(err)
	}
	if err := upload(ctx, store, logName, logFile); err != nil {
		return c.fail(err)
	}
	fmt.Fprintf(c.stderr, "Uploaded %s and its deletion log (%d entries) to %s.\n", name, n, store.Describe())

	removed, err := pruneS3(ctx, store, f.keep)
	for _, r := range removed {
		fmt.Fprintf(c.stderr, "Removed the old backup %s.\n", r)
	}
	if err != nil {
		return c.fail(err)
	}
	return 0
}

func upload(ctx context.Context, store *s3.Client, name string, file *os.File) error {
	size, err := file.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if err := store.Put(ctx, name, file, size); err != nil {
		return fmt.Errorf("upload %s: %w", name, err)
	}
	return nil
}

// pruneS3 keeps the newest keep backups in the store, with their deletion logs. keep 0 keeps everything,
// for a bucket whose own lifecycle rules or object lock decide.
func pruneS3(ctx context.Context, store *s3.Client, keep int) ([]string, error) {
	if keep == 0 {
		return nil, nil
	}
	backups, err := store.List(ctx, "guardian-")
	if err != nil || len(backups) <= keep {
		return nil, err
	}
	var removed []string
	for _, b := range backups[:len(backups)-keep] {
		if !strings.HasSuffix(b.Name, ".gbk") {
			continue
		}
		stamp := strings.TrimSuffix(strings.TrimPrefix(b.Name, "guardian-"), ".gbk")
		if err := store.Delete(ctx, b.Name); err != nil {
			return removed, err
		}
		if err := store.Delete(ctx, "deletions-"+stamp+".log"); err != nil {
			return removed, err
		}
		removed = append(removed, b.Name)
	}
	return removed, nil
}

// listS3 prints the backups in the store, oldest first (backup list --s3).
func listS3(c cli, store *s3.Client, stdout io.Writer) int {
	backups, err := store.List(context.Background(), "guardian-")
	if err != nil {
		return c.fail(err)
	}
	w := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSIZE\tUPLOADED")
	for _, b := range backups {
		fmt.Fprintf(w, "%s\t%d\t%s\n", b.Name, b.Size, b.LastModified.UTC().Format(time.RFC3339))
	}
	w.Flush()
	fmt.Fprintf(c.stderr, "%d backups in %s.\n", len(backups), store.Describe())
	return 0
}

// newestIn returns the newest object whose name starts with start.
func newestIn(ctx context.Context, store *s3.Client, start string) (string, error) {
	objs, err := store.List(ctx, start)
	if err != nil {
		return "", err
	}
	if len(objs) == 0 {
		return "", fmt.Errorf("no %s* in %s", start, store.Describe())
	}
	return objs[len(objs)-1].Name, nil
}

// downloadS3 copies a backup (latest or by name), or the newest deletion log (deletions), from the store
// to a file or stdout, for decrypting on the operator's machine (backup download --s3).
func downloadS3(c cli, store *s3.Client, f backupFlags, stdout io.Writer) int {
	ctx := context.Background()
	name, err := f.fromS3, error(nil)
	switch {
	case name == "latest":
		name, err = newestIn(ctx, store, "guardian-")
	case name == "deletions":
		name, err = newestIn(ctx, store, "deletions-")
	case !validBackupName(name):
		return c.usage("backup download takes latest, deletions, or a name as backup list --s3 shows it")
	}
	if err != nil {
		return c.fail(err)
	}
	body, err := store.Get(ctx, name)
	if err != nil {
		return c.fail(fmt.Errorf("download %s: %w (an object in a Glacier or Deep Archive class must be restored in the store first)", name, err))
	}
	defer body.Close()
	w, finish, err := output(f.out, stdout)
	if err != nil {
		return c.fail(err)
	}
	n, err := io.Copy(w, body)
	if err := finish(err); err != nil {
		return c.fail(err)
	}
	fmt.Fprintf(c.stderr, "Downloaded %s (%d bytes).\n", name, n)
	return 0
}

func validBackupName(name string) bool {
	return !strings.Contains(name, "/") && ((strings.HasPrefix(name, "guardian-") && strings.HasSuffix(name, ".gbk")) ||
		(strings.HasPrefix(name, "deletions-") && strings.HasSuffix(name, ".log")))
}

// restoreFromS3 restores the named backup, or the newest (latest), from the store; with --apply-deletions s3
// the newest deletion log in the store is applied after it.
func restoreFromS3(c cli, conn *sql.DB, opt backup.Options, f backupFlags, store *s3.Client) int {
	ctx := context.Background()
	newest := func(start string) (string, error) { return newestIn(ctx, store, start) }
	name := f.fromS3
	if name == "latest" {
		var err error
		if name, err = newest("guardian-"); err != nil {
			return c.fail(err)
		}
		// Chosen by its name, so its signed time must not be older than the name says.
		f.namedAt = nameTime(name, "guardian-", ".gbk")
	} else if !strings.HasPrefix(name, "guardian-") || !strings.HasSuffix(name, ".gbk") || strings.Contains(name, "/") {
		return c.usage("--from-s3 takes latest or a backup's name as backup list --s3 shows it (guardian-<time>.gbk)")
	}
	if f.deletionsFile == "s3" {
		logName, err := newest("deletions-")
		if err != nil {
			return c.fail(err)
		}
		tmp, err := os.CreateTemp("", "guardian-deletions-*")
		if err != nil {
			return c.fail(err)
		}
		defer os.Remove(tmp.Name())
		body, err := store.Get(ctx, logName)
		if err == nil {
			_, err = io.Copy(tmp, body)
			body.Close()
		}
		if err := closeWith(tmp, err); err != nil {
			return c.fail(fmt.Errorf("download %s: %w", logName, err))
		}
		fmt.Fprintf(c.stderr, "Applying the deletion log %s.\n", logName)
		f.deletionsFile = tmp.Name()
		f.deletionsNamedAt = nameTime(logName, "deletions-", ".log")
	}
	body, err := store.Get(ctx, name)
	if err != nil {
		return c.fail(fmt.Errorf("download %s: %w (an object in a Glacier or Deep Archive class must be restored in the store first)", name, err))
	}
	defer body.Close()
	fmt.Fprintf(c.stderr, "Restoring %s from %s.\n", name, store.Describe())
	f.in, f.fileNamed = body, true
	return restore(c, conn, opt, f, nil)
}

// nameTime is the time in a backup's or deletion log's name (guardian-<time>.gbk), or zero.
func nameTime(name, prefix, suffix string) time.Time {
	t, _ := time.Parse("20060102T150405Z", strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix))
	return t
}

func closeWith(f *os.File, err error) error {
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
