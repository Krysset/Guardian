package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"guardian/internal/config"
	"guardian/internal/s3/s3test"
	"guardian/internal/testutil"
)

// Backups to an S3 store: each run uploads a backup and its deletion log and keeps the newest --keep;
// backup list --s3 shows them; restore --from-s3 latest, with the newest deletion log from the same store,
// gets as far as the dry run (the restore itself is tested in internal/backup).
//
// Covers: P2
func TestBackupToAnS3Store(t *testing.T) {
	testutil.RequireTestDB(t)
	resetForOwnKeyring(t)
	srv := s3test.New("backups", "AKID", "secret", "garage")
	defer srv.Close()
	for k, v := range map[string]string{"BACKUP_S3_ENDPOINT": srv.URL, "BACKUP_S3_REGION": "garage", "BACKUP_S3_BUCKET": "backups",
		"BACKUP_S3_PREFIX": "guardian/", "BACKUP_S3_PATH_STYLE": "true", "BACKUP_S3_ACCESS_KEY_ID": "AKID",
		"BACKUP_S3_SECRET_ACCESS_KEY": "secret", "BACKUP_S3_STORAGE_CLASS": "STANDARD_IA", "BACKUP_S3_NAME": "garage"} {
		t.Setenv(k, v)
	}
	dbCfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	ring := "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	load := func() (config.Config, error) {
		return config.Config{IssuerURL: "https://auth.test", DB: dbCfg, Keyring: ring}, nil
	}
	id, _ := age.GenerateX25519Identity()
	identity := filepath.Join(t.TempDir(), "id")
	os.WriteFile(identity, []byte(id.String()), 0o600)
	cmd := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runBackupCommand(args, nil, &out, &errOut, load)
		return code, out.String(), errOut.String()
	}

	for i := range 3 {
		if i > 0 {
			time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		}
		code, _, stderr := cmd("backup", "--execute", "--reason", "test", "--recipient", id.Recipient().String(), "--s3", "--keep", "2")
		if code != 0 || !strings.Contains(stderr, "Uploaded guardian-") {
			t.Fatalf("backup %d: %d %s", i, code, stderr)
		}
		if i == 2 && !strings.Contains(stderr, "Removed the old backup guardian-") {
			t.Errorf("the third backup removes the first: %s", stderr)
		}
	}
	keys := srv.Keys()
	if len(keys) != 4 || !strings.HasPrefix(keys[0], "guardian/deletions-") || !strings.HasPrefix(keys[3], "guardian/guardian-") {
		t.Fatalf("kept in the store: %v", keys)
	}
	if srv.StorageClass(keys[3]) != "STANDARD_IA" {
		t.Error("the storage class was not sent")
	}

	// Recorded per destination, once uploaded: what the metric of the last backup reads.
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'backup.created' AND metadata->>'destination' = 's3:garage'`); n != 3 {
		t.Errorf("%d backups recorded for s3:garage, want 3", n)
	}
	code, stdout, _ := cmd("backup", "list", "--s3")
	if code != 0 || strings.Count(stdout, ".gbk") != 2 {
		t.Errorf("backup list --s3: %d %q", code, stdout)
	}
	out := filepath.Join(t.TempDir(), "latest.gbk")
	if code, _, stderr := cmd("backup", "download", "--s3", "--out", out); code != 0 || !strings.Contains(stderr, "Downloaded "+strings.TrimPrefix(keys[3], "guardian/")) {
		t.Errorf("backup download --s3: %d %s", code, stderr)
	}
	if code, stdout, _ := cmd("backup", "download", "--s3", "deletions"); code != 0 || stdout == "" {
		t.Errorf("backup download --s3 deletions: %d", code)
	}
	if code, _, _ := cmd("backup", "download", "--s3", "../x"); code != 2 {
		t.Errorf("a name that is not a backup's: %d", code)
	}
	code, _, stderr := cmd("restore", "--identity-file", identity, "--apply-deletions", "s3", "--from-s3", "latest")
	if code != 0 || !strings.Contains(stderr, "Restoring "+strings.TrimPrefix(keys[3], "guardian/")) || !strings.Contains(stderr, "Applying the deletion log deletions-") {
		t.Errorf("restore --from-s3 latest (dry run): %d %s", code, stderr)
	}
	// An upload the store refuses is not recorded as a backup.
	t.Setenv("BACKUP_S3_SECRET_ACCESS_KEY", "wrong")
	if code, _, stderr := cmd("backup", "--execute", "--reason", "test", "--recipient", id.Recipient().String(), "--s3"); code != 1 || !strings.Contains(stderr, "SignatureDoesNotMatch") {
		t.Errorf("a refused upload: %d %s", code, stderr)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'backup.created'`); n != 3 {
		t.Errorf("a refused upload was recorded: %d backups", n)
	}
	if code, _, stderr := cmd("restore", "--from-s3", "../etc/passwd"); code != 2 || !strings.Contains(stderr, "--from-s3 takes latest") {
		t.Errorf("a name that is not a backup's: %d %s", code, stderr)
	}
}
