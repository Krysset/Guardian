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
	"guardian/internal/testutil"
)

func runKeys(t *testing.T, cfg func() (config.Config, error), args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runKeysCommand(t.Context(), args, &out, &errOut, cfg)
	return code, out.String(), errOut.String()
}

// The commands an operator reaches for in an emergency run end to end against a database: listing keys,
// rotating them (by the schedule and at once), moving values to the keyring's first key, and removing
// every authenticator app. Each shows a dry run first, and is recorded in the audit log once it runs.
//
// Covers: P3, P4
func TestKeyAndTwoFactorCommandsRunEndToEnd(t *testing.T) {
	resetForOwnKeyring(t)
	dbCfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func() (config.Config, error) {
		return config.Config{IssuerURL: "https://auth.test", DB: dbCfg,
			Keyring: "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}, nil
	}
	audited := func(event string) int {
		return testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = $1 AND metadata->>'via' = 'cli'`, event)
	}
	keys := func() int { return testutil.Count(t, `SELECT count(*) FROM signing_key`) }

	if code, out, stderr := runKeys(t, cfg, "keys", "list"); code != 0 || !strings.Contains(out, "SIGNING KEY") {
		t.Fatalf("keys list: exit %d, stdout %q, stderr %q", code, out, stderr)
	}

	// Rotation by the schedule: a dry run changes nothing, then one new key per algorithm is published.
	before := keys()
	if code, _, stderr := runKeys(t, cfg, "keys", "rotate"); code != 0 || !strings.Contains(stderr, "Dry run") || keys() != before {
		t.Fatalf("keys rotate (dry run): exit %d, stderr %q, keys %d -> %d", code, stderr, before, keys())
	}
	if code, _, stderr := runKeys(t, cfg, "keys", "rotate", "--execute", "--reason", "yearly"); code != 0 || keys() <= before {
		t.Fatalf("keys rotate: exit %d, stderr %q, keys %d -> %d", code, stderr, before, keys())
	}
	if audited("signing_key.created") == 0 {
		t.Error("the rotation was not audited")
	}

	// The emergency path needs the installation's own host typed out, then signs with a new key at once.
	if code, _, stderr := runKeys(t, cfg, "keys", "rotate", "--now", "--revoke-current", "--alg", "RS256", "--execute", "--reason", "leak"); code == 0 || !strings.Contains(stderr, "--confirm") {
		t.Fatalf("an emergency rotation without --confirm: exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runKeys(t, cfg, "keys", "rotate", "--now", "--revoke-current", "--alg", "RS256",
		"--execute", "--reason", "leak", "--confirm", "auth.test"); code != 0 || !strings.Contains(stderr, "signs now") {
		t.Fatalf("keys rotate --now: exit %d, stderr %q", code, stderr)
	}
	if audited("signing_key.revoked") != 1 {
		t.Error("the emergency rotation was not audited")
	}

	// Moving values to the keyring's first key: already there, so nothing moves, but it runs and is recorded.
	acct := testutil.CreateAccount(t, "kim")
	testutil.EnableTOTP(t, acct.ID)
	if code, _, stderr := runKeys(t, cfg, "keys", "reencrypt"); code != 0 || !strings.Contains(stderr, "Dry run") {
		t.Fatalf("keys reencrypt (dry run): exit %d, stderr %q", code, stderr)
	}
	if code, _, stderr := runKeys(t, cfg, "keys", "reencrypt", "--execute", "--reason", "new key"); code != 0 || audited("keyring.reencrypted") != 1 {
		t.Fatalf("keys reencrypt: exit %d, stderr %q", code, stderr)
	}

	// Every authenticator app goes, after a dry run and with the host typed out.
	totp := func() int { return testutil.Count(t, `SELECT count(*) FROM account_mfa WHERE type = 'totp'`) }
	if code, _, stderr := runKeys(t, cfg, "mfa", "reset-totp", "--all"); code != 0 || totp() != 1 {
		t.Fatalf("mfa reset-totp (dry run): exit %d, stderr %q, %d left", code, stderr, totp())
	}
	if code, _, _ := runKeys(t, cfg, "mfa", "reset-totp", "--all", "--execute", "--reason", "leak", "--confirm", "other.test"); code == 0 || totp() != 1 {
		t.Fatal("mfa reset-totp ran with another installation's host")
	}
	if code, _, stderr := runKeys(t, cfg, "mfa", "reset-totp", "--all", "--execute", "--reason", "leak", "--confirm", "auth.test"); code != 0 || totp() != 0 {
		t.Fatalf("mfa reset-totp: exit %d, stderr %q, %d left", code, stderr, totp())
	}
	if audited("mfa.reset_all") != 1 {
		t.Error("the reset was not audited")
	}
}

// The scheduled backup (the chart's CronJob runs `guardian backup --out-dir --keep --execute`) writes an
// encrypted backup with its deletion log next to it, and keeps only the newest --keep of them.
//
// Covers: P2
func TestScheduledBackupsWriteAndPrune(t *testing.T) {
	resetForOwnKeyring(t)
	dbCfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func() (config.Config, error) {
		return config.Config{IssuerURL: "https://auth.test", DB: dbCfg,
			Keyring: "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}, nil
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for i := range 3 {
		var out, errOut bytes.Buffer
		code := runBackupCommand([]string{"backup", "--out-dir", dir, "--keep", "2", "--recipient", id.Recipient().String(),
			"--execute", "--reason", "scheduled"}, strings.NewReader(""), &out, &errOut, cfg)
		if code != 0 || !strings.Contains(errOut.String(), "deletion log") {
			t.Fatalf("backup %d: exit %d, stderr %q", i, code, errOut.String())
		}
		time.Sleep(1100 * time.Millisecond) // the names carry the second
	}
	backups, _ := filepath.Glob(filepath.Join(dir, "guardian-*.gbk"))
	logs, _ := filepath.Glob(filepath.Join(dir, "deletions-*.log"))
	if len(backups) != 2 || len(logs) != 2 {
		t.Fatalf("%d backups and %d deletion logs kept, want 2 of each", len(backups), len(logs))
	}
	if b, err := os.ReadFile(backups[0]); err != nil || !bytes.HasPrefix(b, []byte("GUARDIAN-BACKUP 1\n")) {
		t.Errorf("not a Guardian backup: %.40q, %v", b, err)
	}
}
