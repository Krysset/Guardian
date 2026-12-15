package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/config"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

func runApps(t *testing.T, cfg func() (config.Config, error), args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = runAppsCommand(t.Context(), args, strings.NewReader(`{"name": "x"}`), &out, &errOut, cfg)
	return code, out.String(), errOut.String()
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "app.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Covers: P8
func TestAppsCommandLine(t *testing.T) {
	noConfig := func() (config.Config, error) { return config.Config{}, errors.New("ISSUER_URL is required") }
	file := writeFile(t, `{}`)
	for _, c := range []struct {
		args   []string
		code   int
		stderr string
	}{
		{[]string{"apps"}, 2, "usage:"},
		{[]string{"apps", "delete"}, 2, "usage:"},
		{[]string{"apps", "create"}, 2, "--file is required"},
		{[]string{"apps", "create", "--file", file, "--execute"}, 2, "--reason is required"},
		{[]string{"apps", "create", "--file", file, "extra"}, 2, "unexpected arguments"},
		{[]string{"apps", "create", "--file", file + ".nope"}, 1, "no such file"},
		{[]string{"apps", "create", "--file", file}, 1, "ISSUER_URL"},
		{[]string{"apps", "create", "--file", "-"}, 1, "ISSUER_URL"}, // read from stdin
	} {
		code, _, stderr := runApps(t, noConfig, c.args...)
		if code != c.code || !strings.Contains(stderr, c.stderr) {
			t.Errorf("%v: exit %d, stderr %q; want %d and %q", c.args, code, stderr, c.code, c.stderr)
		}
	}
}

const sampleRegistration = `{
  "name": "notes", "pretty_name": "Notes",
  "redirect_uris": ["http://localhost:3007/callback"],
  "backchannel_logout_uris": ["http://localhost:3007/backchannel-logout"],
  "groups": [{"key": "notes-readers", "display_name": "Notes readers"},
             {"key": "notes-writers", "display_name": "Notes writers", "description": "May write"}]
}`

// Covers: P8
func TestAppsCreateRegistersTheAppWithItsGroups(t *testing.T) {
	resetForOwnKeyring(t)
	dbCfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func() (config.Config, error) {
		return config.Config{DB: dbCfg, Keyring: "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))}, nil
	}
	file := writeFile(t, sampleRegistration)
	creds := filepath.Join(t.TempDir(), "notes.env")
	os.WriteFile(creds, []byte("old"), 0o644) // a file already there, readable by others

	// A group key that is taken fails the whole registration: no app without its groups.
	testutil.Group(t, "notes-writers-taken", "")
	taken := strings.Replace(sampleRegistration, `"notes-writers"`, `"notes-writers-taken"`, 1)
	if code, _, _ := runApps(t, cfg, "apps", "create", "--file", writeFile(t, taken), "--execute", "--reason", "x"); code != 1 ||
		testutil.Count(t, `SELECT count(*) FROM app`) != 0 || testutil.Count(t, `SELECT count(*) FROM user_group WHERE key = 'notes-readers'`) != 0 {
		t.Fatalf("a registration whose group key is taken: exit %d, or something was made", code)
	}

	// The checks of POST /apps apply, and nothing is made.
	for content, want := range map[string]string{
		`{"name": "Notes!", "pretty_name": "x", "redirect_uris": ["https://a.test/cb"]}`:                                                             "name must be",
		`{"name": "notes", "pretty_name": "x", "redirect_uris": ["http://a.test/cb"]}`:                                                               "Invalid URI",
		`{"name": "notes", "pretty_name": "x", "redirect_uris": ["https://a.test/cb"], "secret": "mine"}`:                                            "unknown field",
		`{"name": "notes", "pretty_name": "x", "redirect_uris": ["https://a.test/cb"], "groups": [{"key": "guardian-admins", "display_name": "x"}]}`: "already exists",
		`{"name": "notes", "pretty_name": "x", "redirect_uris": ["https://a.test/cb"], "groups": [{"key": "A", "display_name": "x"}]}`:               "key must be",
	} {
		code, _, stderr := runApps(t, cfg, "apps", "create", "--file", writeFile(t, content), "--execute", "--reason", "test")
		if code != 1 || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit %d, stderr %q; want 1 and %q", content, code, stderr, want)
		}
	}

	// A dry run checks the file and changes nothing.
	code, _, stderr := runApps(t, cfg, "apps", "create", "--file", file)
	if code != 0 || !strings.Contains(stderr, "Dry run") || !strings.Contains(stderr, "notes-readers, notes-writers") {
		t.Fatalf("dry run: exit %d, stderr %q", code, stderr)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM app`); n != 0 {
		t.Fatalf("a dry run made %d apps", n)
	}

	code, stdout, stderr := runApps(t, cfg, "apps", "create", "--file", file, "--credentials-file", creds,
		"--execute", "--reason", "local stack")
	if code != 0 {
		t.Fatalf("create: exit %d, stderr %q", code, stderr)
	}
	apps, err := db.GetApps(t.Context())
	if err != nil || len(apps) != 1 {
		t.Fatalf("apps = %v, %v", apps, err)
	}
	app := apps[0]
	if strings.TrimSpace(stdout) != app.ClientID || strings.Contains(stdout+stderr, "CLIENT_SECRET") {
		t.Errorf("stdout %q, stderr %q: want only the client id, and the secret only in the file", stdout, stderr)
	}
	info, err := os.Stat(creds)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("credentials file: %v, %v", info, err)
	}
	b, _ := os.ReadFile(creds)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || lines[0] != "CLIENT_ID="+app.ClientID || !strings.HasPrefix(lines[1], "CLIENT_SECRET=") {
		t.Fatalf("credentials file = %q", b)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM app_secret WHERE app_id = $1`, app.ID); n != 1 {
		t.Errorf("app secrets = %d, want 1", n)
	}
	// The groups are bound to the app and linked to it; the defaults of POST /apps apply.
	if len(app.GroupIDs) != 2 || app.AccessRule != "groups" || !app.RequirePKCE || len(app.Scopes) != 4 {
		t.Errorf("app = %+v", app)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM user_group WHERE bound_app_id = $1`, app.ID); n != 2 {
		t.Errorf("bound groups = %d, want 2", n)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'app.created'
		AND metadata->>'via' = 'cli' AND metadata->>'reason' = 'local stack'`); n != 1 {
		t.Errorf("audit entries = %d, want 1", n)
	}

	// Again with --if-missing (the local stack runs it at every start): nothing changes.
	code, _, stderr = runApps(t, cfg, "apps", "create", "--file", file, "--credentials-file", creds,
		"--if-missing", "--execute", "--reason", "local stack")
	if code != 0 || !strings.Contains(stderr, "exists already") {
		t.Fatalf("rerun: exit %d, stderr %q", code, stderr)
	}
	if b2, _ := os.ReadFile(creds); !bytes.Equal(b, b2) {
		t.Error("a rerun changed the credentials file")
	}
	// Without the file, the app's secret is lost: a rerun says so instead of succeeding.
	if code, _, stderr := runApps(t, cfg, "apps", "create", "--file", file, "--credentials-file", creds+".gone",
		"--if-missing", "--execute", "--reason", "local stack"); code != 1 || !strings.Contains(stderr, "rotate its secret") {
		t.Errorf("rerun without its credentials file: exit %d, stderr %q", code, stderr)
	}
	// Without it, the name is taken.
	code, _, stderr = runApps(t, cfg, "apps", "create", "--file", writeFile(t,
		`{"name": "notes", "pretty_name": "x", "redirect_uris": ["https://a.test/cb"]}`), "--execute", "--reason", "x")
	if code != 1 || testutil.Count(t, `SELECT count(*) FROM app`) != 1 {
		t.Errorf("a second app with the same name: exit %d, stderr %q", code, stderr)
	}
}

// A command run with a keyring that cannot open what is stored stops before it writes anything, as the
// server does at startup: what it wrote could not be read by the server.
//
// Covers: P3
func TestCommandsCheckTheKeyringFirst(t *testing.T) {
	testutil.Reset(t)
	acct := testutil.CreateAccount(t, "kim")
	testutil.EnableTOTP(t, acct.ID) // a value encrypted with the test keyring
	dbCfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	wrong := func() (config.Config, error) {
		return config.Config{DB: dbCfg, Keyring: "k1:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))}, nil
	}
	code, _, stderr := runApps(t, wrong, "apps", "create", "--file", writeFile(t, sampleRegistration), "--execute", "--reason", "x")
	if code != 1 || !strings.Contains(stderr, "keyring") {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM app`); n != 0 {
		t.Errorf("%d apps were made with a wrong keyring", n)
	}
}

// resetForOwnKeyring empties the database for a test whose commands bring their own keyring. Signing keys
// survive testutil.Reset, and another package's tests may have left some encrypted with a different "k1":
// the commands would then refuse to start. They are removed before and after.
func resetForOwnKeyring(t *testing.T) {
	t.Helper()
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	t.Cleanup(testutil.DeleteSigningKeys)
}
