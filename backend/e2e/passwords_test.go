package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/server"
	"guardian/internal/testutil"
)

// Passwords attackers try first are refused everywhere a password is chosen, with a reason.
//
// Covers: V3, U10, A3
func TestE2ECommonPasswordsAreRefused(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "root")
	br := newBrowser(t)
	resp := br.postForm("/signup", url.Values{"csrf": {br.csrf()}, "username": {"linkle"},
		"password": {"Password123"}, "password2": {"Password123"}})
	if body := readBody(t, resp); resp.StatusCode == http.StatusSeeOther || !strings.Contains(body, "too common") {
		t.Errorf("sign-up with a common password: %d", resp.StatusCode)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'linkle'`); n != 0 {
		t.Error("the account was made anyway")
	}

	admin := newBrowser(t)
	admin.mustLogin("root")
	if m := admin.call("PUT", "/api/v1/me/password", map[string]any{"new_password": "qwertyuiop"}, 400); !strings.Contains(str(m["message"]), "too common") {
		t.Errorf("a common new password: %v", m)
	}
	if m := admin.call("PUT", "/api/v1/me/password", map[string]any{"new_password": "ROOT"}, 400); !strings.Contains(str(m["message"]), "at least 10") {
		t.Errorf("a short password: %v", m)
	}
	if m := admin.call("POST", "/api/v1/accounts", map[string]any{"username": "groose-the-great", "password": "Groose-The-Great"}, 400); !strings.Contains(str(m["message"]), "too common") {
		t.Errorf("an account whose password is its username: %v", m)
	}
}

// ADMIN_INITIAL_PASSWORD follows the password rule while it is still to be used, and is ignored after.
//
// Covers: P5
func TestE2EFirstAdminPasswordFollowsTheRule(t *testing.T) {
	newTestEnv(t)
	testutil.Exec(t, `UPDATE account SET password_hash = NULL WHERE username = 'admin'`)
	for _, weak := range []string{"short", "password123"} {
		if err := server.BootstrapAdmin(t.Context(), weak); err == nil || !strings.Contains(err.Error(), "ADMIN_INITIAL_PASSWORD") {
			t.Errorf("%q: %v", weak, err)
		}
	}
	if err := server.BootstrapAdmin(t.Context(), "a-long-and-uncommon-one"); err != nil {
		t.Fatal(err)
	}
	if err := server.BootstrapAdmin(t.Context(), "short"); err != nil {
		t.Errorf("a weak value once the admin has a password: %v", err)
	}
}
