package e2e

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// An administrator or owner with a temporary password chooses their own password first, within the sign-in
// (no session yet), and only then sets up two-factor: the second factor is never set up on a password someone
// else knows. Each page says where it is: "Step 1 of 3".
//
// Covers: U3, U4
func TestE2ETheNewPasswordComesBeforeTheTwoFactorSetup(t *testing.T) {
	newTestEnv(t)
	acct := testutil.CreateAccount(t, "purah")
	testutil.AddMember(t, testutil.GroupID(t, db.AdminGroupKey), acct.ID)
	testutil.Exec(t, `UPDATE account SET must_change_password = TRUE WHERE id = $1`, acct.ID)
	br := newBrowser(t)
	resp := br.login("purah", testutil.DefaultPassword, "")
	drain(resp)
	if loc := resp.Header.Get("Location"); loc != "/password" {
		t.Fatalf("a temporary password and no two-factor: %q, want /password", loc)
	}
	if br.cookie("guardian_session") != "" {
		t.Fatal("a session started before two-factor")
	}
	// The setup cannot be reached first.
	if r := br.get("/mfa/setup"); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/password" {
		t.Errorf("the setup before the password: %d %q", r.StatusCode, r.Header.Get("Location"))
	}
	page := readBody(t, br.get("/password"))
	if !strings.Contains(page, "Step 1 of 3") || !strings.Contains(page, "Cancel sign-in") {
		t.Errorf("S3 within the sign-in: %.600s", page)
	}
	resp = br.postForm("/password", url.Values{"csrf": {br.csrf()}, "password": {"a-new-password-1"}, "password2": {"a-new-password-1"}})
	drain(resp)
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != "/mfa/setup" {
		t.Fatalf("after the new password: %d %q", resp.StatusCode, loc)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE id = $1 AND NOT must_change_password`, acct.ID); n != 1 {
		t.Error("the temporary password is still there")
	}
	if page := readBody(t, br.get("/mfa/setup")); !strings.Contains(page, "Step 2 of 3") {
		t.Errorf("S15 after the password: %.400s", page)
	}
	// The flow goes on with the new password only: the old one no longer reaches the setup.
	other := newBrowser(t)
	drain(other.login("purah", testutil.DefaultPassword, ""))
	if other.cookie("guardian_mfa") != "" {
		t.Error("the temporary password still starts a sign-in")
	}
}

// "Not now" on a step-up leaves the person signed in and goes Home; cancelling a sign-in still drops it.
//
// Covers: A24
func TestE2EAStepUpCanBeLeftWithoutSigningOut(t *testing.T) {
	newTestEnv(t)
	admin := testutil.AdminAccount(t, "zelda")
	br := newBrowser(t)
	br.mustLogin("zelda")
	testutil.Exec(t, `UPDATE session SET amr = '{pwd}' WHERE account_id = $1`, admin.ID)
	drain(br.get("/mfa/stepup?return_to=/admin"))
	page := readBody(t, br.get("/mfa"))
	if !strings.Contains(page, "Not now") || !strings.Contains(page, "Enter your code") {
		t.Errorf("S13 in a step-up: %.400s", page)
	}
	resp := br.postForm("/mfa/cancel", url.Values{"csrf": {br.csrf()}})
	drain(resp)
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("Not now goes to %q", loc)
	}
	br.call("GET", "/api/v1/me", nil, http.StatusOK)

	// A sign-in waiting for its code: "Cancel sign-in" drops it.
	testutil.EnableTOTP(t, testutil.CreateAccount(t, "impa").ID)
	other := newBrowser(t)
	drain(other.login("impa", testutil.DefaultPassword, ""))
	if page := readBody(t, other.get("/mfa")); !strings.Contains(page, "Cancel sign-in") {
		t.Errorf("S13 at sign-in: %.400s", page)
	}
	drain(other.postForm("/mfa/cancel", url.Values{"csrf": {other.csrf()}}))
	if r := other.get("/mfa"); r.Header.Get("Location") != "/login" {
		t.Errorf("the cancelled sign-in goes on: %q", r.Header.Get("Location"))
	}
}

// A wrong password on a step-up's setup keeps the QR code: someone who already scanned it keeps a working entry.
//
// Covers: U4
func TestE2EAWrongPasswordKeepsTheQRCode(t *testing.T) {
	newTestEnv(t)
	acct := testutil.CreateAccount(t, "robbie")
	owners := testutil.Group(t, "lab-owners", "")
	testutil.Group(t, "lab", owners)
	br := newBrowser(t)
	br.mustLogin("robbie")
	testutil.AddMember(t, owners, acct.ID)
	drain(br.get("/mfa/stepup?return_to=/account"))
	page := readBody(t, br.get("/mfa/setup"))
	secret := secretRe.FindStringSubmatch(page)[1]
	token := html.UnescapeString(tokenRe.FindStringSubmatch(page)[1])
	if !strings.Contains(page, "1. Your password") || !strings.Contains(page, "2. Scan") || !strings.Contains(page, "Not now") {
		t.Errorf("the step-up setup's steps: %.800s", page)
	}
	resp := br.postForm("/mfa/setup", url.Values{"csrf": {br.csrf()}, "step": {"scan"}, "token": {token}, "code": {"123456"}, "current_password": {"wrong"}})
	page = readBody(t, resp)
	if m := secretRe.FindStringSubmatch(page); m == nil || m[1] != secret {
		t.Error("a wrong password showed a new secret")
	}
}

// Nobody is offered "Ask for access" for an app they can use already, or whose linked group they own: they
// add themselves.
//
// Covers: A33
func TestE2EOwnersAreNotAskedToJoinTheirOwnGroup(t *testing.T) {
	newTestEnv(t)
	zelda := testutil.CreateAccount(t, "zelda")
	staff := testutil.Group(t, "staff", "")
	lab := testutil.Group(t, "lab", staff)
	testutil.AddMember(t, staff, zelda.ID)
	testutil.EnableTOTP(t, zelda.ID)
	// One app she can use (her group is linked), one whose linked group she owns, one she may ask for.
	uses, _ := testutil.CreateApp(t, "uses", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{staff}})
	owns, _ := testutil.CreateApp(t, "owns", testutil.AppOptions{AccessRule: "groups", GroupIDs: []string{lab}})
	other, _ := testutil.CreateApp(t, "other", testutil.AppOptions{AccessRule: "groups"})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE id IN ($1, $2, $3)`, uses.ID, owns.ID, other.ID)
	br := newBrowser(t)
	br.mustLogin("zelda")
	m := br.call("GET", "/api/v1/me/access-requests", nil, http.StatusOK)
	if r := m["requestable"].([]any); len(r) != 1 || r[0].(map[string]any)["id"] != other.ID {
		t.Errorf("offered %v, want only App other", r)
	}
	br.call("POST", "/api/v1/me/access-requests", map[string]any{"app_id": owns.ID}, http.StatusBadRequest)
}

// The sign-in and sign-up pages name the app a sign-in continues to, and never an unknown or disabled one;
// a session that ended says so.
//
// Covers: U1
func TestE2ETheSignInPageNamesTheApp(t *testing.T) {
	newTestEnv(t)
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{})
	testutil.Exec(t, `UPDATE app SET pretty_name = 'Mastro' WHERE id = $1`, app.ID)
	_, challenge := newPKCE(t)
	authorize := "/authorize?" + authParams{app: app, scope: "openid", state: "s", challenge: challenge}.values().Encode()
	for _, p := range []string{"/login", "/signup"} {
		page := readBody(t, newBrowser(t).get(p+"?return_to="+url.QueryEscape(authorize)))
		if !strings.Contains(page, `to continue to <strong class="strong">Mastro</strong>`) {
			t.Errorf("%s does not name the app", p)
		}
	}
	testutil.Exec(t, `UPDATE app SET enabled = FALSE WHERE id = $1`, app.ID)
	if page := readBody(t, newBrowser(t).get("/login?return_to="+url.QueryEscape(authorize))); strings.Contains(page, "to continue to") {
		t.Error("a disabled app is named")
	}
	if page := readBody(t, newBrowser(t).get("/login?reason=expired")); !strings.Contains(page, "Your session ended") {
		t.Error("an ended session is not explained")
	}
	// Already signed in: the way on is Home, not only signing out.
	testutil.CreateAccount(t, "link")
	br := newBrowser(t)
	br.mustLogin("link")
	if page := readBody(t, br.get("/login")); !strings.Contains(page, `href="/">Go to Home`) {
		t.Error("S8 has no way Home")
	}
}

// A deleted account always has its erase date: the database refuses one without.
//
// Covers: A7
func TestE2EADeletedAccountAlwaysHasAnEraseDate(t *testing.T) {
	newTestEnv(t)
	acct := testutil.CreateAccount(t, "yunobo")
	if _, err := db.GetDatabaseConnection().Exec(`UPDATE account SET deleted_at = now() WHERE id = $1`, acct.ID); err == nil {
		t.Error("an account was deleted without an erase date")
	}
}

// Admins can list the sign-ups still waiting for their email confirmation.
//
// Covers: A1
func TestE2EAccountsWaitingForConfirmationCanBeListed(t *testing.T) {
	newTestEnv(t)
	testutil.AdminAccount(t, "zelda")
	pending := testutil.CreateAccount(t, "kass")
	testutil.Exec(t, `UPDATE account SET status = 'pending' WHERE id = $1`, pending.ID)
	br := newBrowser(t)
	br.mustLogin("zelda")
	m := br.call("GET", "/api/v1/accounts?status=pending", nil, http.StatusOK)
	if got := usernames(items(t, m)); got != "kass" {
		t.Errorf("pending: %s", got)
	}
}
