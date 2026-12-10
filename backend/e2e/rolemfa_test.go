package e2e

import (
	"net/http"
	"testing"

	"guardian/internal/httpx"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// withoutRoleMFA runs the rest of the test with REQUIRE_ROLE_MFA=false.
func withoutRoleMFA(t *testing.T) {
	t.Helper()
	off := testConfig
	off.RequireRoleMFA = false
	httpx.Configure(off)
	t.Cleanup(func() { httpx.Configure(testConfig) })
}

// Covers: P10, O4, A24
func TestE2ERolesNeedNoTwoFactorWhenTheOperatorTurnsItOff(t *testing.T) {
	newTestEnv(t)
	withoutRoleMFA(t)

	// An administrator without a second factor is signed in at once and uses the admin routes.
	admin := testutil.CreateAccount(t, "purah")
	testutil.AddMember(t, testutil.GroupID(t, db.AdminGroupKey), admin.ID)
	br := newBrowser(t)
	resp := br.login("purah", testutil.DefaultPassword, "")
	wantStatus(t, resp, http.StatusSeeOther)
	drain(resp)
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Fatalf("an administrator without two-factor: %q, want / (no setup)", loc)
	}
	br.call("GET", "/api/v1/apps", nil, 200)
	br.call("GET", "/api/v1/accounts", nil, 200)
	me := br.call("GET", "/api/v1/me", nil, 200)
	if mfa, _ := me["mfa"].(map[string]any); mfa["required"] != false || mfa["required_reason"] != nil {
		t.Errorf("me.mfa with the requirement off: %v", mfa)
	}

	// An owner and an app admin use their rights with a password too.
	owner := testutil.CreateAccount(t, "robbie")
	owners := testutil.Group(t, "lab-owners", "")
	lab := testutil.Group(t, "lab", owners)
	testutil.AddMember(t, owners, owner.ID)
	ob := newBrowser(t)
	ob.mustLogin("robbie")
	if got := items(t, ob.call("GET", "/api/v1/groups", nil, 200)); len(got) == 0 {
		t.Error("an owner without two-factor sees no groups")
	}
	ob.call("GET", "/api/v1/groups/"+lab+"/members", nil, 200)

	app, _ := testutil.CreateApp(t, "notes", testutil.AppOptions{})
	team := testutil.Group(t, "notes-team", "")
	testutil.Exec(t, `UPDATE app SET owner_group_id = $1 WHERE id = $2`, team, app.ID)
	kass := testutil.CreateAccount(t, "kass")
	testutil.AddMember(t, team, kass.ID)
	kb := newBrowser(t)
	kb.mustLogin("kass")
	kb.call("GET", "/api/v1/apps/"+app.ID, nil, 200)

	// Someone who has a second factor is still asked for it at sign-in.
	testutil.EnableTOTP(t, owner.ID)
	resp = newBrowser(t).login("robbie", testutil.DefaultPassword, "")
	drain(resp)
	if loc := resp.Header.Get("Location"); loc != "/mfa" {
		t.Errorf("an owner with two-factor: %q, want /mfa", loc)
	}
}
