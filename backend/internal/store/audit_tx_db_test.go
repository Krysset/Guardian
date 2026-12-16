package store_test

import (
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// broken is an audit entry that cannot be written: Postgres refuses its address.
var broken = db.Event("test.broken", "", "", "not-an-address", nil)

// Covers: A35
// A change to who may do what writes its audit entry in its own transaction: when the entry cannot be
// written, the change is not made either.
func TestARightsChangeIsNotMadeWithoutItsAuditEntry(t *testing.T) {
	testutil.Reset(t)
	alice := testutil.CreateAccount(t, "alice")
	group := testutil.Group(t, "team", "")

	if err := db.AddGroupMember(t.Context(), group, alice.ID, "", nil, broken); err == nil {
		t.Fatal("adding a member succeeded although its audit entry failed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM group_member WHERE group_id = $1`, group); n != 0 {
		t.Fatalf("the member was added without an audit entry (%d members)", n)
	}
	hidden := true
	if err := db.UpdateGroup(t.Context(), group, db.GroupUpdate{Hidden: &hidden}, broken); err == nil {
		t.Fatal("changing a group succeeded although its audit entry failed")
	}
	if g, _ := db.GetGroup(t.Context(), group); g.Hidden {
		t.Fatal("the group was changed without an audit entry")
	}
	if err := db.DeleteGroup(t.Context(), group, broken); err == nil {
		t.Fatal("deleting a group succeeded although its audit entry failed")
	}
	if _, err := db.GetGroup(t.Context(), group); err != nil {
		t.Fatalf("the group was deleted without an audit entry: %v", err)
	}
	if _, err := db.CreateAccountWithEmail(t.Context(), "bob", "x", "", broken); err == nil {
		t.Fatal("creating an account succeeded although its audit entry failed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE username = 'bob'`); n != 0 {
		t.Fatal("the account was created without an audit entry")
	}
	if _, err := db.SoftDeleteAccount(t.Context(), alice.ID, "", broken); err == nil {
		t.Fatal("deleting an account succeeded although its audit entry failed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM account WHERE id = $1 AND deleted_at IS NULL`, alice.ID); n != 1 {
		t.Fatal("the account was deleted without an audit entry")
	}
	// Asking for access and withdrawing a request too.
	app, _ := testutil.CreateApp(t, "askable", testutil.AppOptions{AccessRule: "groups"})
	testutil.Exec(t, `UPDATE app SET requestable = TRUE WHERE id = $1`, app.ID)
	if _, err := db.RequestAccess(t.Context(), alice.ID, app.ID, "", broken); err == nil {
		t.Fatal("asking for access succeeded although its audit entry failed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM access_request`); n != 0 {
		t.Fatal("the request was saved without an audit entry")
	}
	q, err := db.RequestAccess(t.Context(), alice.ID, app.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.WithdrawAccessRequest(t.Context(), alice.ID, q.ID, broken); err == nil {
		t.Fatal("withdrawing succeeded although its audit entry failed")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM access_request WHERE decision IS NULL`); n != 1 {
		t.Fatal("the request was withdrawn without an audit entry")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'test.broken'`); n != 0 {
		t.Fatalf("%d broken entries were written", n)
	}
}

// Covers: A35
// The entry commits with the change and carries what only the change knows, such as the new account's id.
func TestARightsChangeCommitsWithItsAuditEntry(t *testing.T) {
	testutil.Reset(t)
	acct, err := db.CreateAccountWithEmail(t.Context(), "carol", "x", "", db.Event("account.created", "", "", "192.0.2.1", map[string]any{"username": "carol"}))
	if err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'account.created'
		AND metadata->>'target' = $1 AND ip_address = '192.0.2.1'`, acct.ID); n != 1 {
		t.Fatalf("%d entries name the new account", n)
	}
	id, err := db.CreateGroup(t.Context(), "crew", "Crew", "", "", "", db.Event("group.created", acct.ID, "", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'group.created'
		AND metadata->>'group' = $1 AND actor_account_id = $2`, id, acct.ID); n != 1 {
		t.Fatalf("%d entries name the new group", n)
	}
}
