package store

import (
	"context"
	"database/sql"
	"errors"
)

// The machine API lets an app read, with its own credentials, what it needs about its users: its linked
// groups, their members, and the accounts it may know about. An app may know about an account that is an
// active member of one of its linked groups, or that has signed in to it. Nothing else is visible.

// RecordAppUser notes that the account signed in to the app. It is called when an authorization code is
// exchanged, not on refreshes.
func RecordAppUser(ctx context.Context, appID, accountID string) error {
	_, err := pool(ctx).Exec(
		`INSERT INTO app_user (app_id, account_id) VALUES ($1, $2)
		 ON CONFLICT (app_id, account_id) DO UPDATE SET last_signed_in_at = now()`, appID, accountID)
	return err
}

// AppGroup is a group as an app sees it.
type AppGroup struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	MemberCount int    `json:"member_count"`
}

// ListAppGroups returns the groups linked to the app.
func ListAppGroups(ctx context.Context, appID string) ([]AppGroup, error) {
	rows, err := pool(ctx).Query(
		`SELECT g.key, g.display_name, g.description,
		        (SELECT count(*) FROM group_member m JOIN account a ON a.id = m.account_id AND a.deleted_at IS NULL
		          WHERE m.group_id = g.id AND `+activeMember+`)
		 FROM app_group ag JOIN user_group g ON g.id = ag.group_id
		 WHERE ag.app_id = $1 ORDER BY g.key`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AppGroup{}
	for rows.Next() {
		var g AppGroup
		if err := rows.Scan(&g.Key, &g.DisplayName, &g.Description, &g.MemberCount); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// MachineMember is an account as the machine API describes it to an app: with its groups linked to the app,
// whether it has signed in to the app, and its consent to it, all read with the account.
type MachineMember struct {
	Account Account
	Groups  []string
	UsedApp bool
	Consent []string
}

// machineMemberExtras are the columns after accountColumns that scanMachineMember reads; $1 is the app id and
// the account's id is a.id.
const machineMemberExtras = `,
	ARRAY(SELECT gr.key FROM group_member gm JOIN user_group gr ON gr.id = gm.group_id
	      JOIN app_group ag ON ag.group_id = gr.id AND ag.app_id = $1
	      WHERE gm.account_id = a.id AND (gm.expires_at IS NULL OR gm.expires_at > now()) ORDER BY gr.key),
	EXISTS (SELECT 1 FROM app_user u WHERE u.app_id = $1 AND u.account_id = a.id),
	(SELECT c.scopes FROM account_consent c WHERE c.app_id = $1 AND c.account_id = a.id)`

func scanMachineMember(s scanner) (MachineMember, error) {
	var m MachineMember
	acct, err := scanAccount(s, scanArray(&m.Groups), &m.UsedApp, scanArray(&m.Consent))
	m.Account = acct
	if m.Groups == nil {
		m.Groups = []string{}
	}
	return m, err
}

// GetMachineMember describes one active account to the app (see MachineMember).
func GetMachineMember(ctx context.Context, appID, accountID string) (MachineMember, error) {
	if !IsUUID(accountID) {
		return MachineMember{}, sql.ErrNoRows
	}
	return scanMachineMember(pool(ctx).QueryRow(`SELECT `+accountColumns+machineMemberExtras+`
		FROM account a WHERE a.id = $2 AND a.status = 'active' AND a.deleted_at IS NULL`, appID, accountID))
}

// ListAppGroupMembers returns the active members of one of the app's linked groups, by the group's key, in
// one query whatever the group's size. A group that exists but is not linked to the app is reported as not
// found.
func ListAppGroupMembers(ctx context.Context, appID, groupKey string) ([]MachineMember, error) {
	var groupID string
	err := pool(ctx).QueryRow(
		`SELECT g.id FROM user_group g JOIN app_group ag ON ag.group_id = g.id AND ag.app_id = $1 WHERE g.key = $2`,
		appID, groupKey).Scan(&groupID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrGroupNotFound
	}
	if err != nil {
		return nil, err
	}
	// accountColumns are unqualified; none of them exists in group_member, so they are unambiguous here.
	rows, err := pool(ctx).Query(
		`SELECT `+accountColumns+machineMemberExtras+` FROM group_member m JOIN account a ON a.id = m.account_id
		 WHERE m.group_id = $2 AND `+activeMember+` AND a.deleted_at IS NULL AND a.status = 'active'
		 ORDER BY lower(a.username)`, appID, groupID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MachineMember{}
	for rows.Next() {
		m, err := scanMachineMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// AppMayKnowAccount reports whether the app may look the account up: the account is an active member of
// a group linked to the app, or it has signed in to the app.
func AppMayKnowAccount(ctx context.Context, appID, accountID string) (bool, error) {
	if !IsUUID(accountID) {
		return false, nil
	}
	var ok bool
	err := pool(ctx).QueryRow(
		`SELECT EXISTS (SELECT 1 FROM app_user WHERE app_id = $1 AND account_id = $2)
		     OR EXISTS (SELECT 1 FROM group_member m JOIN app_group ag ON ag.group_id = m.group_id AND ag.app_id = $1
		                WHERE m.account_id = $2 AND `+activeMember+`)`, appID, accountID).Scan(&ok)
	return ok, err
}
