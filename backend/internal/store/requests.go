package store

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// Requests for access to an app (A33). Only apps marked requestable can be asked for, and only by someone who
// may not sign in to them yet. The person asking names the app, never a group: whoever decides picks the
// group to add them to, from the groups linked to the app that they may add members to. The owners of its
// linked groups decide, since they control who is in them, and Guardian administrators may decide any
// request. Being one of the app's admins gives no say. An approval adds the membership in the same
// transaction.

// AccessRequest is one request, as its requester or a decider sees it.
type AccessRequest struct {
	ID          string     `json:"id"`
	AppID       string     `json:"app_id"`
	AppName     string     `json:"app_name"`
	AccountID   string     `json:"account_id"`
	Username    string     `json:"username"`
	DisplayName string     `json:"display_name,omitempty"`
	Message     string     `json:"message,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	Decision    string     `json:"decision,omitempty"` // approved, denied or withdrawn; "" while open
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	// GroupID and GroupName are the group an approval added the account to.
	GroupID   string `json:"group_id,omitempty"`
	GroupName string `json:"group_name,omitempty"`
}

// RequestableApp is an app that may be asked for, as someone who may not sign in to it sees it.
type RequestableApp struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	LogoURL     string `json:"logo_url,omitempty"`
	Requested   bool   `json:"requested"` // the account has an open request for it
}

// OfferedGroup is a group a decider may add the account that asked to: linked to the app, and one whose
// members the decider may change. OtherApps are the other apps it lets its members sign in to or tells
// about them, so the decider sees what else comes with it.
type OfferedGroup struct {
	ID          string   `json:"id"`
	DisplayName string   `json:"display_name"`
	Description string   `json:"description"`
	OtherApps   []string `json:"other_apps"`
}

var (
	// ErrNotRequestable: the app cannot be asked for (not requestable, disabled, open to anyone, or the
	// account may sign in to it already).
	ErrNotRequestable = errors.New("this app cannot be requested")
	// ErrAlreadyRequested: the account already has an open request for the app.
	ErrAlreadyRequested = errors.New("there is already an open request for this app")
	// ErrRequestNotOpen: the request was decided or withdrawn already, or does not exist.
	ErrRequestNotOpen = errors.New("the request is not open")
	// ErrRequesterUnavailable: the account that asked is disabled or deleted, so it cannot be approved (it
	// can still be denied).
	ErrRequesterUnavailable = errors.New("the account that asked is disabled or deleted")
	// ErrGroupNotLinked: an approval named a group that is not linked to the app.
	ErrGroupNotLinked = errors.New("the group is not linked to the app")
)

const requestColumns = `q.id, q.app_id, p.pretty_name, q.account_id, a.username, COALESCE(a.display_name, ''),
	q.message, q.created_at, COALESCE(q.decision, ''), q.decided_at, COALESCE(q.group_id::text, ''), COALESCE(g.display_name, '')`

const requestFrom = ` FROM access_request q JOIN app p ON p.id = q.app_id JOIN account a ON a.id = q.account_id
	LEFT JOIN user_group g ON g.id = q.group_id`

func queryRequests(ctx context.Context, query string, args ...any) ([]AccessRequest, error) {
	rows, err := pool(ctx).Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AccessRequest{}
	for rows.Next() {
		var q AccessRequest
		var decided sql.NullTime
		if err := rows.Scan(&q.ID, &q.AppID, &q.AppName, &q.AccountID, &q.Username, &q.DisplayName,
			&q.Message, &q.CreatedAt, &q.Decision, &decided, &q.GroupID, &q.GroupName); err != nil {
			return nil, err
		}
		if decided.Valid {
			t := decided.Time.UTC()
			q.DecidedAt = &t
		}
		q.CreatedAt = q.CreatedAt.UTC()
		out = append(out, q)
	}
	return out, rows.Err()
}

// requestableApp is the condition for app p to be one account $1 may ask for: requestable, enabled, open
// only to its groups, the account in none of them, and owning none of them (it adds itself).
const requestableApp = `p.requestable AND p.enabled AND p.access_rule = 'groups'
	AND NOT EXISTS (SELECT 1 FROM app_group ag JOIN group_member m ON m.group_id = ag.group_id
	                WHERE ag.app_id = p.id AND m.account_id = $1 AND ` + activeMember + `)
	AND NOT EXISTS (SELECT 1 FROM app_group ag JOIN user_group lg ON lg.id = ag.group_id
	                JOIN group_member m ON m.group_id = lg.owner_group_id
	                WHERE ag.app_id = p.id AND m.account_id = $1 AND NOT lg.is_system AND ` + activeMember + `)`

// RequestableApps lists the apps the account may ask for access to. With appID, only that app (or none).
func RequestableApps(ctx context.Context, accountID, appID string) ([]RequestableApp, error) {
	rows, err := pool(ctx).Query(
		`SELECT p.id, p.pretty_name, p.description, COALESCE('/media/' || p.logo_id, ''),
		        EXISTS (SELECT 1 FROM access_request q WHERE q.app_id = p.id AND q.account_id = $1 AND q.decision IS NULL)
		 FROM app p
		 WHERE `+requestableApp+` AND ($2 = '' OR p.id::text = $2)
		 ORDER BY lower(p.pretty_name), p.name`, accountID, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RequestableApp{}
	for rows.Next() {
		var a RequestableApp
		if err := rows.Scan(&a.ID, &a.DisplayName, &a.Description, &a.LogoURL, &a.Requested); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RequestAccess records the account's request for access to the app, with its audit entries (given the
// request's id) in the same transaction.
func RequestAccess(ctx context.Context, accountID, appID, message string, events ...AuditEvent) (AccessRequest, error) {
	if !IsUUID(appID) {
		return AccessRequest{}, ErrNotRequestable
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return AccessRequest{}, err
	}
	defer tx.Rollback()
	var id string
	err = tx.QueryRow(
		`INSERT INTO access_request (app_id, account_id, message)
		 SELECT p.id, $1, $3 FROM app p WHERE p.id = $2 AND `+requestableApp+`
		 RETURNING id`, accountID, appID, message).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return AccessRequest{}, ErrNotRequestable
	case IsUniqueViolation(err):
		return AccessRequest{}, ErrAlreadyRequested
	case err != nil:
		return AccessRequest{}, err
	}
	if err := writeEvents(tx, events, "request", id); err != nil {
		return AccessRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccessRequest{}, err
	}
	return GetAccessRequest(ctx, id)
}

// GetAccessRequest returns one request, or ErrRequestNotOpen when there is none.
func GetAccessRequest(ctx context.Context, id string) (AccessRequest, error) {
	if !IsUUID(id) {
		return AccessRequest{}, ErrRequestNotOpen
	}
	qs, err := queryRequests(ctx, `SELECT `+requestColumns+requestFrom+` WHERE q.id = $1`, id)
	if err != nil {
		return AccessRequest{}, err
	}
	if len(qs) == 0 {
		return AccessRequest{}, ErrRequestNotOpen
	}
	return qs[0], nil
}

// MyAccessRequests lists the account's requests: open ones, and those decided in the last 30 days.
func MyAccessRequests(ctx context.Context, accountID string) ([]AccessRequest, error) {
	return queryRequests(ctx, `SELECT `+requestColumns+requestFrom+` WHERE q.account_id = $1 ORDER BY q.created_at DESC`, accountID)
}

// decidesFor is the condition for account $1 to decide requests for app p: an owner of a group linked to
// it, so every request it sees is one it can approve.
const decidesFor = `EXISTS (SELECT 1 FROM app_group ag JOIN user_group lg ON lg.id = ag.group_id
	JOIN group_member m ON m.group_id = lg.owner_group_id AND m.account_id = $1 AND ` + activeMember + `
	WHERE ag.app_id = p.id AND NOT lg.is_system)`

// OpenAccessRequests lists the open requests the account decides, oldest first: every one for a Guardian
// administrator (all), otherwise those for apps whose linked groups it owns.
func OpenAccessRequests(ctx context.Context, accountID string, all bool) ([]AccessRequest, error) {
	return queryRequests(ctx, `SELECT `+requestColumns+requestFrom+`
		WHERE q.decision IS NULL AND a.deleted_at IS NULL AND ($2 OR `+decidesFor+`)
		ORDER BY q.created_at`, accountID, all)
}

// DecidesAccessRequests reports whether the account decides requests for the app (an owner of a linked
// group). Guardian administrators are checked by the caller.
func DecidesAccessRequests(ctx context.Context, accountID, appID string) (bool, error) {
	var ok bool
	err := pool(ctx).QueryRow(`SELECT EXISTS (SELECT 1 FROM app p WHERE p.id = $2 AND `+decidesFor+`)`, accountID, appID).Scan(&ok)
	return ok, err
}

// OfferedGroups are the groups linked to the app that the account may add the one who asked to: all of
// them for a Guardian administrator (all), otherwise the ones it owns.
func OfferedGroups(ctx context.Context, accountID, appID string, all bool) ([]OfferedGroup, error) {
	rows, err := pool(ctx).Query(
		`SELECT g.id, g.display_name, g.description,
		        ARRAY(SELECT o.pretty_name FROM app_group oag JOIN app o ON o.id = oag.app_id
		              WHERE oag.group_id = g.id AND o.id <> $2 ORDER BY lower(o.pretty_name))
		 FROM app_group ag JOIN user_group g ON g.id = ag.group_id
		 WHERE ag.app_id = $2 AND ($3 OR (NOT g.is_system AND EXISTS (SELECT 1 FROM group_member m
		       WHERE m.group_id = g.owner_group_id AND m.account_id = $1 AND `+activeMember+`)))
		 ORDER BY lower(g.display_name), g.key`, accountID, appID, all)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OfferedGroup{}
	for rows.Next() {
		var g OfferedGroup
		if err := rows.Scan(&g.ID, &g.DisplayName, &g.Description, scanArray(&g.OtherApps)); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// adminsTold is the condition for Guardian administrators to be told about requests for app p (see
// AccessDeciders): a linked group without owners, or owned by the administrators' group ($3 is its key), or
// no owner of a linked group who could be told.
const adminsTold = `(EXISTS (SELECT 1 FROM app_group ag JOIN user_group lg ON lg.id = ag.group_id
	        WHERE ag.app_id = p.id AND (lg.owner_group_id IS NULL OR lg.owner_group_id = (SELECT id FROM user_group WHERE key = $3)))
	OR NOT EXISTS (SELECT 1 FROM app_group ag JOIN user_group lg ON lg.id = ag.group_id
	        JOIN group_member m ON m.group_id = lg.owner_group_id JOIN account o ON o.id = m.account_id
	        WHERE ag.app_id = p.id AND ` + activeMember + ` AND o.status = 'active' AND o.deleted_at IS NULL AND o.email IS NOT NULL))`

// waitingFor is the condition for request q to have waited longer than account $1 wants to be told about
// (KindAccessRequestWaiting, not off), for a Guardian administrator.
var waitingFor = `(COALESCE((SELECT delivery FROM notification_setting WHERE account_id = $1 AND kind = '` + KindAccessRequestWaiting + `'), 'now') <> 'off'
	AND q.created_at < now() - make_interval(days => COALESCE((SELECT waiting_days FROM notification_schedule WHERE account_id = $1), ` + strconv.Itoa(defaultWaitingDays) + `)))`

// CountAccessRequestsToDecide is how many open requests are for the account to decide now (Home's "Needs
// your attention"): those for apps whose linked groups it owns; and for a Guardian administrator (admin),
// also those nobody else decides and those left waiting longer than it chose (none when it turned that
// notification off). The Requests page still lists every open request for an administrator.
func CountAccessRequestsToDecide(ctx context.Context, accountID string, admin bool) (int, error) {
	var n int
	err := pool(ctx).QueryRow(`SELECT count(*) FROM access_request q JOIN app p ON p.id = q.app_id
		JOIN account a ON a.id = q.account_id
		WHERE q.decision IS NULL AND a.deleted_at IS NULL
		  AND (`+decidesFor+` OR ($2 AND (`+adminsTold+` OR `+waitingFor+`)))`, accountID, admin, AdminGroupKey).Scan(&n)
	return n, err
}

// WaitingAlert is one Guardian administrator to tell that requests have waited longer than it chose.
type WaitingAlert struct {
	Account
	Requests int // how many, newly past its waiting period
	Days     int // its waiting period
}

// ClaimWaitingRequests finds, for each Guardian administrator with a confirmed address and the
// KindAccessRequestWaiting notification on, the open requests (not its own) that waited longer than it
// chose and that it was not told about yet, and marks them told, so each request is brought to each
// administrator once.
func ClaimWaitingRequests(ctx context.Context) ([]WaitingAlert, error) {
	tx, err := pool(ctx).Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`WITH admins AS (
			SELECT a.id, COALESCE(s.waiting_days, $2) AS days FROM account a
			JOIN group_member m ON m.account_id = a.id JOIN user_group g ON g.id = m.group_id AND g.key = $1
			LEFT JOIN notification_schedule s ON s.account_id = a.id
			WHERE `+activeMember+` AND a.status = 'active' AND a.deleted_at IS NULL AND a.email IS NOT NULL
			  AND COALESCE((SELECT delivery FROM notification_setting n WHERE n.account_id = a.id AND n.kind = $3), 'now') <> 'off'),
		claimed AS (
			INSERT INTO access_request_alert (request_id, account_id)
			SELECT q.id, ad.id FROM access_request q JOIN account r ON r.id = q.account_id CROSS JOIN admins ad
			WHERE q.decision IS NULL AND r.deleted_at IS NULL AND q.account_id <> ad.id
			  AND q.created_at < now() - make_interval(days => ad.days)
			ON CONFLICT DO NOTHING
			RETURNING account_id)
		SELECT c.account_id, count(*), ad.days FROM claimed c JOIN admins ad ON ad.id = c.account_id
		GROUP BY c.account_id, ad.days`, AdminGroupKey, defaultWaitingDays, KindAccessRequestWaiting)
	if err != nil {
		return nil, err
	}
	type claim struct {
		id      string
		n, days int
	}
	var claims []claim
	for rows.Next() {
		var c claim
		if err := rows.Scan(&c.id, &c.n, &c.days); err != nil {
			rows.Close()
			return nil, err
		}
		claims = append(claims, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	out := make([]WaitingAlert, 0, len(claims))
	for _, c := range claims {
		acct, err := GetAccount(ctx, c.id)
		if err != nil {
			return out, err
		}
		out = append(out, WaitingAlert{Account: acct, Requests: c.n, Days: c.days})
	}
	return out, nil
}

// WithdrawAccessRequest withdraws the account's own open request, with its audit entries (given the app's
// id) in the same transaction.
func WithdrawAccessRequest(ctx context.Context, accountID, requestID string, events ...AuditEvent) (AccessRequest, error) {
	if !IsUUID(requestID) {
		return AccessRequest{}, ErrRequestNotOpen
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return AccessRequest{}, err
	}
	defer tx.Rollback()
	var appID string
	err = tx.QueryRow(`UPDATE access_request SET decision = 'withdrawn', decided_at = now()
		WHERE id = $1 AND account_id = $2 AND decision IS NULL RETURNING app_id`, requestID, accountID).Scan(&appID)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRequest{}, ErrRequestNotOpen
	}
	if err != nil {
		return AccessRequest{}, err
	}
	for i := range events {
		events[i].App = appID
	}
	if err := writeEvents(tx, events); err != nil {
		return AccessRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccessRequest{}, err
	}
	return GetAccessRequest(ctx, requestID)
}

// DecideAccessRequest approves or denies an open request. An approval adds the account to groupID, which
// must be linked to the request's app (ErrGroupNotLinked), until expiresAt if given, in the same
// transaction; a membership that already exists is kept as it is. Whether the decider may add members to
// the group is checked by the caller.
func DecideAccessRequest(ctx context.Context, requestID, by string, approve bool, groupID string, expiresAt *time.Time, events ...AuditEvent) (AccessRequest, error) {
	if !IsUUID(requestID) {
		return AccessRequest{}, ErrRequestNotOpen
	}
	if approve && !IsUUID(groupID) {
		return AccessRequest{}, ErrGroupNotLinked
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return AccessRequest{}, err
	}
	defer tx.Rollback()
	decision, group := "denied", any(nil)
	if approve {
		decision, group = "approved", groupID
	}
	var accountID, appID string
	err = tx.QueryRow(`UPDATE access_request SET decision = $2, decided_by = $3, decided_at = now(), group_id = $4
		WHERE id = $1 AND decision IS NULL RETURNING account_id, app_id`,
		requestID, decision, by, group).Scan(&accountID, &appID)
	if errors.Is(err, sql.ErrNoRows) {
		return AccessRequest{}, ErrRequestNotOpen
	}
	if err != nil {
		return AccessRequest{}, err
	}
	if approve {
		var linked, active bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM app_group WHERE app_id = $1 AND group_id = $2 FOR SHARE)`,
			appID, groupID).Scan(&linked); err != nil {
			return AccessRequest{}, err
		}
		if !linked {
			return AccessRequest{}, ErrGroupNotLinked
		}
		if err := tx.QueryRow(`SELECT status = 'active' AND deleted_at IS NULL FROM account WHERE id = $1`,
			accountID).Scan(&active); err != nil {
			return AccessRequest{}, err
		}
		if !active {
			return AccessRequest{}, ErrRequesterUnavailable
		}
		if _, err := tx.Exec(`INSERT INTO group_member (group_id, account_id, added_by, expires_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (group_id, account_id) DO UPDATE SET expires_at = EXCLUDED.expires_at, added_by = EXCLUDED.added_by,
			    added_at = now()
			WHERE group_member.expires_at IS NOT NULL AND group_member.expires_at <= now()`,
			groupID, accountID, by, expiresAt); err != nil {
			return AccessRequest{}, err
		}
	}
	if err := writeEvents(tx, events, "target", accountID); err != nil {
		return AccessRequest{}, err
	}
	if err := tx.Commit(); err != nil {
		return AccessRequest{}, err
	}
	return GetAccessRequest(ctx, requestID)
}

// AccessDecider is an account told about requests for an app. ByAdmin: it is told only as a Guardian
// administrator (for a linked group without owners, or one the administrators' group owns, or because
// nobody else would be), not as a group owner.
type AccessDecider struct {
	Account
	ByAdmin bool
}

// AccessDeciders are the accounts told about a request for the app, with a confirmed email address: the
// active members of the owner group of each linked group (the administrators' group for a linked group
// without owners). When that is nobody, Guardian administrators are told.
func AccessDeciders(ctx context.Context, appID string) ([]AccessDecider, error) {
	query := `WITH admins AS (SELECT id FROM user_group WHERE key = $2),
		via AS (
			SELECT COALESCE(lg.owner_group_id, (SELECT id FROM admins)) AS gid,
			       lg.owner_group_id IS NULL OR lg.owner_group_id = (SELECT id FROM admins) AS by_admin
			FROM app_group ag JOIN user_group lg ON lg.id = ag.group_id WHERE ag.app_id = $1
			UNION ALL
			SELECT id, TRUE FROM admins WHERE $3)
		SELECT ` + accountColumns + `,
		       (SELECT bool_and(v.by_admin) FROM via v JOIN group_member m ON m.group_id = v.gid
		        WHERE m.account_id = account.id AND ` + activeMember + `)
		FROM account
		WHERE status = 'active' AND deleted_at IS NULL AND email IS NOT NULL
		  AND EXISTS (SELECT 1 FROM via v JOIN group_member m ON m.group_id = v.gid
		              WHERE m.account_id = account.id AND ` + activeMember + `)
		ORDER BY username`
	read := func(adminsToo bool) ([]AccessDecider, error) {
		rows, err := pool(ctx).Query(query, appID, AdminGroupKey, adminsToo)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []AccessDecider
		for rows.Next() {
			var d AccessDecider
			acct, err := scanAccount(rows, &d.ByAdmin)
			if err != nil {
				return nil, err
			}
			d.Account = acct
			out = append(out, d)
		}
		return out, rows.Err()
	}
	out, err := read(false)
	if err != nil || len(out) > 0 {
		return out, err
	}
	return read(true)
}

// pruneAccessRequests removes decided requests older than 30 days.
const pruneAccessRequests = `DELETE FROM access_request WHERE decided_at < now() - interval '30 days'`
