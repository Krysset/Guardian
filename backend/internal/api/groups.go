package api

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/account"
	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/logout"
	db "guardian/internal/store"
)

// Groups: administrators (members of guardian-admins) may do everything. A group's owners, the members
// of its owner group, may only see it and list, add and remove its members. Nothing is cached, so a
// change is seen by the next check on every replica.

// groupKeyRe: lower case, so a key reads the same everywhere it is typed into an app's configuration.
var groupKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

func groupFail(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, db.ErrGroupNotFound):
		httpx.Fail(w, r, fault.GroupNotFound)
	case errors.Is(err, db.ErrSystemGroup):
		httpx.Fail(w, r, fault.BuiltInGroup)
	case errors.Is(err, db.ErrLastAdmin):
		httpx.Fail(w, r, fault.LastAdmin)
	case errors.Is(err, db.ErrInvalidOwner):
		httpx.Fail(w, r, fault.InvalidOwner)
	case errors.Is(err, db.ErrAppNotFound):
		httpx.Fail(w, r, fault.BindTargetGone)
	case errors.Is(err, db.ErrAlreadyBound):
		httpx.Fail(w, r, fault.AlreadyBound)
	case errors.Is(err, db.ErrOwnerJoinsByDefault):
		httpx.Fail(w, r, fault.OwnerJoinsAll)
	case errors.Is(err, db.ErrHiddenRequestable):
		httpx.Fail(w, r, fault.HiddenRequest)
	case errors.Is(err, db.ErrLinkedElsewhere):
		httpx.Fail(w, r, fault.LinkedElsewhere)
	case db.IsUniqueViolation(err):
		httpx.Fail(w, r, fault.GroupKeyTaken)
	default:
		httpx.Fail(w, r, fault.Internal.From(err))
	}
}

// groupAccess decides whether the caller may see and change the members of the group in the URL. It
// returns how the right was obtained ("admin" or "owner:<owner group key>") for the audit log. When
// access is refused it has already written the response.
func groupAccess(w http.ResponseWriter, r *http.Request) (group db.Group, via string, ok bool) {
	group, err := db.GetGroup(chi.URLParam(r, "group"))
	if err != nil {
		groupFail(w, r, err)
		return db.Group{}, "", false
	}
	via, ok = delegated(w, r, func(account string) (string, bool, error) { return db.OwnsGroup(account, group.ID) },
		"Only administrators and the group's owners may do this")
	return group, via, ok
}

// listGroups returns every group to an administrator, and to anyone else the groups they own.
func listGroups(w http.ResponseWriter, r *http.Request) {
	listDelegated(w, r, db.ListGroups, db.ListGroupsOwnedBy, func(w http.ResponseWriter, r *http.Request, err error) {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to list groups"))
	})
}

func getGroup(w http.ResponseWriter, r *http.Request) {
	if group, _, ok := groupAccess(w, r); ok {
		httpx.JSON(w, http.StatusOK, group)
	}
}

func createGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key           string `json:"key"`
		DisplayName   string `json:"display_name"`
		Description   string `json:"description"`
		OwnerGroupID  string `json:"owner_group_id"`
		BoundAppID    string `json:"bound_app_id"` // optional: a single-app group, bound to this app for good
		Hidden        bool   `json:"hidden"`
		Requestable   bool   `json:"requestable"`
		JoinByDefault bool   `json:"join_by_default"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if msg := checkNewGroup(req.Key, req.DisplayName, req.Description, req.OwnerGroupID); msg != "" {
		httpx.Fail(w, r, fault.Invalid.With(msg))
		return
	}
	if req.Hidden && req.Requestable {
		groupFail(w, r, db.ErrHiddenRequestable)
		return
	}
	// Choosing an owner group hands its members rights over the new group: protected, as on PATCH.
	if req.OwnerGroupID != "" && !httpx.RequireReauth(w, r) {
		return
	}
	id, err := db.CreateGroup(req.Key, req.DisplayName, req.Description, req.OwnerGroupID, req.BoundAppID,
		db.Event("group.created", httpx.AccountID(r), req.BoundAppID, httpx.ClientIP(r),
			map[string]any{"key": req.Key, "owner_group": req.OwnerGroupID, "bound_app": req.BoundAppID}))
	if err != nil {
		groupFail(w, r, err)
		return
	}
	if req.Hidden || req.Requestable || req.JoinByDefault {
		if err := db.UpdateGroup(id, db.GroupUpdate{Hidden: &req.Hidden, Requestable: &req.Requestable, JoinByDefault: &req.JoinByDefault}); err != nil {
			groupFail(w, r, err)
			return
		}
	}
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, group)
}

// copyGroup makes a new group with the members (and their expiry dates) of the group in the URL. The new
// group's key, names and owner group are given like a new group's; it is linked to no app.
func copyGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key          string `json:"key"`
		DisplayName  string `json:"display_name"`
		Description  string `json:"description"`
		OwnerGroupID string `json:"owner_group_id"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if msg := checkNewGroup(req.Key, req.DisplayName, req.Description, req.OwnerGroupID); msg != "" {
		httpx.Fail(w, r, fault.Invalid.With(msg))
		return
	}
	source := chi.URLParam(r, "group")
	if !db.IsUUID(source) {
		groupFail(w, r, db.ErrGroupNotFound)
		return
	}
	if req.OwnerGroupID != "" && !httpx.RequireReauth(w, r) {
		return
	}
	id, _, err := db.CopyGroup(source, req.Key, req.DisplayName, req.Description, req.OwnerGroupID, httpx.AccountID(r),
		db.Event("group.copied", httpx.AccountID(r), "", httpx.ClientIP(r),
			map[string]any{"key": req.Key, "from": source, "owner_group": req.OwnerGroupID}))
	if err != nil {
		groupFail(w, r, err)
		return
	}
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusCreated, group)
}

// checkNewGroup checks the fields of a new group, and returns what is wrong ("" if nothing).
func checkNewGroup(key, displayName, description, ownerGroupID string) string {
	switch {
	case !groupKeyRe.MatchString(key):
		return "key must be 2-63 characters: lower-case letters, digits, dot, dash or underscore, starting with a letter or digit"
	case displayName == "" || len(displayName) > 128 || len(description) > 1024:
		return "display_name is required (up to 128 characters); description may be up to 1024 characters"
	case ownerGroupID != "" && !db.IsUUID(ownerGroupID):
		return "owner_group_id must be another existing group"
	}
	return ""
}

// bindGroup makes a group a single-app group: bound to one app for good and linked to it. Only a group
// linked to no other app can be bound, and a binding can never be undone or moved.
func bindGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AppID string `json:"app_id"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	id := chi.URLParam(r, "group")
	if err := db.BindGroup(id, req.AppID, db.Event("group.bound", httpx.AccountID(r), req.AppID, httpx.ClientIP(r), map[string]any{"group": id})); err != nil {
		groupFail(w, r, err)
		return
	}
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, group)
}

// updateGroup changes the display name, description or owner. The key never changes: apps match on it.
func updateGroup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key           *string `json:"key"`
		DisplayName   *string `json:"display_name"`
		Description   *string `json:"description"`
		OwnerGroupID  *string `json:"owner_group_id"` // "" removes the owner
		Hidden        *bool   `json:"hidden"`
		Requestable   *bool   `json:"requestable"`
		JoinByDefault *bool   `json:"join_by_default"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if req.Key != nil {
		httpx.Fail(w, r, fault.GroupKeyFixed)
		return
	}
	if (req.DisplayName != nil && (*req.DisplayName == "" || len(*req.DisplayName) > 128)) ||
		(req.Description != nil && len(*req.Description) > 1024) {
		httpx.Fail(w, r, fault.Invalid.With("display_name must be 1-128 characters; description may be up to 1024 characters"))
		return
	}
	if req.OwnerGroupID != nil && *req.OwnerGroupID != "" && !db.IsUUID(*req.OwnerGroupID) {
		httpx.Fail(w, r, fault.InvalidOwner)
		return
	}
	id := chi.URLParam(r, "group")
	// Choosing who owns a group decides who manages its members: a protected change. So is opening a group
	// that gives rights to requests: whoever decides them could then add themselves.
	if req.OwnerGroupID != nil && !httpx.RequireReauth(w, r) {
		return
	}
	if req.Requestable != nil && *req.Requestable {
		g, err := db.GetGroup(id)
		if err != nil {
			groupFail(w, r, err)
			return
		}
		if !rightsReauth(w, r, g) {
			return
		}
	}
	detail := map[string]any{"group": id}
	if req.OwnerGroupID != nil {
		detail["owner_group"] = *req.OwnerGroupID
	}
	for k, v := range map[string]*bool{"hidden": req.Hidden, "requestable": req.Requestable, "join_by_default": req.JoinByDefault} {
		if v != nil {
			detail[k] = *v
		}
	}
	err := db.UpdateGroup(id, db.GroupUpdate{DisplayName: req.DisplayName, Description: req.Description, OwnerGroupID: req.OwnerGroupID,
		Hidden: req.Hidden, Requestable: req.Requestable, JoinByDefault: req.JoinByDefault},
		db.Event("group.updated", httpx.AccountID(r), "", httpx.ClientIP(r), detail))
	if err != nil {
		groupFail(w, r, err)
		return
	}
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, group)
}

func deleteGroup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "group")
	if !httpx.RequireReauth(w, r) {
		return
	}
	group, err := db.GetGroup(id)
	if err == nil {
		err = db.DeleteGroup(id, db.Event("group.deleted", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"group": id, "key": group.Key}))
	}
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

func listGroupMembers(w http.ResponseWriter, r *http.Request) {
	group, _, ok := groupAccess(w, r)
	if !ok {
		return
	}
	members, err := db.ListGroupMembers(group.ID)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to list members"))
		return
	}
	httpx.JSON(w, http.StatusOK, list(members))
}

// addGroupMember adds an account to the group, or changes when its membership expires. The body is
// optional: {"expires_at": "<RFC 3339 time>"}. Without it the membership does not expire.
func addGroupMember(w http.ResponseWriter, r *http.Request) {
	group, via, ok := groupAccess(w, r)
	if !ok {
		return
	}
	var req struct {
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if r.ContentLength != 0 && !httpx.DecodeJSON(w, r, &req) {
		return
	}
	if req.ExpiresAt != nil && !req.ExpiresAt.After(time.Now()) {
		httpx.Fail(w, r, fault.Invalid.With("expires_at must be in the future"))
		return
	}
	if !rightsReauth(w, r, group) {
		return
	}
	member, err := db.GetAccount(chi.URLParam(r, "account"))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	if err != nil || member.Status != "active" {
		httpx.Fail(w, r, fault.AccountGone)
		return
	}
	if err := db.AddGroupMember(group.ID, member.ID, httpx.AccountID(r), req.ExpiresAt,
		db.Event("group.member_added", httpx.AccountID(r), "", httpx.ClientIP(r),
			map[string]any{"group": group.ID, "key": group.Key, "account": member.ID, "via": via, "expires_at": req.ExpiresAt})); err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.NoContent(w)
}

func removeGroupMember(w http.ResponseWriter, r *http.Request) {
	group, via, ok := groupAccess(w, r)
	if !ok {
		return
	}
	member := chi.URLParam(r, "account")
	if !db.IsUUID(member) {
		httpx.Fail(w, r, fault.AccountGone)
		return
	}
	if !rightsReauth(w, r, group) {
		return
	}
	// Apps linked to this group are told to drop what they hold for the user, so the change reaches apps
	// with back-channel logout at once instead of at their next refresh. Which apps does not depend on the
	// membership, so they are looked up first and the audit entry can say how many.
	notices, err := db.GroupChangeLogoutNotices(member, group.ID)
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to look up apps to notify about a group change", "error", err)
	}
	if err := db.RemoveGroupMember(group.ID, member, db.Event("group.member_removed", httpx.AccountID(r), "", httpx.ClientIP(r),
		map[string]any{"group": group.ID, "key": group.Key, "account": member, "via": via, "apps_notified": len(notices)})); err != nil {
		groupFail(w, r, err)
		return
	}
	logout.Send(r.Context(), notices)
	httpx.NoContent(w)
}

// listGroupRequests returns the open requests to join the group, for its owners and administrators.
func listGroupRequests(w http.ResponseWriter, r *http.Request) {
	group, _, ok := groupAccess(w, r)
	if !ok {
		return
	}
	requests, err := db.OpenGroupRequests(group.ID)
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, list(requests))
}

// decideGroupRequest approves (adding the membership, optionally until expires_at) or denies a request.
func decideGroupRequest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve   *bool      `json:"approve"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !httpx.DecodeJSON(w, r, &req) {
		return
	}
	group, via, ok := groupAccess(w, r)
	if !ok {
		return
	}
	if req.Approve == nil {
		httpx.Fail(w, r, fault.Invalid.With("approve (true or false) is required"))
		return
	}
	if req.ExpiresAt != nil && (!*req.Approve || !req.ExpiresAt.After(time.Now())) {
		httpx.Fail(w, r, fault.Invalid.With("expires_at must be in the future, and only goes with an approval"))
		return
	}
	// An approval adds a member, so it asks for a recent sign-in where adding one would.
	if *req.Approve && !rightsReauth(w, r, group) {
		return
	}
	q, err := account.DecideRequest(r, group.ID, chi.URLParam(r, "request"), via, *req.Approve, req.ExpiresAt)
	if errors.Is(err, db.ErrRequestNotOpen) {
		httpx.Fail(w, r, fault.RequestNotOpen)
		return
	}
	if errors.Is(err, db.ErrRequesterUnavailable) {
		httpx.Fail(w, r, fault.RequesterGone)
		return
	}
	if err != nil {
		groupFail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, q)
}

// rightsReauth asks for a recent sign-in before the members of a group that gives rights change (the
// administrators' group, or one that owns groups or apps): a stolen session must not be enough to make
// someone an administrator or an owner. It answers and returns false when the change may not go ahead.
func rightsReauth(w http.ResponseWriter, r *http.Request, g db.Group) bool {
	rights, err := db.GroupGrantsRights(g)
	if err != nil {
		groupFail(w, r, err)
		return false
	}
	return !rights || httpx.RequireReauth(w, r)
}
