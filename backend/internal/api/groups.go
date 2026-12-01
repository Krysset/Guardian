package api

import (
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/httpx"
	"guardian/internal/oidc"
	db "guardian/internal/store"
	"guardian/internal/web"
)

// Groups: administrators (members of guardian-admins) may do everything. A group's owners, the members
// of its owner group, may only see it and list, add and remove its members. Nothing is cached, so a
// change is seen by the next check on every replica.

// groupKeyRe: lower case, so a key reads the same everywhere it is typed into an app's configuration.
var groupKeyRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

func groupFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrGroupNotFound):
		httpx.Error(w, http.StatusNotFound, "Group not found")
	case errors.Is(err, db.ErrSystemGroup):
		httpx.Error(w, http.StatusForbidden, "Built-in groups cannot be changed or deleted")
	case errors.Is(err, db.ErrLastAdmin):
		httpx.ErrorCode(w, http.StatusConflict, "last_admin", "Guardian must keep at least one active administrator whose membership does not expire")
	case errors.Is(err, db.ErrInvalidOwner):
		httpx.Error(w, http.StatusBadRequest, "owner_group_id must be another existing group")
	case errors.Is(err, db.ErrAppNotFound):
		httpx.Error(w, http.StatusBadRequest, "The app to bind the group to does not exist")
	case errors.Is(err, db.ErrAlreadyBound):
		httpx.ErrorCode(w, http.StatusConflict, "already_bound", "The group is already bound to an app; a binding cannot be changed")
	case errors.Is(err, db.ErrOwnerJoinsByDefault):
		httpx.ErrorCode(w, http.StatusBadRequest, "owner_joins_by_default",
			"Every new account joins that group, so it cannot own groups or apps (and a group that does cannot be joined by every new account)")
	case errors.Is(err, db.ErrHiddenRequestable):
		httpx.ErrorCode(w, http.StatusBadRequest, "hidden_requestable", "A hidden group cannot be open to requests")
	case errors.Is(err, db.ErrLinkedElsewhere):
		httpx.ErrorCode(w, http.StatusConflict, "linked_elsewhere", "The group is linked to another app; unlink it there first")
	case db.IsUniqueViolation(err):
		httpx.Error(w, http.StatusConflict, "A group with that key already exists")
	default:
		slog.Error("group change failed", "error", err)
		httpx.Error(w, http.StatusInternalServerError, "Request failed")
	}
}

// groupAccess decides whether the caller may see and change the members of the group in the URL. It
// returns how the right was obtained ("admin" or "owner:<owner group key>") for the audit log. When
// access is refused it has already written the response.
func groupAccess(w http.ResponseWriter, r *http.Request) (group db.Group, via string, ok bool) {
	group, err := db.GetGroup(chi.URLParam(r, "group"))
	if err != nil {
		groupFail(w, err)
		return db.Group{}, "", false
	}
	admin, err := db.IsAdmin(httpx.AccountID(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Internal Server Error")
		return db.Group{}, "", false
	}
	if admin {
		if !httpx.RequireMFASession(w, r) {
			return db.Group{}, "", false
		}
		return group, "admin", true
	}
	ownerKey, owns, err := db.OwnsGroup(httpx.AccountID(r), group.ID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Internal Server Error")
		return db.Group{}, "", false
	}
	if !owns {
		httpx.Error(w, http.StatusForbidden, "Only administrators and the group's owners may do this")
		return db.Group{}, "", false
	}
	if !httpx.RequireMFASession(w, r) {
		return db.Group{}, "", false
	}
	return group, "owner:" + ownerKey, true
}

// listGroups returns every group to an administrator, and to anyone else the groups they own.
func listGroups(w http.ResponseWriter, r *http.Request) {
	admin, err := db.IsAdmin(httpx.AccountID(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	var groups []db.Group
	if admin {
		if !httpx.RequireMFASession(w, r) {
			return
		}
		groups, err = db.ListGroups()
	} else {
		groups, err = db.ListGroupsOwnedBy(httpx.AccountID(r))
	}
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Failed to list groups")
		return
	}
	httpx.JSON(w, http.StatusOK, list(groups))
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
		httpx.Error(w, http.StatusBadRequest, msg)
		return
	}
	if req.Hidden && req.Requestable {
		groupFail(w, db.ErrHiddenRequestable)
		return
	}
	id, err := db.CreateGroup(req.Key, req.DisplayName, req.Description, req.OwnerGroupID, req.BoundAppID)
	if err != nil {
		groupFail(w, err)
		return
	}
	if req.Hidden || req.Requestable || req.JoinByDefault {
		if err := db.UpdateGroup(id, db.GroupUpdate{Hidden: &req.Hidden, Requestable: &req.Requestable, JoinByDefault: &req.JoinByDefault}); err != nil {
			groupFail(w, err)
			return
		}
	}
	db.Audit("group.created", httpx.AccountID(r), req.BoundAppID, httpx.ClientIP(r),
		map[string]any{"group": id, "key": req.Key, "owner_group": req.OwnerGroupID, "bound_app": req.BoundAppID})
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, err)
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
		httpx.Error(w, http.StatusBadRequest, msg)
		return
	}
	source := chi.URLParam(r, "group")
	if !db.IsUUID(source) {
		groupFail(w, db.ErrGroupNotFound)
		return
	}
	id, n, err := db.CopyGroup(source, req.Key, req.DisplayName, req.Description, req.OwnerGroupID, httpx.AccountID(r))
	if err != nil {
		groupFail(w, err)
		return
	}
	db.Audit("group.copied", httpx.AccountID(r), "", httpx.ClientIP(r),
		map[string]any{"group": id, "key": req.Key, "from": source, "members": n, "owner_group": req.OwnerGroupID})
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, err)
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
	if err := db.BindGroup(id, req.AppID); err != nil {
		groupFail(w, err)
		return
	}
	db.Audit("group.bound", httpx.AccountID(r), req.AppID, httpx.ClientIP(r), map[string]any{"group": id})
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, err)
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
		httpx.Error(w, http.StatusBadRequest, "A group's key cannot be changed")
		return
	}
	if (req.DisplayName != nil && (*req.DisplayName == "" || len(*req.DisplayName) > 128)) ||
		(req.Description != nil && len(*req.Description) > 1024) {
		httpx.Error(w, http.StatusBadRequest, "display_name must be 1-128 characters; description may be up to 1024 characters")
		return
	}
	if req.OwnerGroupID != nil && *req.OwnerGroupID != "" && !db.IsUUID(*req.OwnerGroupID) {
		httpx.Error(w, http.StatusBadRequest, "owner_group_id must be another existing group")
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
			groupFail(w, err)
			return
		}
		if !rightsReauth(w, r, g) {
			return
		}
	}
	err := db.UpdateGroup(id, db.GroupUpdate{DisplayName: req.DisplayName, Description: req.Description, OwnerGroupID: req.OwnerGroupID,
		Hidden: req.Hidden, Requestable: req.Requestable, JoinByDefault: req.JoinByDefault})
	if err != nil {
		groupFail(w, err)
		return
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
	db.Audit("group.updated", httpx.AccountID(r), "", httpx.ClientIP(r), detail)
	group, err := db.GetGroup(id)
	if err != nil {
		groupFail(w, err)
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
		err = db.DeleteGroup(id)
	}
	if err != nil {
		groupFail(w, err)
		return
	}
	db.Audit("group.deleted", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"group": id, "key": group.Key})
	httpx.NoContent(w)
}

func listGroupMembers(w http.ResponseWriter, r *http.Request) {
	group, _, ok := groupAccess(w, r)
	if !ok {
		return
	}
	members, err := db.ListGroupMembers(group.ID)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Failed to list members")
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
		httpx.Error(w, http.StatusBadRequest, "expires_at must be in the future")
		return
	}
	member, err := db.GetAccount(chi.URLParam(r, "account"))
	if err != nil || member.Status != "active" {
		httpx.Error(w, http.StatusNotFound, "Account not found")
		return
	}
	if !rightsReauth(w, r, group) {
		return
	}
	if err := db.AddGroupMember(group.ID, member.ID, httpx.AccountID(r), req.ExpiresAt); err != nil {
		groupFail(w, err)
		return
	}
	db.Audit("group.member_added", httpx.AccountID(r), "", httpx.ClientIP(r),
		map[string]any{"group": group.ID, "key": group.Key, "account": member.ID, "via": via, "expires_at": req.ExpiresAt})
	httpx.NoContent(w)
}

func removeGroupMember(w http.ResponseWriter, r *http.Request) {
	group, via, ok := groupAccess(w, r)
	if !ok {
		return
	}
	member := chi.URLParam(r, "account")
	if !db.IsUUID(member) {
		httpx.Error(w, http.StatusNotFound, "Account not found")
		return
	}
	if !rightsReauth(w, r, group) {
		return
	}
	if err := db.RemoveGroupMember(group.ID, member); err != nil {
		groupFail(w, err)
		return
	}
	// Apps linked to this group are told to drop what they hold for the user, so the change reaches apps
	// with back-channel logout at once instead of at their next refresh.
	notices, err := db.GroupChangeLogoutNotices(member, group.ID)
	if err != nil {
		slog.Error("failed to look up apps to notify about a group change", "error", err)
	}
	oidc.SendLogoutNotices(notices)
	db.Audit("group.member_removed", httpx.AccountID(r), "", httpx.ClientIP(r),
		map[string]any{"group": group.ID, "key": group.Key, "account": member, "via": via, "apps_notified": len(notices)})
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
		groupFail(w, err)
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
	if req.Approve == nil {
		httpx.Error(w, http.StatusBadRequest, "approve (true or false) is required")
		return
	}
	if req.ExpiresAt != nil && (!*req.Approve || !req.ExpiresAt.After(time.Now())) {
		httpx.Error(w, http.StatusBadRequest, "expires_at must be in the future, and only goes with an approval")
		return
	}
	group, via, ok := groupAccess(w, r)
	if !ok {
		return
	}
	// An approval adds a member, so it asks for a recent sign-in where adding one would.
	if *req.Approve && !rightsReauth(w, r, group) {
		return
	}
	q, err := web.DecideRequest(r, group.ID, chi.URLParam(r, "request"), via, *req.Approve, req.ExpiresAt)
	if errors.Is(err, db.ErrRequestNotOpen) {
		httpx.ErrorCode(w, http.StatusConflict, "request_not_open", "The request was decided or withdrawn already")
		return
	}
	if errors.Is(err, db.ErrRequesterUnavailable) {
		httpx.ErrorCode(w, http.StatusConflict, "requester_unavailable", "The account that asked is disabled or deleted; deny the request instead")
		return
	}
	if err != nil {
		groupFail(w, err)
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
		groupFail(w, err)
		return false
	}
	return !rights || httpx.RequireReauth(w, r)
}
