package api

import (
	"database/sql"
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"guardian/internal/httpx"
	db "guardian/internal/store"
)

var eventTypeRe = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)*$`)

// listAudit returns the audit log, newest first. ?event= filters on one event type, ?account= on the
// account that acted, ?about= and ?username= on entries an account did or that were done to it, ?app= on an
// app; ?cursor= continues from next_cursor; ?limit= is 1-200 (default 50).
//
// Guardian admins read all of it. An app's admins read the entries about their app (?app= is then
// required), without IP addresses.
func listAudit(w http.ResponseWriter, r *http.Request) {
	limit, ok := pageLimit(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := db.AuditFilter{EventType: q.Get("event"), AccountID: q.Get("account"), About: q.Get("about"), App: q.Get("app"), Limit: limit + 1}
	if f.EventType != "" && (len(f.EventType) > 64 || !eventTypeRe.MatchString(f.EventType)) {
		httpx.Error(w, http.StatusBadRequest, "event must be an event type such as login.failure")
		return
	}
	if (f.AccountID != "" && !db.IsUUID(f.AccountID)) || (f.About != "" && !db.IsUUID(f.About)) || (f.App != "" && !db.IsUUID(f.App)) {
		httpx.Error(w, http.StatusBadRequest, "account and about must be account ids, and app an app id")
		return
	}
	if c := q.Get("cursor"); c != "" {
		n, err := strconv.ParseInt(c, 10, 64)
		if err != nil || n < 1 {
			httpx.Error(w, http.StatusBadRequest, "cursor must be a next_cursor value from a previous page")
			return
		}
		f.Before = n
	}
	admin, err := db.IsAdmin(httpx.AccountID(r))
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Failed to read the audit log")
		return
	}
	if !admin {
		_, owns, err := db.AppAdminVia(httpx.AccountID(r), r.URL.Query().Get("app"))
		if err != nil {
			httpx.Error(w, http.StatusInternalServerError, "Failed to read the audit log")
			return
		}
		if !owns {
			httpx.Error(w, http.StatusForbidden, "Only administrators, and an app's admins for that app (?app=), may read the audit log")
			return
		}
	}
	if !httpx.RequireMFASession(w, r) {
		return
	}
	if u := q.Get("username"); u != "" {
		if f.About != "" {
			httpx.Error(w, http.StatusBadRequest, "use about or username, not both")
			return
		}
		id, err := db.AccountIDByUsername(u)
		if errors.Is(err, sql.ErrNoRows) && !admin {
			// An app's admins learn nothing about accounts beyond their app's entries: an unknown username
			// looks like one with no entries. Administrators can list accounts anyway, so they are told.
			id, err = "00000000-0000-0000-0000-000000000000", nil
		}
		if errors.Is(err, sql.ErrNoRows) {
			httpx.ErrorCode(w, http.StatusNotFound, "account_not_found", "No account has that username")
			return
		} else if err != nil {
			httpx.Error(w, http.StatusInternalServerError, "Failed to read the audit log")
			return
		}
		f.About = id
	}
	entries, err := db.ListAudit(f)
	if err != nil {
		httpx.Error(w, http.StatusInternalServerError, "Failed to read the audit log")
		return
	}
	resp := map[string]any{"next_cursor": nil}
	if len(entries) > limit {
		entries = entries[:limit]
		resp["next_cursor"] = strconv.FormatInt(entries[limit-1].ID, 10)
	}
	if !admin {
		for i := range entries {
			entries[i].IPAddress = ""
		}
	}
	resp["items"] = entries
	httpx.JSON(w, http.StatusOK, resp)
}
