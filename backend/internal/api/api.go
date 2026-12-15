// Package api is Guardian's JSON API, /api/v1. docs/openapi.yaml describes every route, and a test keeps
// the two in step.
//
// Browser routes use the session cookie and are protected against cross-site requests by the Origin
// check. The machine API (/api/v1/apps/self) uses Bearer client tokens instead.
//
// Conventions: snake_case JSON; unknown request fields are refused; lists are {"items": [...]}, with
// "next_cursor" when they are paged; errors are {"error": "<code>", "message": "<text>"}; a successful
// DELETE, or a change with nothing to return, answers 204.
package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	"guardian/internal/httpx"
)

// Router serves /api/v1.
func Router() http.Handler {
	r := chi.NewRouter()
	// Answers hold personal data and are for this request only: never cached by the browser or a proxy, and
	// never read as anything but what their Content-Type says.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			next.ServeHTTP(w, r)
		})
	})
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { httpx.Fail(w, r, fault.NoRoute) })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		httpx.Fail(w, r, fault.BadMethod)
	})

	// The machine API authenticates with Bearer tokens, not cookies, so the Origin check does not apply.
	// "self" can therefore never be an app id below.
	r.Mount("/apps/self", machineRouter())

	r.Group(func(r chi.Router) {
		r.Use(httpx.RequireSameOrigin)

		r.Group(func(r chi.Router) {
			r.Use(httpx.Authenticate)
			r.Get("/me", getMe)
			r.Patch("/me", updateMe)
			r.Put("/me/picture", putMyPicture)
			r.Delete("/me/picture", removeMyPicture)
			r.Put("/me/password", changeMyPassword)
			r.Post("/me/password/remove", startPasswordRemoval)
			r.Post("/me/password/remove/finish", finishPasswordRemoval)
			r.Put("/me/email", changeMyEmail)
			r.Delete("/me/email", removeMyEmail)
			r.Delete("/me/email/pending", cancelPendingEmail)
			r.Get("/me/home", getHome)
			r.Get("/me/notifications", getMyNotifications)
			r.Put("/me/notifications", updateMyNotifications)
			r.Get("/me/sessions", listMySessions)
			r.Delete("/me/sessions", endMyOtherSessions)
			r.Delete("/me/sessions/{session}", endMySession)
			r.Get("/me/apps", listMyApps)
			r.Delete("/me/apps/{app}", removeMyApp)
			r.Get("/me/groups", listMyGroups)
			r.Get("/me/access-requests", listMyAccessRequests)
			r.Post("/me/access-requests", askForAccess)
			r.Delete("/me/access-requests/{request}", withdrawMyAccessRequest)
			r.Post("/me/reauth", reauth)
			r.Post("/me/reauth/key", startKeyReauth)
			r.Delete("/me", deleteMe)
			r.Get("/me/export", exportMe)
			r.Post("/me/mfa/totp", startTOTPSetup)
			r.Post("/me/mfa/totp/confirm", confirmTOTPSetup)
			r.Post("/me/mfa/finish", finishSetup)
			r.Delete("/me/mfa/totp", removeTOTP)
			r.Post("/me/mfa/keys", startKeySetup)
			r.Post("/me/mfa/keys/finish", finishKeySetup)
			r.Patch("/me/mfa/keys/{key}", renameKey)
			r.Delete("/me/mfa/keys/{key}", removeKey)
			r.Post("/me/mfa/recovery-codes", renewRecoveryCodes)
			r.Post("/me/mfa/recovery-codes/finish", finishRecoveryCodes)

			// Groups: administrators may do everything; a group's owners may see it and manage its members.
			r.Get("/groups", listGroups)
			r.Get("/groups/{group}", getGroup)
			r.Get("/groups/{group}/members", listGroupMembers)
			r.Post("/groups/{group}/members", addGroupMemberByLogin)
			r.Put("/groups/{group}/members/{account}", addGroupMember)
			r.Delete("/groups/{group}/members/{account}", removeGroupMember)

			// Requests for access to apps: each answer holds only the requests the account decides (an
			// app's admins, the owners of its linked groups, Guardian administrators).
			r.Get("/access-requests", listAccessRequests)
			r.Post("/access-requests/{request}", decideAccessRequest)

			// Apps: administrators may do everything; an app's admins (its owner group's members) may see and
			// edit it, rotate its secret, link groups they own, and read its audit entries.
			r.Get("/apps", listApps)
			r.Get("/apps/{app}", getApp)
			r.Patch("/apps/{app}", updateApp)
			r.Put("/apps/{app}/logo", putAppLogo)
			r.Delete("/apps/{app}/logo", removeAppLogo)
			r.Put("/apps/{app}/access", setAppAccess)
			r.Post("/apps/{app}/secret", rotateAppSecret)
			r.Get("/audit", listAudit)
			r.Get("/scopes", listScopes)

			// Everything else is for members of guardian-admins.
			r.Group(func(r chi.Router) {
				r.Use(httpx.AdminOnly)
				r.Post("/groups", createGroup)
				r.Patch("/groups/{group}", updateGroup)
				r.Delete("/groups/{group}", deleteGroup)
				r.Post("/groups/{group}/bind", bindGroup)
				r.Post("/groups/{group}/copy", copyGroup)

				r.Get("/accounts", listAccounts)
				r.Post("/accounts", createAccount)
				r.Get("/accounts/{account}", getAccount)
				r.Patch("/accounts/{account}", updateAccount)
				r.Put("/accounts/{account}/picture", putAccountPicture)
				r.Delete("/accounts/{account}/picture", removeAccountPicture)
				r.Delete("/accounts/{account}", deleteAccount)
				r.Put("/accounts/{account}/password", setAccountPassword)
				r.Post("/accounts/{account}/mfa/reset", resetAccountMFA)
				r.Get("/accounts/deleted", listDeletedAccounts)
				r.Delete("/accounts/{account}/sessions", endAccountSessions)
				r.Get("/overview", getOverview)
				r.Post("/accounts/{account}/restore", restoreAccount)
				r.Post("/accounts/{account}/erase", eraseAccount)

				r.Post("/apps", createApp)
				r.Delete("/apps/{app}", deleteApp)
			})
		})
	})
	return r
}

// list wraps a collection in the list envelope. A nil slice becomes [].
func list[T any](items []T) map[string]any {
	if items == nil {
		items = []T{}
	}
	return map[string]any{"items": items}
}

// delegated decides whether the caller may act on one app or group: as a Guardian admin, or through the
// owner group that owner finds for the account (its key goes to the audit log). Either way the session must
// have passed two-factor (O4, A24). It returns "admin" or "owner:<key>"; when it refuses, it has answered.
func delegated(w http.ResponseWriter, r *http.Request, owner func(accountID string) (key string, owns bool, err error),
	refusal string) (via string, ok bool) {
	via = "admin"
	if !httpx.IsAdmin(r) {
		key, owns, err := owner(httpx.AccountID(r))
		if err != nil {
			httpx.Fail(w, r, fault.Internal.From(err))
			return "", false
		}
		if !owns {
			httpx.Fail(w, r, fault.Forbidden.With(refusal))
			return "", false
		}
		via = "owner:" + key
	}
	return via, httpx.RequireRoleMFASession(w, r)
}

// listDelegated answers a list of every item to a Guardian admin, and to anyone else the items mine returns
// for their account (those they administer or own). Delegated rights need two-factor, so the list does too,
// except an empty one: someone who administers nothing gets it either way.
func listDelegated[T any](w http.ResponseWriter, r *http.Request, all func(context.Context) ([]T, error),
	mine func(ctx context.Context, accountID string) ([]T, error), fail func(http.ResponseWriter, *http.Request, error)) {
	var items []T
	var err error
	if httpx.IsAdmin(r) {
		if !httpx.RequireRoleMFASession(w, r) {
			return
		}
		items, err = all(r.Context())
	} else if items, err = mine(r.Context(), httpx.AccountID(r)); err == nil && len(items) > 0 && !httpx.RequireRoleMFASession(w, r) {
		return
	}
	if err != nil {
		fail(w, r, err)
		return
	}
	httpx.JSON(w, http.StatusOK, list(items))
}

// pageLimit reads ?limit= (default 50, at most 200). On a bad value it writes the error and returns false.
func pageLimit(w http.ResponseWriter, r *http.Request) (int, bool) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 200 {
		httpx.Fail(w, r, fault.Invalid.With("limit must be a whole number from 1 to 200"))
		return 0, false
	}
	return n, true
}
