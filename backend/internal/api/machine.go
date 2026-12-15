package api

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/oidc"
	db "guardian/internal/store"
)

// The machine API is how an app reads, with its own credentials and no user involved, what it needs to
// know about its users: its linked groups, who is in them, and the accounts it may know about. It is
// read-only; all changes are made in Guardian.
//
// An app gets a token with the client_credentials grant and sends it as a Bearer token. oidc.VerifyClientToken
// checks it; a user's access token is never accepted.

type ctxKey string

const ctxMachineApp ctxKey = "machine-app"

func machineApp(r *http.Request) db.App {
	app, _ := r.Context().Value(ctxMachineApp).(db.App)
	return app
}

// machineRouter serves /api/v1/apps/self.
func machineRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Use(requireMachineToken)
	r.Get("/", machineSelf)
	r.Get("/groups", machineGroups)
	r.Get("/groups/{key}/members", machineGroupMembers)
	r.Get("/users/{sub}", machineUser)
	return r
}

// requireMachineToken accepts a client_credentials token for an app that is enabled and still has machine
// access. Both are checked on every request, so turning machine access off takes effect at once.
func requireMachineToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		unauthorized := func() {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			httpx.Fail(w, r, fault.InvalidToken)
		}
		clientID, ok := oidc.VerifyClientToken(r.Header.Get("Authorization"))
		if !ok {
			unauthorized()
			return
		}
		app, err := db.GetAppByClientID(r.Context(), clientID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			httpx.Fail(w, r, fault.Internal.From(err)) // Guardian's failure: the token may be fine
			return
		}
		if err != nil || !app.Enabled || !app.MachineAPI {
			unauthorized()
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxMachineApp, app)))
	})
}

// basicClaims are what every app that may see an account learns about it, whatever else the person agreed
// to: who they are by name. The sign-up page says so.
var basicClaims = []string{"preferred_username", "name"}

// machineUserJSON is how an account is shown to an app: sub, username and display name (basicClaims), and,
// if the app may use the groups scope, its groups among the app's linked groups. The other claims the app's
// scopes allow (email, the rest of the profile) only with the person's permission: a first-party app once
// they have signed in to it, any other app for the scopes they consented to. An app a Guardian admin gave
// member details (member_details) gets them for everyone it lists.
func machineUserJSON(ctx context.Context, app db.App, m db.MachineMember) map[string]any {
	var scopes []string
	switch {
	case app.MemberDetails:
		scopes = app.Scopes
	case app.IsFirstParty:
		if m.UsedApp {
			scopes = app.Scopes
		}
	default:
		scopes = slices.DeleteFunc(slices.Clone(app.Scopes), func(s string) bool { return !slices.Contains(m.Consent, s) })
	}
	out := oidc.BuildClaims(m.Account, append(db.ScopeClaims(ctx, scopes), basicClaims...))
	if slices.Contains(app.Scopes, "groups") {
		out["groups"] = m.Groups
	}
	return out
}

func machineSelf(w http.ResponseWriter, r *http.Request) {
	app := machineApp(r)
	httpx.JSON(w, http.StatusOK, map[string]any{
		"client_id": app.ClientID, "name": app.Name, "pretty_name": app.PrettyName,
		"access_rule": app.AccessRule, "scopes": app.Scopes,
	})
}

func machineGroups(w http.ResponseWriter, r *http.Request) {
	groups, err := db.ListAppGroups(r.Context(), machineApp(r).ID)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to list groups"))
		return
	}
	httpx.JSON(w, http.StatusOK, list(groups))
}

func machineGroupMembers(w http.ResponseWriter, r *http.Request) {
	app := machineApp(r)
	members, err := db.ListAppGroupMembers(r.Context(), app.ID, chi.URLParam(r, "key"))
	if errors.Is(err, db.ErrGroupNotFound) {
		httpx.Fail(w, r, fault.NotLinkedGroup)
		return
	}
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to list members"))
		return
	}
	out := make([]map[string]any, 0, len(members))
	for _, m := range members {
		out = append(out, machineUserJSON(r.Context(), app, m))
	}
	httpx.JSON(w, http.StatusOK, list(out))
}

// machineUser looks up one account by its sub. Accounts the app may not know about get the same 404 as
// accounts that do not exist, so the endpoint cannot be used to find out who has an account.
func machineUser(w http.ResponseWriter, r *http.Request) {
	app := machineApp(r)
	sub := chi.URLParam(r, "sub")
	notFound := func() { httpx.Fail(w, r, fault.UserNotFound) }
	ok, err := db.AppMayKnowAccount(r.Context(), app.ID, sub)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	if !ok {
		notFound()
		return
	}
	m, err := db.GetMachineMember(r.Context(), app.ID, sub)
	if errors.Is(err, sql.ErrNoRows) {
		notFound()
		return
	}
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return
	}
	httpx.JSON(w, http.StatusOK, machineUserJSON(r.Context(), app, m))
}
