package web

import (
	"net/http"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	db "guardian/internal/store"
)

// homePage is H0 at /, where a signed-in user lands: their connected apps and the apps available to them,
// each opening the app's homepage. It shows no personal details beyond the username. This simple version
// in the sign-in page style stands in until the management UI brings the full Home in 0.4.
func homePage(w http.ResponseWriter, r *http.Request) {
	sess, ok := httpx.SessionFromRequest(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if sess.MustChangePassword {
		http.Redirect(w, r, MustChangePasswordURL(""), http.StatusFound)
		return
	}
	apps, err := db.AppsForHome(r.Context(), sess.AccountID)
	if err != nil {
		Fail(w, r, fault.Internal.From(err).With("failed to list the apps for Home"))
		return
	}
	page := Page{Title: "Home", Username: sess.Username, CSRF: httpx.CSRFToken(w, r)}
	for _, a := range apps {
		if a.Connected {
			page.Connected = append(page.Connected, a.App)
		} else {
			page.Available = append(page.Available, a.App)
		}
	}
	Render(w, http.StatusOK, "home", page)
}
