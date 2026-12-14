package account

import (
	"slices"

	db "guardian/internal/store"
)

// What an app is told it will see, as the consent page and the connected-apps list say it.

// ScopeLines describes what an app will get for each scope, one line each, in the words of the consent page
// (siteTitle is what Guardian is called on this installation). The standard scopes come first, in a fixed
// order; others follow in the order given.
func ScopeLines(appName, siteTitle string, scopes []db.Scope) []string {
	order := map[string]int{"openid": 1, "profile": 2, "email": 3, "groups": 4, "offline_access": 5}
	scopes = slices.Clone(scopes)
	slices.SortStableFunc(scopes, func(a, b db.Scope) int {
		ra, rb := order[a.Name], order[b.Name]
		if ra == 0 {
			ra = 99
		}
		if rb == 0 {
			rb = 99
		}
		return ra - rb
	})
	lines := make([]string, 0, len(scopes))
	for _, s := range scopes {
		switch s.Name {
		case "openid":
			lines = append(lines, "Who you are (an id that never changes, not your name)")
		case "profile":
			lines = append(lines, "Your name, username, picture, language and time zone")
		case "email":
			lines = append(lines, "Your email address")
		case "groups":
			lines = append(lines, "Your groups that are linked to "+appName)
		case "offline_access":
			lines = append(lines, "Stay signed in while your "+siteTitle+" session lasts")
		default:
			lines = append(lines, s.Description)
		}
	}
	return lines
}
