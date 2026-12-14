package account

import (
	"strings"
	"testing"

	db "guardian/internal/store"
)

func TestScopeLinesPutTheStandardScopesFirst(t *testing.T) {
	got := ScopeLines("Billing", "Guardian", []db.Scope{{Name: "custom", Description: "Your invoices"}, {Name: "groups"},
		{Name: "email"}, {Name: "openid"}, {Name: "offline_access"}, {Name: "profile"}})
	want := []string{"Who you are (an id that never changes, not your name)", "Your name, username, picture, language and time zone",
		"Your email address", "Your groups that are linked to Billing", "Stay signed in while your Guardian session lasts",
		"Your invoices"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q", got)
	}
}
