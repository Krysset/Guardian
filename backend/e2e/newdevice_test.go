package e2e

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"guardian/internal/testutil"
)

// A sign-in from a browser the account has not used before emails the account, with the browser and a
// partly masked address; a browser it has used does not. The first browser of an account tells nothing,
// and the email can be turned off (right away or off: a daily summary would come too late).
//
// Covers: U23
func TestE2EASignInFromANewBrowserIsEmailed(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "sidon")
	setEmail(t, "sidon", "sidon@zora.example")
	subject := "New sign-in to your account"
	quiet := func(what string) {
		t.Helper()
		time.Sleep(100 * time.Millisecond)
		for _, m := range mailbox.Messages() {
			if m.Subject == subject {
				t.Errorf("%s: emailed about a new sign-in", what)
			}
		}
	}

	first := newBrowser(t)
	first.mustLogin("sidon")
	quiet("the account's first browser")
	first.mustLogin("sidon") // the same browser, signing in again
	quiet("a browser the account has used")
	if n := testutil.Count(t, `SELECT count(*) FROM known_device d JOIN account a ON a.id = d.account_id WHERE a.username = 'sidon'`); n != 1 {
		t.Errorf("%d browsers known, want 1", n)
	}

	other := newBrowser(t)
	other.mustLogin("sidon")
	m, ok := mailbox.WaitFor("sidon@zora.example", subject)
	if !ok {
		t.Fatal("no email about a sign-in from a new browser")
	}
	if !strings.Contains(m.Text, "/account/sessions") || !strings.Contains(m.Text, "•••") || !strings.Contains(m.Text, "/account/notifications") {
		t.Errorf("the email lacks the sessions link, the masked address or the way to turn it off: %s", m.Text)
	}

	// Off: no more of them. Daily is refused for it.
	other.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"new_sign_in": "daily"}}, http.StatusBadRequest)
	other.call("PUT", "/api/v1/me/notifications", map[string]any{"settings": map[string]any{"new_sign_in": "off"}}, http.StatusOK)
	mailbox.Reset()
	newBrowser(t).mustLogin("sidon")
	quiet("a new browser after turning the emails off")
}
