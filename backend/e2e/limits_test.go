package e2e

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"guardian/internal/fault"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// fill counts n hits on a rate-limit key, as earlier requests would have.
func fill(t *testing.T, key string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if _, err := db.RateLimitHit(t.Context(), key, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
}

// One network asks for at most 20 reset links an hour and sends at most 20 new passwords from reset links;
// past that it is refused with 429, no link is made and the password stays. Other networks are not held up.
//
// Covers: V5
func TestE2EPasswordResetIsLimitedPerNetwork(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "rita")
	setEmail(t, "rita", "rita@inbox.example")
	tokens := func() int { return testutil.Count(t, `SELECT count(*) FROM account_token`) }

	busy := newBrowser(t)
	busy.ip = "203.0.113.20"
	fill(t, "forgot:ip:203.0.113.20", 20)
	before := tokens()
	resp := busy.postForm("/forgot", url.Values{"csrf": {busy.csrf()}, "username": {"rita"}})
	wantStatus(t, resp, http.StatusTooManyRequests)
	if body := readBody(t, resp); !strings.Contains(body, fault.TooManyFromNetwork.Message) {
		t.Error("the refusal does not say why")
	}
	if tokens() != before {
		t.Error("a reset link was made past the limit")
	}

	other := newBrowser(t)
	other.ip = "203.0.113.21"
	drain(other.postForm("/forgot", url.Values{"csrf": {other.csrf()}, "username": {"rita"}}))
	u, _ := url.Parse(linkIn(t, "rita@inbox.example", "Reset"))

	busy.ip = "203.0.113.22"
	fill(t, "reset:ip:203.0.113.22", 20)
	resp = busy.postForm("/reset", url.Values{"csrf": {busy.csrf()}, "token": {u.Query().Get("token")},
		"password": {"another-long-pw-2"}, "password2": {"another-long-pw-2"}})
	wantStatus(t, resp, http.StatusTooManyRequests)
	drain(resp)
	signIn := newBrowser(t).login("rita", testutil.DefaultPassword, "")
	if signIn.StatusCode != http.StatusSeeOther {
		t.Errorf("the password changed past the limit: %d", signIn.StatusCode)
	}
	drain(signIn)

	// The same link still works from a network under the limit.
	resp = other.postForm("/reset", url.Values{"csrf": {other.csrf()}, "token": {u.Query().Get("token")},
		"password": {"another-long-pw-2"}, "password2": {"another-long-pw-2"}})
	if resp.StatusCode >= 400 {
		t.Errorf("the reset from another network: %d", resp.StatusCode)
	}
	drain(resp)
}
