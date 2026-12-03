package e2e

// Availability fixes from the fourth review (2026-12-02).

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/testutil"
)

// Once an address is over its limit, refused sign-ins write nothing, however many names it tries; and the
// per-address limit follows the name typed, so a username's failures never show on its email address.
//
// Covers: V2
func TestE2ERefusedSignInsAreCheapAndTellNothing(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "carol")
	setEmail(t, "carol", "carol@example.com")
	br := newBrowser(t)
	for i := 0; i < 5; i++ {
		drain(br.login("carol", "wrong-password-123", ""))
	}
	if resp := br.login("carol", "wrong-password-123", ""); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("the sixth failure for carol: %d", resp.StatusCode)
	} else {
		drain(resp)
	}
	// carol's address answers like any other address, not like carol.
	for _, login := range []string{"carol@example.com", "nobody@example.com"} {
		if resp := br.login(login, "wrong-password-123", ""); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s after carol's failures: %d", login, resp.StatusCode)
		} else {
			drain(resp)
		}
	}

	flood := newBrowser(t)
	flood.ip = "198.51.100.7"
	for i := 0; i < 80; i++ {
		drain(flood.login(fmt.Sprintf("name-%d", i), "wrong-password-123", ""))
	}
	if n := testutil.Count(t, `SELECT count(*) FROM rate_limit WHERE key LIKE 'login:name:%:ip:198.51.100.7'`); n > 50 {
		t.Errorf("%d per-name counters for one address; refused attempts must write none", n)
	}
}

// Right passwords are limited per account too, so one account signing in again and again cannot keep the
// password checks busy for everyone.
//
// Covers: V1
func TestE2ESignInsPerAccountAreLimited(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "loop")
	for i := 0; i < 20; i++ {
		newBrowser(t).mustLogin("loop")
	}
	resp := newBrowser(t).login("loop", testutil.DefaultPassword, "")
	if body := readBody(t, resp); resp.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, "Too many sign-ins to this account") {
		t.Errorf("the 21st sign-in: %d", resp.StatusCode)
	}
}

// No form reads a body of megabytes, whatever the handler.
//
// Covers: V4
func TestE2EBodiesAreLimited(t *testing.T) {
	testutil.Reset(t)
	br := newBrowser(t)
	body := "csrf=" + br.csrf() + "&x=" + strings.Repeat("a", 2<<20)
	req, _ := http.NewRequest("POST", pubSrv.URL+"/logout", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp := br.do(req)
	drain(resp)
	if resp.StatusCode < 400 {
		t.Errorf("a 2 MiB logout form was accepted: %d", resp.StatusCode)
	}
}

// One address gets only a few confirmation emails an hour, however many sign-ups name it.
//
// Covers: V3
func TestE2EAnAddressGetsFewConfirmationEmails(t *testing.T) {
	newTestEnv(t)
	for i := 0; i < 5; i++ {
		br := newBrowser(t)
		br.ip = fmt.Sprintf("192.0.2.%d", i+1)
		resp := br.postForm("/signup", url.Values{"csrf": {br.csrf()}, "username": {fmt.Sprintf("flood%d", i)},
			"email": {"victim@example.com"}, "password": {"long-enough-pw-1"}, "password2": {"long-enough-pw-1"}})
		drain(resp)
	}
	mailbox.WaitCount(3)
	n := 0
	for _, m := range mailbox.WaitCount(5) {
		if m.To == "victim@example.com" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d emails to one address, want 3", n)
	}
}
