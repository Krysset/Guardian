package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/server"
	"guardian/internal/testutil"
)

// Covers: P16
// A wrong password from a caller that has already hung up is still counted against the address's limit
// and recorded in the audit log: hanging up mid-request is not a way to guess for free.
func TestE2EAFailedSignInCountsEvenWhenTheCallerHangsUp(t *testing.T) {
	newTestEnv(t)
	testutil.CreateAccount(t, "kass")
	br := newBrowser(t)
	form := url.Values{"csrf": {br.csrf()}, "username": {"kass"}, "password": {"wrong-password-1"}, "return_to": {""}}

	gone, hangUp := context.WithCancel(context.Background())
	hangUp()
	req := httptest.NewRequest(http.MethodPost, pubSrv.URL+"/login", strings.NewReader(form.Encode())).WithContext(gone)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", pubSrv.URL)
	u, _ := url.Parse(pubSrv.URL)
	for _, c := range br.c.Jar.Cookies(u) {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	server.PublicRouter().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 (a wrong password): %.200s", rec.Code, rec.Body.String())
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type = 'login.failure'`); n != 1 {
		t.Errorf("%d login.failure entries, want 1", n)
	}
	if n := testutil.Count(t, `SELECT COALESCE(sum(hits), 0) FROM rate_limit WHERE key LIKE 'login:%'`); n == 0 {
		t.Error("the failure was not counted towards the sign-in limits")
	}
}
