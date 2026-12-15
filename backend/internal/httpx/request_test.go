package httpx

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	promtest "github.com/prometheus/client_golang/prometheus/testutil"
	"guardian/internal/config"
	"guardian/internal/fault"
	"guardian/internal/settings"
)

// withSettings changes the settings for the rest of the test (testutil.Settings, which this package cannot
// import).
func withSettings(t *testing.T, change func(*config.Config)) {
	t.Helper()
	before := *settings.Get()
	c := before
	change(&c)
	settings.Set(c)
	t.Cleanup(func() { settings.Set(before) })
}

func withHops(t *testing.T, n int) {
	t.Helper()
	withSettings(t, func(c *config.Config) { c.TrustedProxyHops = n })
}

func reqFrom(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

func TestClientIP(t *testing.T) {
	cases := []struct {
		name   string
		hops   int
		remote string
		xff    []string
		want   string
	}{
		{"header ignored without trusted proxies", 0, "10.0.0.1:5000", []string{"1.2.3.4"}, "10.0.0.1"},
		{"one proxy: take the entry it appended", 1, "10.0.0.1:5000", []string{"203.0.113.7"}, "203.0.113.7"},
		{"one proxy: client-supplied prefix is ignored", 1, "10.0.0.1:5000", []string{"6.6.6.6, 203.0.113.7"}, "203.0.113.7"},
		{"two proxies", 2, "10.0.0.1:5000", []string{"203.0.113.7, 10.1.1.1"}, "203.0.113.7"},
		{"two proxies: spoofed prefix ignored", 2, "10.0.0.1:5000", []string{"6.6.6.6, 203.0.113.7, 10.1.1.1"}, "203.0.113.7"},
		{"fewer entries than trusted hops falls back to peer", 2, "10.0.0.1:5000", []string{"203.0.113.7"}, "10.0.0.1"},
		{"garbage entry falls back to peer", 1, "10.0.0.1:5000", []string{"not-an-ip"}, "10.0.0.1"},
		{"missing header falls back to peer", 1, "10.0.0.1:5000", nil, "10.0.0.1"},
		{"several header lines are joined", 1, "10.0.0.1:5000", []string{"6.6.6.6", "203.0.113.7"}, "203.0.113.7"},
		{"ipv6 in header", 1, "10.0.0.1:5000", []string{"2001:db8::1"}, "2001:db8::1"},
		{"ipv6 peer", 0, "[::1]:8080", nil, "::1"},
		{"peer without port", 0, "10.0.0.9", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			withHops(t, c.hops)
			if got := ClientIP(reqFrom(c.remote, c.xff...)); got != c.want {
				t.Errorf("ClientIP = %q, want %q", got, c.want)
			}
		})
	}
}

// With TRUSTED_PROXY_CIDRS, X-Forwarded-For counts only from those proxies: a pod that calls Guardian
// directly cannot pick the address its rate limits count.
//
// Covers: V2
func TestClientIPBelievesOnlyTrustedProxies(t *testing.T) {
	withHops(t, 1)
	withSettings(t, func(c *config.Config) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16"), netip.MustParsePrefix("::1/128")}
	})
	for remote, want := range map[string]string{
		"10.42.7.1:5000":   "203.0.113.7", // the ingress
		"10.43.0.9:5000":   "10.43.0.9",   // another pod, claiming an address
		"[::1]:8080":       "203.0.113.7",
		"[2001:db8::]:443": "2001:db8::",
	} {
		if got := ClientIP(reqFrom(remote, "203.0.113.7")); got != want {
			t.Errorf("from %s: ClientIP = %q, want %q", remote, got, want)
		}
	}
}

func TestSafeReturnToOnlyAllowsAuthorizeAndTheManagementUI(t *testing.T) {
	ok := []string{"/authorize?client_id=x", "/authorize?redirect_uri=//evil.example",
		"/account", "/account/security", "/admin", "/admin/accounts?q=link&page=2", "/account?x=//y", "/admin/accounts?q=a%40b"}
	bad := []string{
		"", "/", "/login", "/authorize", "/authorizeevil?x=1", "//evil.example", "https://evil.example/authorize?x=1",
		"\\\\evil.example", "/\\evil.example", "javascript:alert(1)", " /authorize?x=1",
		"/accounts", "/administrator", "/account//evil.example", "/admin/..//x", "/account/\\evil", "/account/\x00",
		"/account/ä", "/account#x", "/admin/../login", "/admin/%2e%2e/login", "/account/%2E%2E/%2E%2E/api/v1/me",
	}
	for _, p := range ok {
		if SafeReturnTo(p) != p {
			t.Errorf("%q should be allowed", p)
		}
	}
	for _, p := range bad {
		if SafeReturnTo(p) != "" {
			t.Errorf("%q must be rejected", p)
		}
	}
}

func TestValidRedirectURI(t *testing.T) {
	ok := []string{
		"https://app.example.com/cb", "https://app.example.com:8443/cb?x=1",
		"http://localhost:3000/cb", "http://127.0.0.1/cb", "http://[::1]:8080/cb",
	}
	bad := []string{
		"", "http://example.com/cb", "ftp://example.com/cb", "https://", "https:///path", "https://app.example.com/cb#frag",
		"https://user:pw@app.example.com/cb", "javascript:alert(1)", "/relative", "//evil.example/cb", "app.example.com/cb",
	}
	for _, u := range ok {
		if !ValidRedirectURI(u) {
			t.Errorf("%q should be valid", u)
		}
	}
	for _, u := range bad {
		if ValidRedirectURI(u) {
			t.Errorf("%q must be rejected", u)
		}
	}
}

func csrfRequest(cookie, field string) *http.Request {
	r := httptest.NewRequest("POST", "/", strings.NewReader(url.Values{"csrf": {field}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: csrfCookieName(), Value: cookie})
	}
	return r
}

func TestCSRFValidation(t *testing.T) {
	good := strings.Repeat("a", 43)
	cases := []struct {
		name          string
		cookie, field string
		want          bool
	}{
		{"matching", good, good, true},
		{"mismatch", good, strings.Repeat("b", 43), false},
		{"missing cookie", "", good, false},
		{"missing field", good, "", false},
		{"short but equal", "abc", "abc", false},
	}
	for _, c := range cases {
		if got := CSRFValid(csrfRequest(c.cookie, c.field)); got != c.want {
			t.Errorf("%s: CSRFValid = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCSRFTokenIssuedOnceAndHardened(t *testing.T) {
	rec := httptest.NewRecorder()
	token := CSRFToken(rec, httptest.NewRequest("GET", "/", nil))
	if len(token) != 43 {
		t.Fatalf("token length = %d", len(token))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Value != token || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("csrf cookie not hardened: %+v", cookies)
	}

	again := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: csrfCookieName(), Value: token})
	if CSRFToken(again, r) != token || len(again.Result().Cookies()) != 0 {
		t.Error("an existing token must be reused without setting a new cookie")
	}
}

func TestRequireSameOrigin(t *testing.T) {
	withSettings(t, func(c *config.Config) { c.IssuerURL, c.AllowedOrigins = "https://auth.test", nil })

	h := RequireSameOrigin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	cases := []struct {
		method, origin string
		want           int
	}{
		{"POST", "https://evil.example", http.StatusForbidden},
		{"POST", "https://auth.test.evil.example", http.StatusForbidden},
		{"POST", "http://auth.test", http.StatusForbidden}, // scheme matters
		{"DELETE", "https://evil.example", http.StatusForbidden},
		{"PUT", "null", http.StatusForbidden},
		{"POST", "https://auth.test", http.StatusNoContent},
		{"POST", "", http.StatusNoContent}, // not a browser request
		{"GET", "https://evil.example", http.StatusNoContent},
		{"OPTIONS", "https://evil.example", http.StatusNoContent},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "/", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != c.want {
			t.Errorf("%s with Origin %q: status %d, want %d", c.method, c.origin, rec.Code, c.want)
		}
	}
}

// Covers: V2
func TestLimitAddressGroupsIPv6PerBlock(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":          "203.0.113.9",
		"2001:db8:1:2::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"::ffff:203.0.113.9":   "::ffff:203.0.113.9", // an IPv4 address written as IPv6 stays one address
		"not an address":       "not an address",
	} {
		if got := LimitAddress(in); got != want {
			t.Errorf("LimitAddress(%q) = %q, want %q", in, got, want)
		}
	}
}

// Covers: M4
func TestRedirectURIsFollowRFC8252(t *testing.T) {
	for raw, want := range map[string][2]bool{ // {for a web app, for a native app}
		"https://app.example/cb":        {true, true},
		"http://127.0.0.1/cb":           {true, true},
		"http://[::1]:8080/cb":          {true, true},
		"com.example.mastro:/callback":  {false, true},
		"com.example.mastro://callback": {false, true},
		"mastro://callback":             {false, false}, // no dot: could clash with another app's scheme
		"Com.Example.Mastro:/callback":  {false, false},
		"com.example.mastro:/cb#frag":   {false, false},
		"com.example.mastro:callback":   {false, false},
		"javascript:alert(1)":           {false, false},
		"http://app.example/cb":         {false, false},
	} {
		if got := [2]bool{ValidAppRedirectURI(raw, false), ValidAppRedirectURI(raw, true)}; got != want {
			t.Errorf("%s: web, native = %v, want %v", raw, got, want)
		}
	}
	registered := []string{"http://127.0.0.1/callback", "http://[::1]:9000/callback", "http://localhost:3000/cb", "com.example.mastro:/callback"}
	for given, want := range map[string]bool{
		"http://127.0.0.1:53111/callback":   true, // any port on a loopback IP
		"http://127.0.0.1/callback":         true,
		"http://[::1]:1234/callback":        true,
		"http://127.0.0.1:53111/other":      false,
		"http://127.0.0.1:53111/callback?x": false,
		"http://localhost:3001/cb":          false, // localhost matches exactly, port too
		"http://localhost:3000/cb":          true,
		"com.example.mastro:/callback":      true,
		"https://127.0.0.1:53111/callback":  false,
	} {
		if got := RedirectURIMatches(registered, given, true); got != want {
			t.Errorf("RedirectURIMatches(%s) = %v, want %v", given, got, want)
		}
	}
	// An app with a secret matches exactly, loopback included.
	if RedirectURIMatches(registered, "http://127.0.0.1:53111/callback", false) || !RedirectURIMatches(registered, "http://127.0.0.1/callback", false) {
		t.Error("an app with a secret must match loopback addresses exactly")
	}
	for raw, want := range map[string]bool{"http://127.0.0.1:5/cb": true, "http://localhost/cb": true, "com.example.app:/cb": true,
		"https://app.example/cb": false, "http://[::1]/cb": true} {
		if NativeRedirect(raw) != want {
			t.Errorf("NativeRedirect(%s) = %v", raw, !want)
		}
	}
}

// HTTPS is remembered by browsers for a year, and only when Guardian is served over HTTPS.
func TestHSTSOnlyOverHTTPS(t *testing.T) {
	h := HSTS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for _, secure := range []bool{true, false} {
		withSettings(t, func(c *config.Config) {
			c.IssuerURL = map[bool]string{true: "https://auth.test", false: "http://localhost:3001"}[secure]
		})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/login", nil))
		if got := rec.Header().Get("Strict-Transport-Security"); (got == "max-age=31536000") != secure {
			t.Errorf("secure=%v: Strict-Transport-Security %q", secure, got)
		}
	}
}

// Covers: P16
// A change runs to the end whatever happens to its caller; a read is cancelled with it.
func TestFinishChangesKeepsChangesRunning(t *testing.T) {
	for method, cancelled := range map[string]bool{"GET": true, "HEAD": true, "POST": false, "PUT": false, "PATCH": false, "DELETE": false} {
		var err error
		h := FinishChanges(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { err = r.Context().Err() }))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, "/", nil).WithContext(ctx))
		if (err != nil) != cancelled {
			t.Errorf("%s from a caller that went away: context error %v", method, err)
		}
	}
}

// Covers: P16
// A read whose caller went away is neither logged as an error nor counted as one: it is recorded as 499
// ("client closed request"). A change that fails is a server error as always, caller or not.
func TestAnAbandonedReadIsNotAServerError(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(old) })

	failing := Metrics("test")(FinishChanges(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Fail(w, r, fault.Internal.From(context.Canceled))
	})))
	count := func(method, status string) float64 {
		return promtest.ToFloat64(httpRequests.WithLabelValues("test", "unmatched", method, status))
	}
	for _, c := range []struct {
		method, status string
		logged         bool
	}{{"GET", "499", false}, {"POST", "500", true}} {
		logs.Reset()
		before := count(c.method, c.status)
		gone, hangUp := context.WithCancel(context.Background())
		hangUp()
		failing.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(c.method, "/", nil).WithContext(gone))
		if count(c.method, c.status) != before+1 {
			t.Errorf("%s from a caller that went away was not counted as %s", c.method, c.status)
		}
		if logged := strings.Contains(logs.String(), "level=ERROR"); logged != c.logged {
			t.Errorf("%s from a caller that went away: logged as an error %v, want %v: %s", c.method, logged, c.logged, logs.String())
		}
	}
}
