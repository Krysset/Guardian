package e2e

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/testutil"
)

// One request, one trace id: the X-Trace-Id header, the API's error body and the sign-in pages' error pages
// all show the same reference, and a broken sign-in link tells the app's developers what was wrong.
//
// Covers: P9
func TestE2EErrorsCarryTheRequestsTraceID(t *testing.T) {
	newTestEnv(t)
	app, _ := testutil.CreateApp(t, "notes", testutil.AppOptions{})
	b := newBrowser(t)

	resp := b.get("/api/v1/me")
	ref := resp.Header.Get(httpx.TraceHeader)
	if m := decodeMap(t, resp); resp.StatusCode != 401 || len(ref) != 32 || m["trace_id"] != ref ||
		m["error"] != fault.Unauthorized.Code || m["message"] != fault.Unauthorized.Message || str(m["detail"]) == "" {
		t.Errorf("API error: %d %v (header %q)", resp.StatusCode, m, ref)
	}

	// An unregistered redirect URI cannot go back to the app: the page says what was wrong, in Guardian's
	// words only; what the link sent is never shown back.
	v := authParams{app: app, state: "s", redirect: "https://evil.example/cb"}.values()
	resp = b.get("/authorize?" + v.Encode())
	ref = resp.Header.Get(httpx.TraceHeader)
	page := html.UnescapeString(readBody(t, resp))
	for _, want := range []string{"The sign-in link is broken", "Details for the app's developers",
		`The redirect_uri the app sent is not registered for the app "notes"`, "Reference for an administrator: <code>" + ref + "</code>"} {
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(page, want) {
			t.Errorf("broken link page lacks %q (status %d)", want, resp.StatusCode)
		}
	}
	if strings.Contains(page, "evil.example") {
		t.Error("the broken link page shows what the link sent")
	}

	// A wrong address has no reference (nothing to look up) and no developer details; it leads Home.
	resp = b.get("/no/such/page")
	page = readBody(t, resp)
	if resp.StatusCode != 404 || strings.Contains(page, "Reference") || strings.Contains(page, "Details for") || !strings.Contains(page, `href="/">Go to Home`) {
		t.Errorf("not found page: %d", resp.StatusCode)
	}

	// An app's OAuth error carries it too.
	resp = b.postForm("/token", url.Values{"grant_type": {"authorization_code"}, "client_id": {"nope"}})
	if m := decodeMap(t, resp); m["trace_id"] != resp.Header.Get(httpx.TraceHeader) || m["error"] != "invalid_client" {
		t.Errorf("token error: %v", m)
	}

	// A caller's trace id never becomes Guardian's reference; the logs keep it beside Guardian's.
	req, _ := http.NewRequest("GET", pubSrv.URL+"/api/v1/me", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	resp = b.do(req)
	drain(resp)
	if got := resp.Header.Get(httpx.TraceHeader); got == "4bf92f3577b34da6a3ce929d0e0e4736" || len(got) != 32 {
		t.Errorf("a caller chose Guardian's trace id: %q", got)
	}
}
