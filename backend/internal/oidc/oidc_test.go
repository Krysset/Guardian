package oidc

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	db "guardian/internal/store"
)

func TestSliceHelpers(t *testing.T) {
	if !subset([]string{"a"}, []string{"a", "b"}) || subset([]string{"a", "c"}, []string{"a", "b"}) || !subset(nil, nil) {
		t.Error("subset")
	}
	in := []string{"a", "b", "a"}
	if got := without(in, "a"); !reflect.DeepEqual(got, []string{"b"}) {
		t.Errorf("without = %v", got)
	}
	if !reflect.DeepEqual(in, []string{"a", "b", "a"}) {
		t.Error("without mutated its input")
	}
	base := []string{"a", "b"}
	if got := union(base, []string{"b", "c", "c"}); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("union = %v", got)
	}
	if !reflect.DeepEqual(base, []string{"a", "b"}) {
		t.Error("union mutated its input")
	}
}

// RFC 7636 appendix B test vector.
func TestVerifyPKCE(t *testing.T) {
	const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	if !verifyPKCE(verifier, challenge) {
		t.Fatal("RFC 7636 vector rejected")
	}
	if verifyPKCE(verifier+"x", challenge) || verifyPKCE(challenge, challenge) {
		t.Error("wrong verifier accepted")
	}
	if verifyPKCE("short", challenge) {
		t.Error("verifier shorter than 43 characters must be rejected")
	}
	if verifyPKCE(strings.Repeat("a", 129), challenge) {
		t.Error("verifier longer than 128 characters must be rejected")
	}
	if verifyPKCE(verifier, "") {
		t.Error("empty challenge accepted")
	}
}

func TestBuildClaimsReleasesOnlyWhatScopesAllow(t *testing.T) {
	acct := db.Account{
		ID: "11111111-1111-1111-1111-111111111111", Username: "alice", DisplayName: "Alice A", GivenName: "Alice",
		Email: "alice@example.com", EmailVerified: true,
		PictureURL: "https://x.test/a.png", Locale: "sv-SE",
	}
	keys := func(m map[string]any) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		return out
	}

	only := BuildClaims(acct, nil)
	if len(only) != 1 || only["sub"] != acct.ID {
		t.Fatalf("with no scopes only sub may be released, got %v", keys(only))
	}

	email := BuildClaims(acct, []string{"email", "email_verified"})
	if email["email"] != "alice@example.com" || email["email_verified"] != true {
		t.Errorf("email claims = %v", email)
	}
	for _, leaked := range []string{"name", "preferred_username", "phone_number", "picture", "locale"} {
		if _, ok := email[leaked]; ok {
			t.Errorf("email scope leaked %q", leaked)
		}
	}

	profile := BuildClaims(acct, []string{"name", "given_name", "preferred_username", "picture", "locale", "updated_at"})
	if profile["name"] != "Alice A" || profile["preferred_username"] != "alice" || profile["given_name"] != "Alice" {
		t.Errorf("profile claims = %v", profile)
	}
	if _, ok := profile["updated_at"]; !ok {
		t.Error("updated_at missing")
	}
	if _, ok := profile["email"]; ok {
		t.Error("profile scope leaked email")
	}
	if _, ok := profile["family_name"]; ok {
		t.Error("empty values must be omitted")
	}

	// phone claims were removed; even if a scope listed them, nothing is released
	if got := BuildClaims(acct, []string{"phone_number", "phone_number_verified", "birthdate"}); len(got) != 1 {
		t.Errorf("removed claims were released: %v", keys(got))
	}

	// email_verified alone must not reveal the address, and an account without email releases no email claims
	if got := BuildClaims(acct, []string{"email_verified"}); len(got) != 1 {
		t.Errorf("email_verified without email leaked %v", keys(got))
	}
	acct.Email = ""
	if got := BuildClaims(acct, []string{"email", "email_verified"}); len(got) != 1 {
		t.Errorf("account without email released %v", keys(got))
	}
}

// The origin a browser app's calls come from is the origin of one of its redirect URIs. For an app without a
// secret a loopback address matches whatever port it uses, as its loopback redirect URIs do; for one with a
// secret the port must match. A native app's private-use scheme has no web origin; host names compare
// without case.
//
// Covers: M6
func TestCORSOriginsComeFromRedirectURIs(t *testing.T) {
	uris := []string{"https://Mastro.example/cb", "http://127.0.0.1:4000/cb", "http://[::1]:5000/cb", "com.example.app:/cb"}
	for origin, want := range map[string][2]bool{ // {app without a secret, app with one}
		"https://mastro.example":     {true, true},
		"https://mastro.example:443": {false, false},
		"http://mastro.example":      {false, false},
		"https://evil.example":       {false, false},
		"http://127.0.0.1:9999":      {true, false},
		"http://127.0.0.1:4000":      {true, true},
		"http://[::1]:1":             {true, false},
		"http://[::1]:5000":          {true, true},
		"http://localhost:4000":      {false, false},
		"com.example.app:":           {false, false},
		"null":                       {false, false},
		"":                           {false, false},
	} {
		if got := originAllowedFor(origin, uris, true); got != want[0] {
			t.Errorf("origin %q, app without a secret: %v, want %v", origin, got, want[0])
		}
		if got := originAllowedFor(origin, uris, false); got != want[1] {
			t.Errorf("origin %q, app with a secret: %v, want %v", origin, got, want[1])
		}
	}
}

// Discovery and the JWKS answer any origin's preflight, without cookies.
//
// Covers: M6
func TestPublicEndpointsAnswerPreflights(t *testing.T) {
	called := false
	h := corsPublic(func(http.ResponseWriter, *http.Request) { called = true })
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodOptions, "/jwks.json", nil)
	req.Header.Set("Origin", "https://anyone.example")
	h(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "*" ||
		rec.Header().Get("Access-Control-Allow-Methods") != "GET" || rec.Header().Get("Access-Control-Allow-Credentials") != "" || called {
		t.Errorf("preflight: %d %v (handler called: %v)", rec.Code, rec.Header(), called)
	}
}
