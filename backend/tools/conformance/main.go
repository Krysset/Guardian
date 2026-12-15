// Command conformance prepares a Guardian for the OpenID Foundation conformance suite, for CI only (see
// .github/workflows/conformance.yml and docs/TESTING.md): a test account, two apps with secrets whose
// addresses point at the suite, and the suite's configuration files with their client ids and secrets.
//
// It connects with the usual DB_* variables and waits until Guardian has created the schema.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"guardian/internal/auth"
	"guardian/internal/config"
	db "guardian/internal/store"
)

func main() {
	issuer := flag.String("issuer", "https://guardian.test", "Guardian's issuer, as the suite reaches it")
	suite := flag.String("suite", "https://localhost.emobix.co.uk:8443", "the suite's base URL")
	alias := flag.String("alias", "guardian", "the alias in the suite's callback addresses")
	password := flag.String("password", "", "the test account's password")
	out := flag.String("out", "out", "where to write the configuration files")
	flag.Parse()
	if len(*password) < 10 {
		log.Fatal("-password of at least 10 characters is required")
	}

	cfg, err := config.LoadDatabase()
	if err != nil {
		log.Fatal(err)
	}
	cfg.Migrate = "wait" // Guardian applies the schema; this only waits for it
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := db.Open(ctx, cfg); err != nil {
		log.Fatal(err)
	}

	hash, err := auth.HashPassword(*password)
	if err != nil {
		log.Fatal(err)
	}
	acct, err := db.CreateAccount(ctx, "conformance", hash)
	if err != nil {
		log.Fatal(err)
	}
	// Every standard claim Guardian has, so the claims tests find something to check.
	if _, err := db.GetDatabaseConnection().Exec(`UPDATE account SET email = 'conformance@guardian.test',
		display_name = 'Conformance Tester', given_name = 'Conformance', family_name = 'Tester',
		locale = 'en-US', zoneinfo = 'Europe/Stockholm' WHERE id = $1`, acct.ID); err != nil {
		log.Fatal(err)
	}

	base := fmt.Sprintf("%s/test/a/%s", *suite, *alias)
	// Only the back-channel plan's app has a back-channel logout URI: the other plans' tests do not serve it,
	// and a notice they refuse is retried into whichever test runs next.
	client := func(name string, backchannel bool) map[string]string {
		secret, err := auth.RandomToken(32)
		if err != nil {
			log.Fatal(err)
		}
		// The suite's OIDC plans never send PKCE: these apps rely on the nonce, as an admin may allow for an
		// app with a secret (M10).
		var bcl []string
		if backchannel {
			bcl = []string{base + "/backchannel_logout"}
		}
		app, err := db.AddApp(ctx, db.App{
			Name: name, PrettyName: "Conformance " + name, Description: "OpenID conformance suite", ClientType: "confidential",
			RedirectURIs: []string{base + "/callback"}, PostLogoutRedirectURIs: []string{base + "/post_logout_redirect"},
			BackchannelLogoutURIs: bcl, IsFirstParty: true, AccessRule: "anyone",
			RequirePKCE: false,
		}, []string{"openid", "profile", "email", "groups", "offline_access"}, auth.HashToken(secret), nil)
		if err != nil {
			log.Fatal(err)
		}
		return map[string]string{"client_id": app.ClientID, "client_secret": secret}
	}
	first, second := client("conformance-1", false), client("conformance-2", false)
	backchannel := client("conformance-bc", true)

	write := func(file, description string, first map[string]string) {
		cfg := map[string]any{
			"alias":       *alias,
			"description": description,
			"server":      map[string]string{"discoveryUrl": *issuer + "/.well-known/openid-configuration"},
			"client":      first,
			"client2":     second,
			// Guardian's apps take client_secret_basic and client_secret_post alike.
			"client_secret_post": first,
			"browser":            browser(*issuer, *password),
			"override":           overrides(*issuer, *password),
		}
		b, _ := json.MarshalIndent(cfg, "", "  ")
		if err := os.WriteFile(filepath.Join(*out, file), append(b, '\n'), 0o600); err != nil {
			log.Fatal(err)
		}
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		log.Fatal(err)
	}
	write("guardian.json", "Guardian", first)
	write("guardian-backchannel.json", "Guardian, back-channel logout", backchannel)
	fmt.Println("conformance account and apps ready; configuration in", *out)
}

type (
	task  = map[string]any
	entry = map[string]any
)

// signIn fills Guardian's sign-in page (S1) when it is shown; a sign-in with a session goes straight on.
func signIn(issuer, password string, screenshot bool) task {
	cmds := [][]any{}
	if screenshot {
		// prompt=login and max_age: the suite wants to see that the sign-in page was shown again.
		cmds = append(cmds, []any{"wait", "xpath", "//*", 10, "Sign in", "update-image-placeholder-optional"})
	}
	cmds = append(cmds,
		[]any{"text", "id", "username", "conformance", "optional"},
		[]any{"text", "id", "password", password, "optional"},
		[]any{"click", "css", "form[action='/login'] button[type=submit]"})
	return task{"task": "Sign in", "optional": true, "match": issuer + "/login*", "commands": cmds}
}

// signedIn waits for the suite's callback page. With response_mode=form_post Guardian's page posts itself
// with JavaScript; without, its Continue button does.
func signedIn(issuer string) []task {
	return []task{
		{"task": "Form post", "optional": true, "match": issuer + "/authorize*",
			"commands": [][]any{{"click", "css", "form[data-autosubmit] button", "optional"}}},
		{"task": "Verify Complete", "match": "*/test/*/callback*",
			"commands": [][]any{{"wait", "id", "submission_complete", 10}}},
	}
}

func authorize(issuer, password string, screenshot bool) entry {
	return entry{"match": issuer + "/authorize*", "tasks": append([]task{signIn(issuer, password, screenshot)}, signedIn(issuer)...)}
}

// signOut confirms Guardian's sign-out page (S6) when it is shown (an ID token of this very session skips
// it), then expects the app's post-logout page, or with refused the signed-out page and no redirect.
func signOut(issuer string, refused bool) entry {
	confirm := task{"task": "Confirm sign out", "optional": true, "match": issuer + "/logout*",
		"commands": [][]any{{"click", "css", "form[action='/logout'] button[type=submit]", "optional"}}}
	done := task{"task": "Verify Complete", "match": "*/test/*/post*"}
	if refused {
		done = task{"task": "Expect no redirect", "match": issuer + "/logout*",
			"commands": [][]any{{"wait", "xpath", "//*", 10, "signed out", "update-image-placeholder"}}}
	}
	return entry{"match": issuer + "/logout*", "tasks": []task{confirm, done}}
}

func browser(issuer, password string) []entry {
	return []entry{authorize(issuer, password, false), signOut(issuer, false)}
}

func overrides(issuer, password string) map[string]any {
	o := map[string]any{}
	for _, m := range []string{"oidcc-prompt-login", "oidcc-max-age-1"} {
		o[m] = map[string]any{"browser": []entry{authorize(issuer, password, true)}}
	}
	// An unregistered or altered redirect URI: Guardian shows its error page and sends nothing anywhere. A
	// request object is not supported, so the bad redirect_uri beside one is refused the same way.
	for _, m := range []string{"oidcc-ensure-registered-redirect-uri", "oidcc-ensure-redirect-uri-in-authorization-request",
		"oidcc-ensure-request-object-with-redirect-uri",
		"oidcc-redirect-uri-query-added", "oidcc-redirect-uri-query-mismatch"} {
		o[m] = map[string]any{"browser": []entry{{"match": issuer + "/authorize*", "tasks": []task{{
			"task": "Expect the broken link page", "match": issuer + "/authorize*",
			"commands": [][]any{{"wait", "xpath", "//*", 10, "The sign-in link is broken", "update-image-placeholder"}},
		}}}}}
	}
	// A sign-out Guardian cannot or need not send back (a bad or unverifiable redirect or hint, no hint, no
	// redirect asked for, only state, no parameters at all): it signs out and stays on its own page.
	for _, m := range []string{"oidcc-rp-initiated-logout-bad-post-logout-redirect-uri",
		"oidcc-rp-initiated-logout-query-added-to-post-logout-redirect-uri", "oidcc-rp-initiated-logout-modified-id-token-hint",
		"oidcc-rp-initiated-logout-bad-id-token-hint", "oidcc-rp-initiated-logout-no-id-token-hint",
		"oidcc-rp-initiated-logout-no-params", "oidcc-rp-initiated-logout-no-post-logout-redirect-uri",
		"oidcc-rp-initiated-logout-only-state"} {
		o[m] = map[string]any{"browser": []entry{authorize(issuer, password, false), signOut(issuer, true)}}
	}
	return o
}
