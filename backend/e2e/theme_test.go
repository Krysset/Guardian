package e2e

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"guardian/internal/config"
	"guardian/internal/mail"
	"guardian/internal/server"
	"guardian/internal/testutil"
	"guardian/internal/theme"
)

// withTheme runs the rest of the test with a theme built from s.
func withTheme(t *testing.T, s theme.Settings) *theme.Theme {
	t.Helper()
	look, err := theme.Build(s)
	if err != nil {
		t.Fatal(err)
	}
	// As at startup, the settings and the applied look come from the same THEME_* values.
	testutil.Settings(t, func(c *config.Config) { c.Theme = s })
	server.ApplyTheme(look, testConfig)
	t.Cleanup(func() {
		server.ApplyTheme(theme.Default(), testConfig)
		mail.SetSite(mail.Site{Name: "Test Guardian", Host: "guardian.test"})
	})
	return look
}

func squarePNG(t *testing.T, side int) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, side, side))
	for i := range img.Pix {
		img.Pix[i] = 200
	}
	img.Set(0, 0, color.NRGBA{})
	var b bytes.Buffer
	png.Encode(&b, img)
	p := filepath.Join(t.TempDir(), "icon.png")
	os.WriteFile(p, b.Bytes(), 0o600)
	return p
}

// Covers: P11
func TestE2ETheLookComesFromTheThemeSettings(t *testing.T) {
	newTestEnv(t)
	logo := filepath.Join(t.TempDir(), "logo.svg")
	os.WriteFile(logo, []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 4 4"><script>alert(1)</script><rect width="4" height="4"/></svg>`), 0o600)
	look := withTheme(t, theme.Settings{Title: "Hyrule", Colors: map[string]string{"accent": "#e0a84f"},
		BackgroundImage: squarePNG(t, 1400), Logo: logo, Favicon: squarePNG(t, 512)})

	// The sign-in pages: the title, the theme's stylesheet after Guardian's, and the icons.
	br := newBrowser(t)
	body := readBody(t, br.get("/login"))
	for _, want := range []string{"<title>Sign in · Hyrule</title>", "New to Hyrule?", `aria-label="Hyrule"`,
		`href="/static/theme.css?v=`, `rel="apple-touch-icon" href="/static/theme-apple-icon.png?v=`, "Powered by Guardian"} {
		if !strings.Contains(body, want) {
			t.Errorf("the sign-in page lacks %q", want)
		}
	}
	css := readBody(t, br.get("/static/theme.css"))
	if !strings.Contains(css, "--accent: #e0a84f;") || !strings.Contains(css, "--logo: url(/static/theme-logo.svg?v=") ||
		!strings.Contains(css, "theme-bg-1280.jpg") {
		t.Errorf("theme.css:\n%s", css)
	}

	// The management UI loads its stylesheet and favicon without a version, so it checks them each time.
	resp := br.get("/static/theme-ui.css")
	if b := readBody(t, resp); resp.Header.Get("Cache-Control") != "no-cache" || !strings.Contains(b, "--accent: #e0a84f;") {
		t.Errorf("theme-ui.css: %q\n%s", resp.Header.Get("Cache-Control"), b)
	}
	resp = br.get("/static/favicon")
	drain(resp)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "image/png" {
		t.Errorf("the favicon: %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	// An SVG of the theme never runs a script, even opened on its own.
	resp = br.get("/static/theme-logo.svg")
	drain(resp)
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("the logo's policy: %q", csp)
	}

	// The management UI's title, and the emails' name and colours.
	testutil.CreateAccount(t, "sidon")
	setEmail(t, "sidon", "sidon@zora.example")
	br.mustLogin("sidon")
	if me := br.call("GET", "/api/v1/me", nil, 200); me["site_title"] != "Hyrule" {
		t.Errorf("site_title = %v", me["site_title"])
	}
	forgot := newBrowser(t)
	drain(forgot.postForm("/forgot", url.Values{"csrf": {forgot.csrf()}, "username": {"sidon"}}))
	m, ok := mailbox.WaitFor("sidon@zora.example", "Reset your password")
	if !ok {
		t.Fatal("no reset email")
	}
	if !strings.Contains(m.Text, "your Hyrule account") || !strings.Contains(m.HTML, "background:"+look.Email.Accent) ||
		look.Email.Accent == theme.DefaultEmail.Accent {
		t.Errorf("the email does not follow the theme (accent %s):\n%s", look.Email.Accent, m.Text)
	}
	resp = br.get("/static/nothing-here.css")
	drain(resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("an unknown file: %d", resp.StatusCode)
	}
}
