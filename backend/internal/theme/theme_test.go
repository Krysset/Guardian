package theme

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// rootTokens reads the custom properties of the first :root block of a stylesheet.
func rootTokens(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	i := strings.Index(css, ":root {")
	block := css[i : i+strings.Index(css[i:], "}")]
	out := map[string]string{}
	for _, m := range regexp.MustCompile(`(--[a-z0-9-]+):\s*([^;]+);`).FindAllStringSubmatch(block, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

const (
	signInCSS = "../web/static/guardian.css"
	uiCSS     = "../../../frontend/src/lib/styles/app.css"
)

// Covers: P11
// The built-in colours are those of the stylesheets, so a theme that sets nothing changes nothing.
func TestTheDefaultsAreTheStylesheetsColours(t *testing.T) {
	signIn, ui := rootTokens(t, signInCSS), rootTokens(t, uiCSS)
	for name, token := range map[string]string{"text": "--ink", "muted": "--mute", "accent": "--accent", "link": "--link",
		"line": "--line", "highlight": "--hl", "danger": "--danger", "warning": "--warn", "success": "--ok"} {
		if got := signIn[token]; got != defaults[name].hex() {
			t.Errorf("%s: guardian.css has %s = %s, the theme's default is %s", name, token, got, defaults[name].hex())
		}
		if name != "line" && ui[token] != defaults[name].hex() {
			t.Errorf("%s: app.css has %s = %s, the theme's default is %s", name, token, ui[token], defaults[name].hex())
		}
	}
	if strings.ReplaceAll(signIn["--panel"], ", .", ", 0.") != defaults["surface"].alpha(0.78) {
		t.Errorf("the sign-in panel %s is not the default surface %s", signIn["--panel"], defaults["surface"].alpha(0.78))
	}
	if signIn["--page-bg"] != defaultPageBg.hex() || ui["--page-bg"] != defaultPageBg.hex() {
		t.Errorf("the page colour differs: %s, %s, %s", signIn["--page-bg"], ui["--page-bg"], defaultPageBg.hex())
	}
	d := Default()
	if strings.Contains(string(d.SignInCSS), "--") || strings.Contains(string(d.UICSS), "--") || d.Email != DefaultEmail ||
		d.Title != "Guardian" || len(d.Files) != 0 {
		t.Errorf("the default theme changes something:\n%s\n%s\n%+v", d.SignInCSS, d.UICSS, d)
	}
}

// Covers: P11
// Setting all nine colours (and links) reaches every colour token of both stylesheets, except the few that
// are not part of a theme.
func TestEveryColourIsWorkedOutFromTheSettings(t *testing.T) {
	all := map[string]string{}
	for _, n := range Names {
		all[n] = "#336699"
	}
	th, err := Build(Settings{Colors: all})
	if err != nil {
		t.Fatal(err)
	}
	notThemed := []string{"--mono", "--logo-y", "--blur", "--dlg-w", "--page-bg", "--page-image", "--logo",
		"--glass-field", "--glass-tile"} // the last two: white at 8%, over whatever the panel is
	for file, css := range map[string]string{signInCSS: string(th.SignInCSS), uiCSS: string(th.UICSS)} {
		for token := range rootTokens(t, file) {
			if !slices.Contains(notThemed, token) && !strings.Contains(css, "  "+token+": ") {
				t.Errorf("%s: %s is not set by a theme", file, token)
			}
		}
	}
}

// Covers: P11
func TestOnlyWhatIsSetIsReplaced(t *testing.T) {
	th, err := Build(Settings{Colors: map[string]string{"accent": "#e0a84f"}})
	if err != nil {
		t.Fatal(err)
	}
	css := string(th.SignInCSS)
	for _, want := range []string{"--accent: #e0a84f;", "--accent-h:", "--on-accent:", "--link:"} {
		if !strings.Contains(css, want) {
			t.Errorf("an accent theme lacks %s:\n%s", want, css)
		}
	}
	for _, not := range []string{"--ink", "--panel", "--line", "--danger"} {
		if strings.Contains(css, not+":") {
			t.Errorf("an accent theme changes %s:\n%s", not, css)
		}
	}
	// Links follow the accent unless they are set themselves.
	th, _ = Build(Settings{Colors: map[string]string{"accent": "#e0a84f", "link": "#ffffff"}})
	if !strings.Contains(string(th.UICSS), "--link: #ffffff;") {
		t.Errorf("the link colour is not used:\n%s", th.UICSS)
	}
}

// Covers: P11
// Text on accent buttons, and the emails' colours on white, stay readable whatever the colours.
func TestWorkedOutColoursStayReadable(t *testing.T) {
	for _, accent := range []string{"#ffff00", "#4fd1e0", "#1a237e", "#ff00ff", "#000000", "#ffffff", "#808080"} {
		c := mustColor(accent)
		if r := contrast(onAccent(c), c); r < 4.5 && !(accent == "#808080" && r >= 3.5) {
			t.Errorf("text on %s has contrast %.2f", accent, r)
		}
		l := EmailFor(Settings{Colors: map[string]string{"accent": accent, "muted": accent, "highlight": accent}})
		paper := mustColor("#ffffff")
		for name, v := range map[string]string{"accent": l.Email.Accent, "muted": l.Email.Muted} {
			if r := contrast(mustColor(v), paper); r < 4.5 {
				t.Errorf("email %s from %s is %s, contrast %.2f on white", name, accent, v, r)
			}
		}
		if r := contrast(mustColor(l.Email.Accent), mustColor("#ffffff")); r < 4.5 {
			t.Errorf("white button text on %s: %.2f", l.Email.Accent, r)
		}
	}
}

// Covers: P11
func TestColourAndTitleSettingsAreChecked(t *testing.T) {
	got, err := ParseColors(" accent=#E0A84F , text = #fff ")
	if err != nil || got["accent"] != "#E0A84F" || got["text"] != "#fff" {
		t.Errorf("ParseColors: %v, %v", got, err)
	}
	_, err = ParseColors("accent=#e0a84f,accent=#000,shade=#111,text=red,muted")
	for _, want := range []string{"accent is set twice", `"shade" is not a colour name`, `"red" is not a colour`, `"muted" is not name=#rrggbb`} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseColors lacks %q: %v", want, err)
		}
	}
	for _, bad := range []string{"", "  ", strings.Repeat("x", 61), "Two\nlines"} {
		if CheckTitle(bad) == nil {
			t.Errorf("title %q accepted", bad)
		}
	}
	if CheckTitle("Hyrule Accounts") != nil {
		t.Error("a plain title refused")
	}
}

func writePNG(t *testing.T, w, h int, transparent bool) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			a := uint8(255)
			if transparent && (x+y)%3 == 0 {
				a = 0
			}
			img.Set(x, y, color.NRGBA{uint8(x), uint8(y), 90, a})
		}
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	p := filepath.Join(t.TempDir(), "image.png")
	os.WriteFile(p, b.Bytes(), 0o600)
	return p
}

func width(t *testing.T, f File) int {
	t.Helper()
	cfg, _, err := image.DecodeConfig(bytes.NewReader(f.Body))
	if err != nil {
		t.Fatal(err)
	}
	return cfg.Width
}

// Covers: P11
// The background is made in the widths it reaches, never enlarged, and the pages pick one by window size.
func TestTheBackgroundComesInSeveralWidths(t *testing.T) {
	th, err := Build(Settings{BackgroundImage: writePNG(t, 3000, 1500, true), BackgroundColor: "#203040"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []int{640, 1280, 1920, 2560} {
		f, ok := th.Files["theme-bg-"+strconv.Itoa(w)+".jpg"]
		if !ok || f.Type != "image/jpeg" || width(t, f) != w {
			t.Errorf("no %d-pixel background: %v", w, ok)
		} else if _, err := jpeg.Decode(bytes.NewReader(f.Body)); err != nil {
			t.Errorf("%d: %v", w, err)
		}
	}
	css := string(th.UICSS)
	if strings.Count(css, "@media") != 3 || !strings.Contains(css, "--page-image: url(/static/theme-bg-640.jpg?v=") ||
		!strings.Contains(css, "(min-resolution: 2dppx) and (min-width: 321px)") || !strings.Contains(css, "--page-bg: #203040;") {
		t.Errorf("the background rules:\n%s", css)
	}
	if string(th.SignInCSS) == "" || !strings.Contains(string(th.SignInCSS), "theme-bg-2560.jpg") {
		t.Errorf("the sign-in pages do not get the background:\n%s", th.SignInCSS)
	}

	small, err := Build(Settings{BackgroundImage: writePNG(t, 500, 300, false)})
	if err != nil {
		t.Fatal(err)
	}
	if len(small.Files) != 1 || width(t, small.Files["theme-bg-500.jpg"]) != 500 || strings.Contains(string(small.UICSS), "@media") {
		t.Errorf("a small background: %v\n%s", small.Files, small.UICSS)
	}

	plain, _ := Build(Settings{BackgroundColor: "#203040"})
	if !strings.Contains(string(plain.SignInCSS), "--page-image: none;") {
		t.Errorf("a colour alone keeps the picture:\n%s", plain.SignInCSS)
	}
	if _, err := Build(Settings{BackgroundImage: writeFile(t, "not an image")}); err == nil {
		t.Error("a text file was taken for a background")
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "file")
	os.WriteFile(p, []byte(content), 0o600)
	return p
}

const svg = `<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>`

// Covers: P11
func TestLogoAndFaviconAreChecked(t *testing.T) {
	th, err := Build(Settings{Logo: writePNG(t, 1024, 600, true), Favicon: writePNG(t, 512, 512, false)})
	if err != nil {
		t.Fatal(err)
	}
	if width(t, th.Files["theme-logo.png"]) != 512 || !strings.Contains(string(th.SignInCSS), "--logo: url(/static/theme-logo.png?v=") {
		t.Errorf("the logo: %v\n%s", th.Files["theme-logo.png"].Type, th.SignInCSS)
	}
	if th.Favicon != "theme-favicon.png" || width(t, th.Files["theme-favicon.png"]) != 64 ||
		width(t, th.Files[th.AppleIcon]) != 180 {
		t.Errorf("the favicon: %q %q", th.Favicon, th.AppleIcon)
	}

	vector, err := Build(Settings{Logo: writeFile(t, svg), Favicon: writeFile(t, svg)})
	if err != nil || !vector.Files["theme-logo.svg"].SVG || vector.Favicon != "theme-favicon.svg" || vector.AppleIcon != "" {
		t.Errorf("SVGs: %v %+v", err, vector)
	}

	for name, s := range map[string]Settings{
		"a logo without transparency":   {Logo: writePNG(t, 600, 600, false)},
		"a small logo":                  {Logo: writePNG(t, 300, 300, true)},
		"a favicon that is not square":  {Favicon: writePNG(t, 600, 512, false)},
		"a small favicon":               {Favicon: writePNG(t, 256, 256, false)},
		"a logo that is not an image":   {Logo: writeFile(t, "<html><body>hi</body></html>")},
		"a favicon that does not exist": {Favicon: "/nowhere/favicon.png"},
	} {
		if _, err := Build(s); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
