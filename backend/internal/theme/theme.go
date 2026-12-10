// Package theme turns the operator's look settings (THEME_*: a title, up to ten colours, a background, a
// logo and a favicon) into what Guardian serves: a stylesheet for the sign-in pages and one for the
// management UI, the background in a few widths, the logo and favicon, and the colours of the emails.
//
// Nine colours can be set (and links, which otherwise follow the accent); every other colour of the pages
// is worked out from them. A colour that is not set keeps its built-in value exactly: the stylesheets only
// override what a setting changes, so with no settings the pages look as they always have.
package theme

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Names are the colours a theme may set, in the order they are documented.
var Names = []string{"text", "muted", "accent", "link", "surface", "line", "highlight", "danger", "warning", "success"}

// defaults are the built-in dark colours (the values in guardian.css and the management UI's app.css).
var defaults = map[string]rgb{
	"text":      mustColor("#e8f1f2"),
	"muted":     mustColor("#a9c0c4"),
	"accent":    mustColor("#4fd1e0"),
	"link":      mustColor("#7fe0ec"),
	"surface":   mustColor("#0e1a1e"),
	"line":      mustColor("#4c6a70"),
	"highlight": mustColor("#ff9a3c"),
	"danger":    mustColor("#ff8a9a"),
	"warning":   mustColor("#ffd27a"),
	"success":   mustColor("#6fdc9a"),
}

// DefaultTitle is the name Guardian goes by when THEME_TITLE is not set.
const DefaultTitle = "Guardian"

// Settings are the operator's choices, as read from the environment. Paths point at mounted files.
type Settings struct {
	Title           string            // THEME_TITLE: the name in page titles, headings and emails
	Colors          map[string]string // THEME_COLORS: name -> #rrggbb, for Names
	BackgroundColor string            // THEME_BACKGROUND_COLOR: behind the image, or alone
	BackgroundImage string            // THEME_BACKGROUND_IMAGE: a JPEG or PNG
	Logo            string            // THEME_LOGO: an SVG, or a PNG with transparency
	Favicon         string            // THEME_FAVICON: an SVG, or a square PNG
}

// ParseColors reads THEME_COLORS: comma-separated name=#rrggbb pairs, such as "accent=#e0a84f,text=#fff".
func ParseColors(spec string) (map[string]string, error) {
	out := map[string]string{}
	var problems []error
	for _, part := range strings.Split(spec, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		name, value, ok := strings.Cut(part, "=")
		name, value = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)
		switch {
		case !ok:
			problems = append(problems, fmt.Errorf("%q is not name=#rrggbb", part))
		case !slices.Contains(Names, name):
			problems = append(problems, fmt.Errorf("%q is not a colour name (use %s)", name, strings.Join(Names, ", ")))
		default:
			if _, err := parseColor(value); err != nil {
				problems = append(problems, fmt.Errorf("%s: %w", name, err))
			} else if _, dup := out[name]; dup {
				problems = append(problems, fmt.Errorf("%s is set twice", name))
			} else {
				out[name] = value
			}
		}
	}
	return out, errors.Join(problems...)
}

// CheckColor reports whether s is a colour a theme accepts (#rgb or #rrggbb).
func CheckColor(s string) error { _, err := parseColor(s); return err }

// CheckTitle reports whether s can be the title: 1 to 60 characters, no line breaks or control characters.
func CheckTitle(s string) error {
	if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > 60 {
		return errors.New("must be 1 to 60 characters")
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return errors.New("must not contain line breaks or control characters")
	}
	return nil
}

// File is a file the theme adds under /static/.
type File struct {
	Body    []byte
	Type    string
	Version string // a hash of Body, for ?v= links
	SVG     bool   // served with a policy that keeps any script in it from running
}

// EmailColors are the colours of the HTML emails. Emails stay light, as mail apps show them on white; the
// theme's colours are darkened where needed so that text on white stays readable.
type EmailColors struct {
	Page, Card, Text, Muted, Accent, Line, Facts, NoticeBorder, NoticeBg string
}

// DefaultEmail are the emails' built-in colours.
var DefaultEmail = EmailColors{Page: "#e9efee", Card: "#ffffff", Text: "#1b2a2e", Muted: "#4d6469",
	Accent: "#0b6f7c", Line: "#d3dfe1", Facts: "#e3eef0", NoticeBorder: "#b8561a", NoticeBg: "#f7ede6"}

// Theme is everything the settings produce.
type Theme struct {
	Title     string
	SignInCSS []byte          // /static/theme.css, after guardian.css
	UICSS     []byte          // /static/theme-ui.css, after the management UI's stylesheet
	Files     map[string]File // background widths, logo, favicon
	Email     EmailColors
	// Favicon and AppleIcon are the file names under /static/ of the favicon ("" for the built-in one) and of
	// its 180-pixel copy for iOS ("" when the favicon is an SVG).
	Favicon, AppleIcon string
}

// Look is the part of a theme the command line needs for emails: the title and the colours, without reading
// any files (a command may run where the theme's files are not mounted).
type Look struct {
	Title string
	Email EmailColors
}

// EmailFor works out the title and email colours of the settings.
func EmailFor(s Settings) Look {
	l := Look{Title: DefaultTitle, Email: DefaultEmail}
	if s.Title != "" {
		l.Title = strings.TrimSpace(s.Title)
	}
	set := map[string]rgb{}
	for name, v := range s.Colors {
		if c, err := parseColor(v); err == nil {
			set[name] = c
		}
	}
	deriveColors(set, newRules(), newRules(), &l.Email)
	return l
}

// Default is the theme without settings: the built-in look.
func Default() *Theme {
	t, err := Build(Settings{})
	if err != nil {
		panic(err)
	}
	return t
}

// Build reads the settings' files and works out the theme. Settings are expected to be checked already
// (config does), but Build checks the files themselves: their type, size and contents.
func Build(s Settings) (*Theme, error) {
	t := &Theme{Title: DefaultTitle, Files: map[string]File{}, Email: DefaultEmail}
	if s.Title != "" {
		t.Title = strings.TrimSpace(s.Title)
	}
	set := map[string]rgb{}
	for name, v := range s.Colors {
		c, err := parseColor(v)
		if err != nil {
			return nil, fmt.Errorf("THEME_COLORS: %s: %w", name, err)
		}
		set[name] = c
	}
	signIn, ui := newRules(), newRules()
	deriveColors(set, signIn, ui, &t.Email)

	var problems []error
	if s.BackgroundColor != "" {
		c, err := parseColor(s.BackgroundColor)
		if err != nil {
			problems = append(problems, fmt.Errorf("THEME_BACKGROUND_COLOR: %w", err))
		} else {
			signIn.set("--page-bg", c.hex())
			ui.set("--page-bg", c.hex())
			if s.BackgroundImage == "" {
				signIn.set("--page-image", "none")
				ui.set("--page-image", "none")
			}
		}
	}
	if s.BackgroundImage != "" {
		if err := t.addBackground(s.BackgroundImage, signIn, ui); err != nil {
			problems = append(problems, fmt.Errorf("THEME_BACKGROUND_IMAGE: %w", err))
		}
	}
	if s.Logo != "" {
		if err := t.addLogo(s.Logo, signIn); err != nil {
			problems = append(problems, fmt.Errorf("THEME_LOGO: %w", err))
		}
	}
	if s.Favicon != "" {
		if err := t.addFavicon(s.Favicon); err != nil {
			problems = append(problems, fmt.Errorf("THEME_FAVICON: %w", err))
		}
	}
	if err := errors.Join(problems...); err != nil {
		return nil, err
	}
	t.SignInCSS, t.UICSS = signIn.css(), ui.css()
	return t, nil
}

// add stores a file and returns its versioned address.
func (t *Theme) add(name string, f File) string {
	sum := sha256.Sum256(f.Body)
	f.Version = hex.EncodeToString(sum[:6])
	t.Files[name] = f
	return "/static/" + name + "?v=" + f.Version
}

// deriveColors works out every colour of both stylesheets, and the emails', from the colours that are set.
// A group of colours is written only when a colour it comes from is set, so the built-in values stay exact.
func deriveColors(set map[string]rgb, signIn, ui *rules, email *EmailColors) {
	get := func(name string) rgb {
		if c, ok := set[name]; ok {
			return c
		}
		return defaults[name]
	}
	has := func(names ...string) bool {
		for _, n := range names {
			if _, ok := set[n]; ok {
				return true
			}
		}
		return false
	}
	both := func(name, value string) { signIn.set(name, value); ui.set(name, value) }
	text, muted, accent, surface, line := get("text"), get("muted"), get("accent"), get("surface"), get("line")

	if has("text") {
		both("--ink", text.hex())
	}
	if has("muted") {
		both("--mute", muted.hex())
		ui.set("--mute-bg", muted.lighten(0.4).hex())
	}
	if has("muted", "surface") {
		both("--placeholder", muted.mix(surface, 0.22).hex())
	}
	if has("accent") {
		hover := accent.lighten(0.3)
		both("--accent", accent.hex())
		both("--accent-h", hover.hex())
		both("--on-accent", onAccent(accent).hex())
		ui.set("--sel", accent.alpha(0.16))
		ui.set("--gline", hover.alpha(0.18))
		if !has("link") {
			both("--link", hover.hex())
		}
	}
	if has("link") {
		both("--link", get("link").hex())
	}
	if has("surface") {
		signIn.set("--panel", surface.alpha(0.78))
		ui.set("--bg", surface.lighten(0.02).alpha(0.7))
		ui.set("--glass", surface.darken(0.15).alpha(0.58))
		ui.set("--card", surface.lighten(0.05).alpha(0.86))
		ui.set("--tint", surface.darken(0.42).alpha(0.55))
		ui.set("--surface", surface.lighten(0.05).hex())
		ui.set("--field", surface.lighten(0.01).hex())
		ui.set("--tile", surface.lighten(0.1).hex())
		ui.set("--backdrop", surface.darken(0.55).alpha(0.45))
	}
	if has("line") {
		signIn.set("--line", line.hex())
	}
	if has("line", "surface") {
		ui.set("--line", line.mix(surface, 0.5).hex())
	}
	if has("line", "text") {
		both("--field-line", line.mix(text, 0.23).hex())
	}
	if has("highlight") {
		both("--hl", get("highlight").hex())
	}
	if has("danger") {
		both("--danger", get("danger").hex())
	}
	if has("success") {
		both("--ok", get("success").hex())
	}
	if has("warning") {
		both("--warn", get("warning").hex())
	}
	if has("warning", "surface") {
		ui.set("--warnbg", get("warning").mix(surface, 0.85).hex())
	}

	paper := mustColor("#ffffff")
	if has("surface") {
		email.Page = surface.mix(paper, 0.9).hex()
	}
	if has("muted") {
		email.Muted = readableOn(muted, paper, 4.5).hex()
	}
	if has("accent") {
		email.Accent = readableOn(accent, paper, 4.5).hex()
		email.Facts = accent.mix(paper, 0.88).hex()
	}
	if has("line") {
		email.Line = line.mix(paper, 0.75).hex()
	}
	if has("highlight") {
		email.NoticeBorder = readableOn(get("highlight"), paper, 3).hex()
		email.NoticeBg = get("highlight").mix(paper, 0.88).hex()
	}
}

// onAccent is the text colour on accent buttons: a dark or a light shade of the accent, whichever reads
// better on it.
func onAccent(accent rgb) rgb {
	dark, light := accent.darken(0.85), accent.lighten(0.92)
	if contrast(dark, accent) >= contrast(light, accent) {
		return dark
	}
	return light
}

// rules collects custom properties for :root, and media queries that change some of them.
type rules struct {
	props  map[string]string
	medias []mediaRule
}

type mediaRule struct{ query, prop, value string }

func newRules() *rules { return &rules{props: map[string]string{}} }

func (r *rules) set(name, value string) { r.props[name] = value }

func (r *rules) css() []byte {
	if len(r.props) == 0 && len(r.medias) == 0 {
		return []byte("/* The built-in theme: nothing to change. */\n")
	}
	var b strings.Builder
	b.WriteString("/* Made by Guardian from its THEME_* settings. */\n:root:root {\n")
	names := make([]string, 0, len(r.props))
	for n := range r.props {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "  %s: %s;\n", n, r.props[n])
	}
	b.WriteString("}\n")
	for _, m := range r.medias {
		fmt.Fprintf(&b, "@media %s {\n  :root:root { %s: %s; }\n}\n", m.query, m.prop, m.value)
	}
	return []byte(b.String())
}
