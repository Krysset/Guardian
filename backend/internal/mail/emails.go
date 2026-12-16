package mail

import (
	"bytes"
	"embed"
	htmltemplate "html/template"
	"slices"
	"strconv"
	"strings"
	texttemplate "text/template"
	"time"
	"unicode"
	"unicode/utf8"
)

// The emails are designed on the design board (E1-E6). Every email has the same parts, so one HTML and one
// text template render them all from an email value.

//go:embed templates/*
var templateFiles embed.FS

var (
	htmlTemplate = htmltemplate.Must(htmltemplate.ParseFS(templateFiles, "templates/email.html"))
	textTemplate = texttemplate.Must(texttemplate.ParseFS(templateFiles, "templates/email.txt"))
)

type email struct {
	Site    Site
	Subject string
	Lines   []string // paragraphs
	Button  *button
	Small   string // under the button: how long the link works
	Facts   []fact
	Items   []Item // a list of things, each linking to its page (the daily summary)
	NotMe   string // "Wasn't you?" and what to do then
	// NotMeLabel replaces "Wasn't you?" where the person did not do it themselves (an administrator did).
	NotMeLabel string
	Footer     string // why this email came, for emails that are not about security
	// Why replaces "because this address belongs to a <title> account" where it does not yet (a sign-up).
	Why string
}

type button struct{ Label, URL string }
type fact struct{ Label, Value string }

// Item is one line of a list in an email: what happened, when, and the page to open.
type Item struct{ Title, When, URL string }

func (e email) message(to string) Message {
	e.Site = currentSite()
	var h, t bytes.Buffer
	if err := htmlTemplate.Execute(&h, e); err != nil {
		panic(err) // the templates are fixed; a failure is a bug caught by the tests
	}
	if err := textTemplate.Execute(&t, e); err != nil {
		panic(err)
	}
	return Message{To: to, Subject: e.Subject, HTML: h.String(), Text: t.String()}
}

// When formats a time for an email, in the account's time zone when it has one: "15 Nov 2026 at 14:02
// (Europe/Stockholm)".
func When(t time.Time, zone string) string {
	loc, err := time.LoadLocation(zone)
	if zone == "" || err != nil {
		loc, zone = time.UTC, "UTC"
	}
	return t.In(loc).Format("2 Jan 2006 at 15:04") + " (" + zone + ")"
}

// mask hides most of an address: alice@example.com becomes a•••@example.com.
func mask(address string) string {
	at := strings.LastIndex(address, "@")
	if at <= 0 {
		return "•••"
	}
	r, _ := utf8.DecodeRuneInString(address)
	return string(r) + "•••" + address[at:]
}

// ConfirmAddress is E1: the link that confirms an email address, at sign-up or when the address changes.
func ConfirmAddress(to, link string, expires time.Time, zone string, signup bool) Message {
	lines := []string{"Someone, hopefully you, added this address to a " + SiteName() + " account. Confirm it so you can reset your password by email."}
	notMe := "Ignore this email. The address won't be added."
	why := ""
	if signup {
		lines = []string{"Someone, hopefully you, created a " + SiteName() + " account with this address. Confirm it to finish creating the account."}
		notMe = "Ignore this email. The account won't be created."
		why = "because someone entered this address."
	}
	return email{
		Subject: "Confirm your email address",
		Lines:   lines,
		Button:  &button{"Confirm this address", link},
		Small:   "The link works once, until " + When(expires, zone) + ".",
		NotMe:   notMe,
		Why:     why,
	}.message(to)
}

// AddressHasAccount is E9, sent instead of E1 when someone signs up with an address that already belongs to
// an account. The sign-up page looks the same either way, so it never tells anyone whose address is in use.
func AddressHasAccount(to, signIn, forgot string) Message {
	return email{
		Subject: "You already have an account",
		Lines: []string{"Someone, hopefully you, tried to create a " + SiteName() + " account with this address. You already " +
			"have an account with this address, so no new one was made. Sign in, or choose a new password if you forgot it."},
		Button: &button{"Sign in", signIn},
		Small:  "Forgot your password? Choose a new one: " + forgot,
		NotMe:  "Ignore this email. Nothing changed.",
	}.message(to)
}

// AddressAddedElsewhere is E11, sent instead of E1 when someone tries to add an address that already
// belongs to an account to another account. The account area answers the same either way, so it never
// tells anyone whose address is in use.
func AddressAddedElsewhere(to string) Message {
	return email{
		Subject: "Someone tried to use your address",
		Lines: []string{"Someone tried to add this address to another " + SiteName() + " account. It already belongs to " +
			"your account, so nothing changed and it stays yours.",
			"If that was you, use another address for the other account, or remove this one from your account first."},
		NotMe: "Ignore this email. Nothing changed.",
	}.message(to)
}

// DailySummary is E10: the notifications an account chose to get once a day, in one email.
func DailySummary(to string, items []Item, settings string) Message {
	subject := "Your daily summary: 1 thing"
	if len(items) != 1 {
		subject = "Your daily summary: " + strconv.Itoa(len(items)) + " things"
	}
	return email{
		Subject: subject,
		Lines:   []string{"Here is what happened since your last summary."},
		Items:   items,
		Footer:  "You get this because you chose a daily summary. Change it under Notifications in your account: " + settings,
	}.message(to)
}

// ResetPassword is E2: the link to choose a new password.
func ResetPassword(to, link string, expires time.Time, zone string) Message {
	return email{
		Subject: "Reset your password",
		Lines:   []string{"Someone asked to reset the password of your " + SiteName() + " account."},
		Button:  &button{"Choose a new password", link},
		Small:   "The link works once, until " + When(expires, zone) + ". Two-factor still applies when you sign in.",
		NotMe:   "Ignore this email. Your password stays the same.",
	}.message(to)
}

// PasswordChanged is E3, sent whenever the account's own password changes.
func PasswordChanged(to string, when time.Time, zone string) Message {
	return email{
		Subject: "Your password was changed",
		Lines:   []string{"The password of your " + SiteName() + " account was changed. Other sessions were signed out."},
		Facts:   []fact{{"When", When(when, zone)}},
		NotMe:   "Choose a new password with \"Forgot password?\" on the sign-in page, then tell an administrator.",
	}.message(to)
}

// NewSignIn is E14, sent when the account signs in from a browser it has not used before (U23). The address
// is partly masked, as on the sessions page; the email links there. settings is the notifications page,
// where it can be turned off.
func NewSignIn(to, browser, ip, sessions, settings string, when time.Time, zone string) Message {
	return email{
		Subject: "New sign-in to your account",
		Lines:   []string{"Your " + SiteName() + " account was signed in to from a browser or device it has not used before."},
		Button:  &button{"See your sessions", sessions},
		Facts:   []fact{{"When", When(when, zone)}, {"Browser", browser}, {"Address", maskIP(ip)}},
		NotMe:   "Sign that session out on the sessions page, then change your password and check your two-factor methods.",
		Footer:  "You can turn these emails off under Notifications in your account: " + settings,
	}.message(to)
}

// maskIP hides the end of an address, as the sessions page does: 203.0.113.7 becomes 203.0.113.•••, an
// IPv6 address keeps its first four groups. Enough to recognise a network, not a person.
func maskIP(ip string) string {
	switch parts := strings.Split(ip, "."); {
	case ip == "":
		return "Unknown"
	case strings.Contains(ip, ":"):
		return strings.Join(strings.Split(ip, ":")[:min(4, len(strings.Split(ip, ":")))], ":") + ":•••"
	case len(parts) == 4:
		return strings.Join(parts[:3], ".") + ".•••"
	default:
		return ip
	}
}

// PasswordRightCodeWrong is E16, sent when a sign-in got the account's password right and then failed its
// second factor, at most once a day: someone may know the password. Always sent, like the other security
// emails: by the time a daily summary came, a guess might have worked.
func PasswordRightCodeWrong(to, browser, ip, security string, when time.Time, zone string) Message {
	return email{
		Subject: "Someone entered your password",
		Lines: []string{"Someone signed in to your " + SiteName() + " account with the right password, then failed the two-factor step. " +
			"If that was you, all is well. If not, someone knows your password: change it now, so they cannot keep trying."},
		Button: &button{"Change your password", security},
		Facts:  []fact{{"When", When(when, zone)}, {"Browser", browser}, {"Address", maskIP(ip)}},
	}.message(to)
}

// PasswordRemoved is E12, sent when the account removes its password to sign in with passkeys only.
func PasswordRemoved(to string, when time.Time, zone string) Message {
	return email{
		Subject: "Your password was removed",
		Lines:   []string{"The password of your " + SiteName() + " account was removed. From now on it signs in with a passkey."},
		Facts:   []fact{{"When", When(when, zone)}},
		NotMe:   "Tell an administrator at once and ask them for a temporary password.",
	}.message(to)
}

// PasskeyRecovered is E13, sent when a reset link added a passkey to an account without a password.
func PasskeyRecovered(to string, when time.Time, zone string) Message {
	return email{
		Subject: "A passkey was added with a reset link",
		Lines:   []string{"A passkey was added to your " + SiteName() + " account with a password reset link, and its other sessions were signed out."},
		Facts:   []fact{{"When", When(when, zone)}},
		NotMe:   "Tell an administrator at once, and ask them to set a temporary password and reset your two-factor.",
	}.message(to)
}

// EmailChanging is E5, sent to the old address when the account asks to move to a new one.
func EmailChanging(to, newAddress string, when time.Time, zone string) Message {
	return email{
		Subject: "Your email address is being changed",
		Lines: []string{"Your " + SiteName() + " account is moving to a new email address. " +
			"This address stops getting emails once the new one is confirmed."},
		Facts: []fact{{"New address", mask(newAddress)}, {"When", When(when, zone)}},
		NotMe: "Change your password now and sign out everywhere else. Then tell an administrator.",
	}.message(to)
}

// TwoFactorChanged is E4, sent when a two-factor method is added or removed by the account itself.
func TwoFactorChanged(to string, added bool, method string, when time.Time, zone string) Message {
	subject, line := "Two-factor was added to your account", "A two-factor method was added to your "+SiteName()+" account."
	if !added {
		subject, line = "Two-factor was removed from your account", "A two-factor method was removed from your "+SiteName()+" account."
	}
	return email{
		Subject: subject,
		Lines:   []string{line},
		Facts:   []fact{{"Method", method}, {"When", When(when, zone)}},
		NotMe:   "Change your password now and sign out everywhere else. Then tell an administrator.",
	}.message(to)
}

// The reasons an administrator may give for resetting two-factor (A9). A fixed list rather than free text,
// so nothing personal is typed into the audit log or the email by mistake. The email speaks to the person,
// so it says them its own way (the management UI keeps the administrator's words).
var resetReasons = []struct{ code, label string }{
	{"locked_out", "You were locked out"},
	{"lost_security_key", "You lost a security key"},
	{"asked_by_user", "You asked for it"},
}

// ResetReasonCodes lists the codes of the reasons for a two-factor reset.
func ResetReasonCodes() []string {
	codes := make([]string, len(resetReasons))
	for i, r := range resetReasons {
		codes[i] = r.code
	}
	return codes
}

// ResetReasons checks the reason codes given for a two-factor reset: one or more, each known, and returns
// them once each, in the list's order.
func ResetReasons(given []string) ([]string, bool) {
	var out []string
	for _, r := range resetReasons {
		if slices.Contains(given, r.code) {
			out = append(out, r.code)
		}
	}
	for _, g := range given {
		if !slices.Contains(out, g) {
			return nil, false
		}
	}
	return out, len(out) > 0
}

func resetReasonLabels(codes []string) string {
	var labels []string
	for _, r := range resetReasons {
		if slices.Contains(codes, r.code) {
			label := r.label
			if len(labels) > 0 { // one sentence: "You were locked out, you lost a security key"
				label = strings.ToLower(label[:1]) + label[1:]
			}
			labels = append(labels, label)
		}
	}
	return strings.Join(labels, ", ")
}

// TwoFactorReset is E6, sent when an administrator removes the account's two-factor methods.
func TwoFactorReset(to string, reasons []string, when time.Time, zone string) Message {
	return twoFactorReset(to, resetReasonLabels(reasons), when, zone)
}

// TwoFactorResetForAll is E6 when the operator removed every authenticator app at once (P4), with the
// operator's own reason: it is about the installation, not this person.
func TwoFactorResetForAll(to, reason string, when time.Time, zone string) Message {
	return twoFactorReset(to, reason, when, zone)
}

func twoFactorReset(to, reason string, when time.Time, zone string) Message {
	return email{
		Subject: "An administrator reset your two-factor",
		Lines: []string{"An administrator removed the two-factor methods from your " + SiteName() + " account. " +
			"If your account must use two-factor, you will be asked to set it up again at the next sign-in."},
		Facts:      []fact{{"When", When(when, zone)}, {"Reason", reason}},
		NotMeLabel: "Didn't expect this?",
		NotMe:      "Change your password and tell an administrator at once.",
	}.message(to)
}

// AccessRequested is E7, sent to the people who decide when someone asks for access to an app. The display
// name and the message are written by the person asking, so the subject and first line name them only by
// username (letters, digits and . _ -), and the display name and message appear quoted, as theirs, without
// control or direction-changing characters: Guardian's sender must not lend them its voice.
func AccessRequested(to, username, displayName, app, message, link, settings string, when time.Time, zone string) Message {
	facts := []fact{{"Who", username}}
	if displayName = PlainText(displayName); displayName != "" {
		facts = append(facts, fact{"Their display name", "“" + displayName + "”"})
	}
	facts = append(facts, fact{"App", app}, fact{"When", When(when, zone)})
	if message = PlainText(message); message != "" {
		facts = append(facts, fact{"Their message (their words, not ours)", "“" + message + "”"})
	}
	return email{
		Subject: username + " asks for access to " + app,
		Lines: []string{username + " asks for access to " + app + " in " + SiteName() + ". To approve, choose the group " +
			"to add them to; or deny the request. The first decision counts."},
		Button: &button{"Open the request", link},
		Facts:  facts,
		Footer: "You get this because you own a group linked to " + app + ", or decide its requests as an administrator. Choose how you get these under Notifications in your account: " + settings,
	}.message(to)
}

// AccessRequestsWaiting is E15, sent to a Guardian administrator when requests for access have had no
// decision for longer than it chose: how many (newly past that), and a link to decide them.
func AccessRequestsWaiting(to string, n, days int, link, settings string) Message {
	what, verb := "1 request for access", "has"
	if n != 1 {
		what, verb = strconv.Itoa(n)+" requests for access", "have"
	}
	period := "1 day"
	if days != 1 {
		period = strconv.Itoa(days) + " days"
	}
	return email{
		Subject: what + " still waiting in " + SiteName(),
		Lines: []string{what + " " + verb + " had no decision for more than " + period + ". Group owners may be away, " +
			"or there may be nobody left to decide; as an administrator you can decide them."},
		Button: &button{"Open the requests", link},
		Footer: "You get this because you are a Guardian administrator. Choose after how many days, or turn it off, under Notifications in your account: " + settings,
	}.message(to)
}

// AccessRequestDecided is E8, sent to the person who asked for access to an app when the request is decided.
func AccessRequestDecided(to, app string, approved bool, link string, when time.Time, zone string) Message {
	subject, line := "You can now use "+app, "Your request for access to "+app+" was approved. You can sign in to it now."
	if !approved {
		subject, line = "Your request for access to "+app+" was denied", "Your request for access to "+app+" was denied. Ask an administrator if you think this is a mistake."
	}
	return email{
		Subject: subject,
		Lines:   []string{line},
		Button:  &button{"See your requests", link},
		Facts:   []fact{{"When", When(when, zone)}},
		Footer:  "You get this because you asked for access to " + app + ".",
	}.message(to)
}

// PlainText removes control characters (line breaks become spaces) and invisible formatting characters
// such as direction overrides from text someone else wrote, so it cannot rearrange or hide what an email
// shows.
func PlainText(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return ' '
		case unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s))
}
