package web

import (
	"log/slog"
	"net/http"
	"time"

	"guardian/internal/auth"
	"guardian/internal/httpx"
	"guardian/internal/mail"
	db "guardian/internal/store"
)

// New-sign-in emails (U23). Every browser gets a random cookie the first time it signs in, kept for 400
// days (the most browsers allow); Guardian stores only its hash per account. A sign-in from a browser the
// account has not used, by an account that has used another, emails the account (E14) unless it turned
// these off. Clearing cookies or a private window counts as a new browser: an extra email, never a missed
// one from a browser that was really new.

const (
	deviceCookie    = "guardian_device"
	deviceCookieAge = 400 * 24 * time.Hour
	// KindNewSignIn is the notification setting of the new-sign-in email.
	KindNewSignIn = "new_sign_in"
)

// deviceHash returns the hash of the browser's device cookie, setting a new cookie if it has none.
func deviceHash(w http.ResponseWriter, r *http.Request) (string, error) {
	if c, err := r.Cookie(httpx.CookieName(deviceCookie)); err == nil && len(c.Value) >= 32 && len(c.Value) <= 64 {
		return auth.HashToken(c.Value), nil
	}
	token, err := auth.RandomToken(32)
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name: httpx.CookieName(deviceCookie), Value: token, Path: "/", MaxAge: int(deviceCookieAge.Seconds()),
		HttpOnly: true, Secure: httpx.SecureCookies(), SameSite: http.SameSiteLaxMode,
	})
	return auth.HashToken(token), nil
}

// rememberDevice records the sign-in's browser for the account and, with notify, tells the account when
// the browser is new to it. Failures are logged: they must not stop the sign-in.
func rememberDevice(w http.ResponseWriter, r *http.Request, acct db.Account, notifyNew bool) {
	hash, err := deviceHash(w, r)
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to make a device cookie", "error", err)
		return
	}
	isNew, hadOthers, err := db.RememberDevice(acct.ID, hash)
	if err != nil {
		slog.ErrorContext(r.Context(), "failed to remember a sign-in's browser", "error", err)
		return
	}
	if !notifyNew || !isNew || !hadOthers || acct.Email == "" {
		return
	}
	browser, ip, when := httpx.DescribeUserAgent(r.UserAgent()), httpx.ClientIP(r), time.Now()
	notify(r.Context(), acct, "", KindNewSignIn, "New sign-in from "+browser, httpx.Issuer+"/account/sessions", func() mail.Message {
		return mail.NewSignIn(acct.Email, browser, ip, httpx.Issuer+"/account/sessions", NotificationsURL(), when, acct.Zoneinfo)
	})
}
