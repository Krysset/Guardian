// Package settings holds the configuration Guardian runs with, as one read-only snapshot: startup loads and
// checks it (config.Load) and sets it here once, and every package reads what it needs from it when it needs
// it, rather than keeping a copy of its own. Until startup sets it, it holds config.Defaults().
//
// What is built from the configuration rather than read from it (the database pool, the keyring and signing
// keys, the WebAuthn relying party, the mail sender, the rendered theme) is set up by package server and
// kept by the package that uses it.
package settings

import (
	"sync/atomic"

	"guardian/internal/config"
	"guardian/internal/theme"
)

var current atomic.Pointer[config.Config]

func init() {
	d := config.Defaults()
	current.Store(&d)
}

// Set makes cfg the settings. Startup calls it once, before serving; tests call it to change one and back.
func Set(cfg config.Config) { current.Store(&cfg) }

// Get returns the settings. Read them; never change what it points to (Set a changed copy instead).
func Get() *config.Config { return current.Load() }

// Title is what this installation calls itself: the theme's title, or "Guardian".
func Title() string {
	if t := Get().Theme.Title; t != "" {
		return t
	}
	return theme.DefaultTitle
}
