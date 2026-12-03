// Package tlspolicy sets the key exchange of every TLS connection Guardian opens itself: to Postgres, to the
// SMTP server and to apps' back-channel logout addresses (TLS_POST_QUANTUM). Connections to Guardian end at
// the ingress, which has its own settings (docs/CRYPTOGRAPHY.md).
//
// Key exchange is what data recorded today and decrypted with a future quantum computer depends on, so it
// is the part of TLS to move first. CNSA 2.0 asks for ML-KEM-1024; Go offers it as the hybrid
// SecP384r1MLKEM1024 (ECDH P-384 together with ML-KEM-1024, safe while either holds).
package tlspolicy

import (
	"crypto/tls"
	"fmt"
	"sync/atomic"
)

const (
	// Prefer offers ML-KEM-1024 first, then the other hybrid groups, then classical ones for servers that
	// have none: a server that supports post-quantum key exchange gets it, and every other still works.
	Prefer = "prefer"
	// Require allows only TLS 1.3 with SecP384r1MLKEM1024: a server without it is refused.
	Require = "require"
)

var mode atomic.Value // string

func init() { mode.Store(Prefer) }

// Configure sets the mode for connections opened from now on. It refuses anything but Prefer and Require.
func Configure(m string) error {
	if m != Prefer && m != Require {
		return fmt.Errorf("TLS_POST_QUANTUM must be prefer or require, got %q", m)
	}
	mode.Store(m)
	return nil
}

// Mode is the current mode.
func Mode() string { return mode.Load().(string) }

// Apply sets c's key exchange (and, in Require mode, its minimum version) to the current mode, and
// returns c. A nil c is a new config.
func Apply(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	if Mode() == Require {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
		return c
	}
	c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768,
		tls.X25519, tls.CurveP256, tls.CurveP384}
	return c
}
