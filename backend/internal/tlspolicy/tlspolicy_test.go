package tlspolicy

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A server that offers only classical key exchange is still reached in prefer mode, and refused in require
// mode; a server with ML-KEM-1024 agrees on it in both.
//
// Covers: P3
func TestPostQuantumKeyExchange(t *testing.T) {
	t.Cleanup(func() { Configure(Prefer) })
	server := func(curves ...tls.CurveID) (*httptest.Server, *tls.ConnectionState) {
		var state tls.ConnectionState
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			state = *r.TLS
		}))
		srv.TLS = &tls.Config{CurvePreferences: curves}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv, &state
	}
	get := func(srv *httptest.Server) error {
		pool := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: Apply(&tls.Config{RootCAs: pool})}}
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	pq, pqState := server(tls.SecP384r1MLKEM1024, tls.X25519)
	classical, _ := server(tls.X25519)

	for _, m := range []string{Prefer, Require} {
		if err := Configure(m); err != nil {
			t.Fatal(err)
		}
		if err := get(pq); err != nil || pqState.CurveID != tls.SecP384r1MLKEM1024 {
			t.Errorf("%s: with a post-quantum server: %v, key exchange %v", m, err, pqState.CurveID)
		}
	}
	Configure(Prefer)
	if err := get(classical); err != nil {
		t.Errorf("prefer: a classical server was refused: %v", err)
	}
	Configure(Require)
	if err := get(classical); err == nil {
		t.Error("require: a classical server was accepted")
	}
	if err := Configure("maybe"); err == nil {
		t.Error("an unknown mode was accepted")
	}
}
