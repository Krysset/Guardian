package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

func TestNewServerSetsTimeouts(t *testing.T) {
	s := newServer(":0", http.NotFoundHandler())
	if s.ReadHeaderTimeout <= 0 || s.ReadTimeout <= 0 || s.WriteTimeout <= 0 || s.IdleTimeout <= 0 {
		t.Errorf("timeouts missing (slowloris protection): %+v", s)
	}
}

// Covers: P12
// Running as a superuser is allowed, but logged.
func TestAWarningWhenTheDatabaseRoleIsASuperuser(t *testing.T) {
	testutil.RequireTestDB(t)
	super, err := db.IsSuperuser(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	warnIfSuperuser(context.Background())
	if logged := strings.Contains(buf.String(), "database role is a Postgres superuser"); logged != super {
		t.Errorf("superuser %v, warned %v: %s", super, logged, buf.String())
	}
}
