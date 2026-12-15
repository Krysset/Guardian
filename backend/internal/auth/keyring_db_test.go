package auth_test

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"guardian/internal/auth"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

func spec(parts ...string) string {
	var out []string
	for _, p := range parts {
		out = append(out, p+":"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{p[1]}, 32)))
	}
	return strings.Join(out, ",")
}

func ring(t *testing.T, s string) *auth.Keyring {
	t.Helper()
	r, err := auth.ParseKeyring(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The whole keyring rotation: add a key decrypt-only, promote it, let re-encryption move every value,
// then drop the old key. Guardian refuses a keyring that lacks a key still in use.
//
// Covers: P3
func TestKeyringRotationReencryptsEverything(t *testing.T) {
	testutil.RequireTestDB(t)
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	previous := auth.CurrentKeyring()
	// Leave nothing encrypted under this test's keys: the next test process checks its keyring against
	// the database before it starts.
	t.Cleanup(func() {
		auth.SetKeyring(previous)
		testutil.DeleteSigningKeys()
		testutil.Reset(t)
	})
	auth.SetKeyring(ring(t, spec("k1")))
	keys, err := auth.LoadKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	acct := testutil.CreateAccount(t, "zora")
	secret := testutil.EnableTOTP(t, acct.ID)
	// A sign-in of an app without a secret: its refresh tokens are made with a key under the keyring.
	app, _ := testutil.CreateApp(t, "mastro", testutil.AppOptions{Public: true})
	sess, _ := testutil.Session(t, acct.ID)
	refreshKeys := db.RefreshKeys{Seal: auth.Encrypt, Open: auth.Decrypt}
	refresh, err := db.NewRotatingRefresh(t.Context(), "", app.ID, acct.ID, sess.ID, []string{"openid"}, refreshKeys)
	if err != nil {
		t.Fatal(err)
	}
	token, err := keys.Sign("ES256", jwt.MapClaims{"sub": "x"}, "")
	if err != nil {
		t.Fatal(err)
	}
	counts := func() string {
		c, err := auth.ValuesPerKey(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, id := range []string{"k1", "k2", "k3"} {
			if c[id] > 0 {
				out = append(out, id+"="+strconv.Itoa(c[id]))
			}
		}
		return strings.Join(out, " ")
	}
	all := strconv.Itoa(len(db.SigningAlgs) + 2) // every signing key, the authenticator secret, the refresh key
	if counts() != "k1="+all {
		t.Fatalf("values per key = %s, want every signing key, the authenticator secret and the refresh key under k1", counts())
	}

	file := filepath.Join(t.TempDir(), "keys")
	write := func(s string) {
		if err := os.WriteFile(file, []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	sched := auth.DefaultSchedule

	// 1. Add k2 at the end: it may decrypt, nothing moves.
	write(spec("k1", "k2"))
	auth.MaintainKeys(t.Context(), keys, sched, file)
	if auth.CurrentKeyring().Primary().ID != "k1" || counts() != "k1="+all {
		t.Fatalf("after adding k2: primary %s, %s", auth.CurrentKeyring().Primary().ID, counts())
	}
	// 2. Promote k2. While another replica still encrypts with k1 (the Secret has not reached it yet),
	// nothing moves: it would move the values back. Once it has moved on too, every value goes to k2.
	testutil.Exec(t, `INSERT INTO keyring_replica (replica, primary_key) VALUES ('lagging-pod', 'k1')`)
	write(spec("k2", "k1"))
	auth.MaintainKeys(t.Context(), keys, sched, file)
	if auth.CurrentKeyring().Primary().ID != "k2" || counts() != "k1="+all {
		t.Fatalf("re-encrypted while a replica still used k1: %s", counts())
	}
	testutil.Exec(t, `UPDATE keyring_replica SET primary_key = 'k2' WHERE replica = 'lagging-pod'`)
	auth.MaintainKeys(t.Context(), keys, sched, file)
	if auth.CurrentKeyring().Primary().ID != "k2" || counts() != "k2="+all {
		t.Fatalf("after promoting k2: primary %s, %s", auth.CurrentKeyring().Primary().ID, counts())
	}
	// 3. A keyring without the key in use is refused; the previous one stays.
	write(spec("k3"))
	auth.MaintainKeys(t.Context(), keys, sched, file)
	if !auth.CurrentKeyring().Has("k2") {
		t.Fatal("a keyring lacking a needed key was accepted")
	}
	if err := auth.CheckKeyring(t.Context(), ring(t, spec("k3"))); err == nil || !strings.Contains(err.Error(), "k2") {
		t.Errorf("CheckKeyring: %v", err)
	}
	// A different key under the right id is refused too: it would not open what k2 encrypted.
	other := "k2:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	if err := auth.CheckKeyring(t.Context(), ring(t, other)); err == nil || !strings.Contains(err.Error(), "do not open") {
		t.Errorf("CheckKeyring with another key named k2: %v", err)
	}
	// 4. Drop k1: everything still works.
	write(spec("k2"))
	auth.MaintainKeys(t.Context(), keys, sched, file)
	if auth.CurrentKeyring().Has("k1") {
		t.Fatal("k1 was not dropped")
	}
	if _, err := jwt.Parse(token, keys.Keyfunc); err != nil {
		t.Errorf("a token signed before the rotation: %v", err)
	}
	f, _ := db.GetTOTP(t.Context(), acct.ID)
	if got, err := auth.Decrypt(f.SealedSecret, auth.AAD("account_mfa", "secret", acct.ID)); err != nil || string(got) != secret {
		t.Errorf("the authenticator secret after the rotation: %v", err)
	}
	if _, err := db.RotateRefreshToken(t.Context(), refresh, app.ID, time.Minute, refreshKeys); err != nil {
		t.Errorf("a refresh token made before the rotation: %v", err)
	}
	if fresh, err := auth.LoadKeys(t.Context()); err != nil || fresh.ActiveKID("ES256") != keys.ActiveKID("ES256") {
		t.Errorf("loading the keys again: %v", err)
	}
}

// After an emergency rotation every replica signs with the new key within a minute, and tokens signed
// with the revoked key no longer verify. Only the rotated algorithm's key changes.
//
// Covers: P3
func TestKeysFollowARotation(t *testing.T) {
	testutil.RequireTestDB(t)
	testutil.Reset(t)
	testutil.DeleteSigningKeys()
	previous := auth.CurrentKeyring()
	// Leave nothing encrypted under this test's keys: the next test process checks its keyring against
	// the database before it starts.
	t.Cleanup(func() {
		auth.SetKeyring(previous)
		testutil.DeleteSigningKeys()
		testutil.Reset(t)
	})
	auth.SetKeyring(ring(t, spec("k1")))
	keys, err := auth.LoadKeys(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old, rsaKID := keys.ActiveKID("ES256"), keys.ActiveKID("RS256")
	before, _ := keys.Sign("ES256", jwt.MapClaims{"sub": "x"}, "")
	rsaToken, _ := keys.Sign("RS256", jwt.MapClaims{"sub": "x"}, "")
	k, err := auth.NewSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.EmergencyRotate(t.Context(), k); err != nil {
		t.Fatal(err)
	}
	if keys.ActiveKID("ES256") != old {
		t.Fatal("the keys changed before a reload")
	}
	auth.MaintainKeys(t.Context(), keys, auth.DefaultSchedule, "")
	if keys.ActiveKID("ES256") != k.KID {
		t.Fatalf("active = %s after the reload, want %s", keys.ActiveKID("ES256"), k.KID)
	}
	if _, err := jwt.Parse(before, keys.Keyfunc); err == nil {
		t.Error("a token signed with the revoked key still verifies")
	}
	if _, err := jwt.Parse(rsaToken, keys.Keyfunc); err != nil || keys.ActiveKID("RS256") != rsaKID {
		t.Errorf("the RS256 key was touched by an ES256 rotation: %v", err)
	}
	if !strings.Contains(string(keys.JWKS()), k.KID) || strings.Contains(string(keys.JWKS()), old) {
		t.Errorf("JWKS = %s", keys.JWKS())
	}
}
