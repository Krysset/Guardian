package e2e

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"strings"
	"testing"

	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// pngImage is a w x h PNG, opaque or with a transparent corner.
func pngImage(t *testing.T, w, h int, transparent bool) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.NRGBA{200, 80, 40, 255})
		}
	}
	if transparent {
		img.Set(0, 0, color.NRGBA{})
	}
	var b bytes.Buffer
	png.Encode(&b, img)
	return b.Bytes()
}

// upload sends a file as the body of a PUT.
func (b *browser) upload(p string, body []byte, contentType string) *http.Response {
	req, _ := http.NewRequest("PUT", b.abs(p), bytes.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	return b.do(req)
}

// Pictures are uploaded to Guardian and served from it: re-encoded and scaled down, at a random address
// that changes with every upload, with headers that keep the file an image; apps get the picture claim at
// that address. Addresses on other hosts are no longer accepted, and what is not an image is refused.
//
// Covers: U7, A4, A7
func TestE2EProfilePicturesAreHostedByGuardian(t *testing.T) {
	testutil.Reset(t)
	alice := testutil.CreateAccount(t, "alice")
	testutil.AdminAccount(t, "root")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{FirstParty: true})
	b := newBrowser(t)
	b.mustLogin("alice")

	resp := b.upload("/api/v1/me/picture", pngImage(t, 1200, 800, false), "image/png")
	wantStatus(t, resp, http.StatusOK)
	first := str(decodeMap(t, resp)["url"])
	if !strings.HasPrefix(first, "/media/") || len(first) != len("/media/")+32 {
		t.Fatalf("picture address %q", first)
	}
	if me := b.call("GET", "/api/v1/me", nil, http.StatusOK); me["picture_url"] != first {
		t.Errorf("/me does not show the new picture: %v", me["picture_url"])
	}
	img := newBrowser(t).get(first) // anyone with the address
	wantStatus(t, img, http.StatusOK)
	h := img.Header
	if h.Get("Content-Type") != "image/jpeg" || h.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(h.Get("Content-Security-Policy"), "sandbox") || !strings.Contains(h.Get("Cache-Control"), "immutable") {
		t.Errorf("image headers: %v", h)
	}
	cfg, _, err := image.DecodeConfig(img.Body)
	img.Body.Close()
	if err != nil || cfg.Width != 512 || cfg.Height != 341 {
		t.Errorf("served %dx%d (%v), want 512x341", cfg.Width, cfg.Height, err)
	}

	// Apps get it as the picture claim, on Guardian.
	tok := b.signIn(app, secret, "alice", "openid profile")
	if pic := idClaims(t, tok.ID)["picture"]; pic != "http://guardian.test"+first {
		t.Errorf("picture claim = %v", pic)
	}

	// A new upload gets a new address; the old one is gone.
	resp = b.upload("/api/v1/me/picture", pngImage(t, 40, 40, true), "image/png")
	wantStatus(t, resp, http.StatusOK)
	second := str(decodeMap(t, resp)["url"])
	if second == first {
		t.Error("a new upload kept the address")
	}
	if r := newBrowser(t).get(first); r.StatusCode != http.StatusNotFound {
		t.Errorf("the replaced picture is still served: %d", r.StatusCode)
	}
	if r := newBrowser(t).get(second); r.Header.Get("Content-Type") != "image/png" {
		t.Errorf("a picture with transparency is served as %q", r.Header.Get("Content-Type"))
	}

	// Refused: not an image, and an address on another host.
	resp = b.upload("/api/v1/me/picture", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "image/svg+xml")
	wantStatus(t, resp, http.StatusUnsupportedMediaType)
	drain(resp)
	b.call("PATCH", "/api/v1/me", map[string]any{"picture_url": "https://tracker.example/p.png"}, http.StatusBadRequest)

	// An administrator can replace or remove it, as with the rest of the profile.
	admin := newBrowser(t)
	admin.mustLogin("root")
	resp = admin.upload("/api/v1/accounts/"+alice.ID+"/picture", pngImage(t, 64, 64, false), "image/png")
	wantStatus(t, resp, http.StatusOK)
	drain(resp)
	admin.call("DELETE", "/api/v1/accounts/"+alice.ID+"/picture", nil, http.StatusNoContent)
	if n := testutil.Count(t, `SELECT count(*) FROM media`); n != 0 {
		t.Errorf("%d images left after removing the only picture", n)
	}

	// Erasing the account erases its picture.
	resp = b.upload("/api/v1/me/picture", pngImage(t, 64, 64, false), "image/png")
	wantStatus(t, resp, http.StatusOK)
	drain(resp)
	testutil.Exec(t, `UPDATE account SET deleted_at = now(), erase_after = now() + interval '30 days' WHERE id = $1`, alice.ID)
	if err := db.EraseAccount(t.Context(), alice.ID); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM media`); n != 0 {
		t.Error("an erased account's picture was kept")
	}
	if n := testutil.Count(t, `SELECT count(*) FROM audit_log WHERE event_type IN ('account.picture_changed', 'account.picture_removed')`); n < 4 {
		t.Errorf("%d picture changes audited", n)
	}
}

// App logos are uploaded by the app's administrators and shown from Guardian: the sign-in pages load images
// only from Guardian itself.
//
// Covers: A17
func TestE2EAppLogosAreHostedByGuardian(t *testing.T) {
	testutil.Reset(t)
	testutil.AdminAccount(t, "root")
	testutil.CreateAccount(t, "alice")
	app, secret := testutil.CreateApp(t, "billing", testutil.AppOptions{AccessRule: "anyone", FirstParty: true})
	admin := newBrowser(t)
	admin.mustLogin("root")
	resp := admin.upload("/api/v1/apps/"+app.ID+"/logo", pngImage(t, 300, 300, true), "image/png")
	wantStatus(t, resp, http.StatusOK)
	logo := str(decodeMap(t, resp)["url"])
	if got := admin.call("GET", "/api/v1/apps/"+app.ID, nil, http.StatusOK)["logo_url"]; got != logo {
		t.Errorf("the app shows logo %v, want %s", got, logo)
	}
	admin.call("PATCH", "/api/v1/apps/"+app.ID, map[string]any{"logo_url": "https://tracker.example/l.png"}, http.StatusBadRequest)
	admin.call("PATCH", "/api/v1/apps/"+app.ID, map[string]any{"homepage_url": "https://billing.test/"}, http.StatusOK) // Home lists apps with one

	// Home lists the app with its logo; the page allows images from Guardian only.
	b := newBrowser(t)
	b.mustLogin("alice")
	b.signIn(app, secret, "alice", "openid") // uses the app, so Home lists it
	home := b.get("/")
	body := readBody(t, home)
	if !strings.Contains(body, `<img src="`+logo+`"`) {
		t.Error("Home does not show the uploaded logo")
	}
	if csp := home.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "img-src 'self' data:;") {
		t.Errorf("sign-in page CSP: %s", csp)
	}

	// Deleting the app deletes its logo.
	if err := db.RemoveApp(t.Context(), app.ID); err != nil {
		t.Fatal(err)
	}
	if n := testutil.Count(t, `SELECT count(*) FROM media`); n != 0 {
		t.Error("a deleted app's logo was kept")
	}
}

// Uploads are limited per account: 20 an hour, whoever's picture or logo they are, so nobody can keep
// Guardian busy decoding images. A file that would open into a huge image is refused before it is decoded.
//
// Covers: U7, A17
func TestE2EUploadsAreLimited(t *testing.T) {
	testutil.Reset(t)
	testutil.CreateAccount(t, "alice")
	b := newBrowser(t)
	b.mustLogin("alice")

	deep := image.NewNRGBA64(image.Rect(0, 0, 6300, 6300)) // 40 MP, 16-bit: a few hundred KB as a file
	var bomb bytes.Buffer
	png.Encode(&bomb, deep)
	resp := b.upload("/api/v1/me/picture", bomb.Bytes(), "image/png")
	wantStatus(t, resp, http.StatusRequestEntityTooLarge)
	drain(resp)

	small := pngImage(t, 16, 16, false)
	for i := 2; i <= 20; i++ { // the refused one counted too
		resp := b.upload("/api/v1/me/picture", small, "image/png")
		wantStatus(t, resp, http.StatusOK)
		drain(resp)
	}
	resp = b.upload("/api/v1/me/picture", small, "image/png")
	wantStatus(t, resp, http.StatusTooManyRequests)
	if body := decodeMap(t, resp); body["error"] != "rate_limited" {
		t.Errorf("the 21st upload: %v", body)
	}
}
