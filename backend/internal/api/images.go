package api

import (
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	"guardian/internal/httpx"
	"guardian/internal/media"
	db "guardian/internal/store"
)

// Profile pictures and app logos are uploaded to Guardian (U7, A9): the request body is the image file
// itself (PNG, JPEG or GIF, up to 5 MB and about 16 megapixels), which is scaled down and re-encoded before
// it is stored; the file itself is not kept. The answer is the new address ({"url": "/media/..."}). There is
// no way to give an address on another host instead.

// uploadsPerHour is how many images one account may upload in an hour, whoever's they are: enough to try a
// few pictures, not enough to keep Guardian busy decoding them.
const uploadsPerHour = 20

// putImage stores the uploaded image for owner ("account" or "app") ownerID and answers its address.
func putImage(w http.ResponseWriter, r *http.Request, owner, ownerID string) (path string, ok bool) {
	n, err := db.RateLimitHit(r.Context(), "image-upload:account:"+httpx.AccountID(r), time.Hour)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err))
		return "", false
	}
	if n > uploadsPerHour {
		httpx.CountRefused(r.Context(), "image_upload")
		httpx.Fail(w, r, fault.TooManyUploads)
		return "", false
	}
	upload, err := media.ReadUpload(http.MaxBytesReader(w, r.Body, media.MaxUpload+1))
	if err == nil {
		var ct string
		var body []byte
		if ct, body, err = media.Prepare(r.Context(), upload); err == nil {
			path, err = db.SetImage(r.Context(), owner, ownerID, ct, body)
		}
	}
	switch {
	case errors.Is(err, media.ErrBusy):
		httpx.CountRefused(r.Context(), "image_busy")
		httpx.Fail(w, r, fault.ImageBusy)
	case errors.Is(err, media.ErrUnsupported):
		httpx.Fail(w, r, fault.ImageUnsupported)
	case errors.Is(err, media.ErrTooLarge):
		httpx.Fail(w, r, fault.ImageTooLarge)
	case errors.Is(err, sql.ErrNoRows):
		httpx.Fail(w, r, fault.NotFound)
	case err != nil:
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to store the image"))
	default:
		httpx.JSON(w, http.StatusOK, map[string]string{"url": path})
		return path, true
	}
	return "", false
}

// removeImage removes owner's image; 204 either way.
func removeImage(w http.ResponseWriter, r *http.Request, owner, ownerID string) (removed, ok bool) {
	removed, err := db.RemoveImage(r.Context(), owner, ownerID)
	if err != nil {
		httpx.Fail(w, r, fault.Internal.From(err).With("failed to remove the image"))
		return false, false
	}
	httpx.NoContent(w)
	return removed, true
}

func putMyPicture(w http.ResponseWriter, r *http.Request) {
	id := httpx.AccountID(r)
	if _, ok := putImage(w, r, "account", id); ok {
		db.Audit(r.Context(), "account.picture_changed", id, "", httpx.ClientIP(r), nil)
	}
}

func removeMyPicture(w http.ResponseWriter, r *http.Request) {
	id := httpx.AccountID(r)
	if removed, ok := removeImage(w, r, "account", id); ok && removed {
		db.Audit(r.Context(), "account.picture_removed", id, "", httpx.ClientIP(r), nil)
	}
}

// An administrator can replace or remove anyone's picture, as with the rest of the profile (AD2).
func putAccountPicture(w http.ResponseWriter, r *http.Request) {
	target := chi.URLParam(r, "account")
	if _, ok := putImage(w, r, "account", target); ok {
		db.Audit(r.Context(), "account.picture_changed", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": target})
	}
}

func removeAccountPicture(w http.ResponseWriter, r *http.Request) {
	target := chi.URLParam(r, "account")
	if removed, ok := removeImage(w, r, "account", target); ok && removed {
		db.Audit(r.Context(), "account.picture_removed", httpx.AccountID(r), "", httpx.ClientIP(r), map[string]any{"target": target})
	}
}

// An app's logo is set by administrators and the app's admins, like its other settings.
func putAppLogo(w http.ResponseWriter, r *http.Request) {
	app, via, ok := appAccess(w, r)
	if !ok {
		return
	}
	if _, ok := putImage(w, r, "app", app.ID); ok {
		db.Audit(r.Context(), "app.logo_changed", httpx.AccountID(r), app.ID, httpx.ClientIP(r), map[string]any{"via": via})
	}
}

func removeAppLogo(w http.ResponseWriter, r *http.Request) {
	app, via, ok := appAccess(w, r)
	if !ok {
		return
	}
	if removed, ok := removeImage(w, r, "app", app.ID); ok && removed {
		db.Audit(r.Context(), "app.logo_removed", httpx.AccountID(r), app.ID, httpx.ClientIP(r), map[string]any{"via": via})
	}
}
