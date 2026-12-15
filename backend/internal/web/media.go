package web

import (
	"database/sql"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"guardian/internal/fault"
	db "guardian/internal/store"
)

// serveMedia serves an uploaded picture or logo (/media/<id>) to anyone with its address: apps show the
// picture claim, browsers the sign-in pages and the management UI. An id never changes content (a new
// upload gets a new id), so it is cached for a year. The image is only ever shown as an image: its type is
// fixed, never sniffed, and opened on its own it runs nothing.
func serveMedia(w http.ResponseWriter, r *http.Request) {
	img, err := db.GetImage(r.Context(), chi.URLParam(r, "id"))
	if errors.Is(err, sql.ErrNoRows) {
		Fail(w, r, fault.PageNotFound)
		return
	}
	if err != nil {
		serverError(w, r, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", img.ContentType)
	h.Set("Content-Length", strconv.Itoa(len(img.Body)))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Cross-Origin-Resource-Policy", "cross-origin") // apps on other origins show the picture claim
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(img.Body)
	}
}
