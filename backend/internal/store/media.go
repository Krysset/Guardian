package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

// Media are profile pictures and app logos uploaded to Guardian (the media table).

// mediaPath is the address an image is served at, relative to the issuer; "" for none.
func mediaPath(id string) string {
	if id == "" {
		return ""
	}
	return "/media/" + id
}

// newMediaID is a random, unguessable id (32 characters, URL-safe).
func newMediaID() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// mediaOwners are the rows an image belongs to: the table, and its column naming the image.
var mediaOwners = map[string]string{"account": "picture_id", "app": "logo_id"}

// SetImage stores a prepared image as the account's picture (owner "account") or the app's logo ("app"),
// replacing and deleting the one before, in one transaction. It returns the new image's path. A missing or
// deleted owner is sql.ErrNoRows.
func SetImage(ctx context.Context, owner, ownerID, contentType string, body []byte) (string, error) {
	column, ok := mediaOwners[owner]
	if !ok || !IsUUID(ownerID) {
		return "", sql.ErrNoRows
	}
	id, err := newMediaID()
	if err != nil {
		return "", err
	}
	tx, err := pool(ctx).Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO media (id, content_type, body) VALUES ($1, $2, $3)`, id, contentType, body); err != nil {
		return "", err
	}
	var old sql.NullString
	if err := tx.QueryRow(`SELECT `+column+` FROM `+owner+` WHERE id = $1`+liveOwner(owner)+` FOR UPDATE`, ownerID).
		Scan(&old); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE `+owner+` SET `+column+` = $2 WHERE id = $1`, ownerID, id); err != nil {
		return "", err
	}
	if old.Valid {
		if _, err := tx.Exec(`DELETE FROM media WHERE id = $1`, old.String); err != nil {
			return "", err
		}
	}
	return mediaPath(id), tx.Commit()
}

// RemoveImage removes the account's picture or the app's logo. It reports whether there was one.
func RemoveImage(ctx context.Context, owner, ownerID string) (bool, error) {
	column, ok := mediaOwners[owner]
	if !ok || !IsUUID(ownerID) {
		return false, sql.ErrNoRows
	}
	var id sql.NullString
	err := pool(ctx).QueryRow(`WITH old AS (SELECT `+column+` AS id FROM `+owner+` WHERE id = $1`+liveOwner(owner)+`),
		gone AS (DELETE FROM media WHERE id = (SELECT id FROM old) RETURNING id)
		SELECT (SELECT id FROM gone)`, ownerID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return id.Valid, err
}

// liveOwner limits changes to accounts that are not deleted.
func liveOwner(owner string) string {
	if owner == "account" {
		return ` AND deleted_at IS NULL`
	}
	return ""
}

// Image is a stored image, as /media serves it.
type Image struct {
	ContentType string
	Body        []byte
	CreatedAt   time.Time
}

// GetImage returns an image by id; sql.ErrNoRows if there is none.
func GetImage(ctx context.Context, id string) (Image, error) {
	var img Image
	if len(id) != 32 {
		return img, sql.ErrNoRows
	}
	err := pool(ctx).QueryRow(`SELECT content_type, body, created_at FROM media WHERE id = $1`, id).
		Scan(&img.ContentType, &img.Body, &img.CreatedAt)
	return img, err
}

// pruneMedia removes images nothing refers to any more (left by a deleted app, say).
const pruneMedia = `DELETE FROM media m WHERE m.created_at < now() - interval '1 hour'
	AND NOT EXISTS (SELECT 1 FROM account WHERE picture_id = m.id)
	AND NOT EXISTS (SELECT 1 FROM app WHERE logo_id = m.id)`
