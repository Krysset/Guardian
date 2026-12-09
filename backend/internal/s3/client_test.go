package s3_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"guardian/internal/s3"
	"guardian/internal/s3/s3test"
)

func store(t *testing.T) (*s3test.Server, *s3.Client) {
	t.Helper()
	srv := s3test.New("backups", "AKID", "secret/key+1", "garage")
	t.Cleanup(srv.Close)
	c, err := s3.New(s3.Config{Endpoint: srv.URL, Region: "garage", Bucket: "backups", Prefix: "guardian/",
		AccessKeyID: "AKID", SecretAccessKey: "secret/key+1", PathStyle: true, StorageClass: "GLACIER_IR"})
	if err != nil {
		t.Fatal(err)
	}
	return srv, c
}

// Upload, check, list (across pages), download and delete against a store that checks every signature,
// payload hash and Content-MD5. Names are kept under the prefix, and uploads carry the storage class.
func TestClientRoundTrip(t *testing.T) {
	srv, c := store(t)
	ctx := context.Background()
	for i := range 5 {
		body := bytes.Repeat([]byte{byte(i)}, 1000+i)
		if err := c.Put(ctx, fmt.Sprintf("guardian-2026120%dT020000Z.gbk", i), bytes.NewReader(body), int64(len(body))); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Put(ctx, "deletions å b.log", strings.NewReader("x"), 1); err != nil {
		t.Fatalf("a name with a space and a non-ASCII letter: %v", err)
	}
	if keys := srv.Keys(); len(keys) != 6 || !strings.HasPrefix(keys[0], "guardian/") {
		t.Errorf("stored keys: %v", keys)
	}
	if sc := srv.StorageClass("guardian/guardian-20261200T020000Z.gbk"); sc != "GLACIER_IR" {
		t.Errorf("storage class: %q", sc)
	}
	srv.PageSize = 2
	objs, err := c.List(ctx, "guardian-")
	if err != nil || len(objs) != 5 || objs[0].Name != "guardian-20261200T020000Z.gbk" || objs[4].Size != 1004 {
		t.Fatalf("list across pages: %v %v", objs, err)
	}
	r, err := c.Get(ctx, objs[3].Name)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if len(b) != 1003 || b[0] != 3 {
		t.Errorf("downloaded %d bytes", len(b))
	}
	if err := c.Delete(ctx, objs[0].Name); err != nil {
		t.Fatal(err)
	}
	if err := c.Delete(ctx, objs[0].Name); err != nil {
		t.Errorf("deleting a missing object: %v", err)
	}
	if _, err := c.Get(ctx, objs[0].Name); !errors.Is(err, s3.ErrNotFound) {
		t.Errorf("a deleted object: %v", err)
	}
}

// Wrong credentials are refused by the store, and the error names its code.
func TestClientWrongSecret(t *testing.T) {
	srv, _ := store(t)
	c, _ := s3.New(s3.Config{Endpoint: srv.URL, Region: "garage", Bucket: "backups", AccessKeyID: "AKID",
		SecretAccessKey: "wrong", PathStyle: true})
	err := c.Put(context.Background(), "x", strings.NewReader("x"), 1)
	var e *s3.Error
	if !errors.As(err, &e) || e.Code != "SignatureDoesNotMatch" || e.Status != 403 {
		t.Errorf("wrong secret: %v", err)
	}
}

func TestConfigFromEnv(t *testing.T) {
	t.Setenv("BACKUP_S3_ENDPOINT", "https://s3.eu-north-1.amazonaws.com")
	t.Setenv("BACKUP_S3_BUCKET", "b")
	if _, err := s3.ConfigFromEnv(); err == nil || !strings.Contains(err.Error(), "BACKUP_S3_ACCESS_KEY_ID, BACKUP_S3_SECRET_ACCESS_KEY") {
		t.Errorf("missing credentials: %v", err)
	}
	t.Setenv("BACKUP_S3_ACCESS_KEY_ID", "a")
	t.Setenv("BACKUP_S3_SECRET_ACCESS_KEY", "s")
	t.Setenv("BACKUP_S3_PATH_STYLE", "yes please")
	if _, err := s3.ConfigFromEnv(); err == nil {
		t.Error("a bad BACKUP_S3_PATH_STYLE")
	}
	t.Setenv("BACKUP_S3_PATH_STYLE", "true")
	cfg, err := s3.ConfigFromEnv()
	if err != nil || !cfg.PathStyle || cfg.Region != "us-east-1" {
		t.Errorf("%+v %v", cfg, err)
	}
	for _, bad := range []string{"s3.amazonaws.com", "ftp://x", "https://x/path"} {
		if _, err := s3.New(s3.Config{Endpoint: bad, Bucket: "b"}); err == nil {
			t.Errorf("endpoint %q accepted", bad)
		}
	}
}

// A store with a private CA is trusted through BACKUP_S3_CA_FILE, for its own connections only; without it
// the system's roots decide (and refuse the private CA).
func TestStoreWithAPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "3")
		w.Header().Set("Last-Modified", time.Now().UTC().Format(http.TimeFormat))
	}))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := s3.Config{Endpoint: srv.URL, Bucket: "b", Region: "us-east-1", AccessKeyID: "k", SecretAccessKey: "s", PathStyle: true}
	plain, err := s3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.Head(context.Background(), "x"); err == nil {
		t.Error("a private CA must not be trusted without BACKUP_S3_CA_FILE")
	}
	cfg.CAFile = ca
	trusting, err := s3.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := trusting.Head(context.Background(), "x"); err != nil {
		t.Errorf("with the CA file: %v", err)
	}
	cfg.CAFile = filepath.Join(t.TempDir(), "missing.crt")
	if _, err := s3.New(cfg); err == nil {
		t.Error("a missing CA file must be an error")
	}
}
