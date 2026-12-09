// Package s3 is a small client for S3-compatible object stores (AWS S3 and its storage classes, Garage,
// MinIO, Backblaze B2, Cloudflare R2, Hetzner), for the backups that go off the cluster. It does what a
// backup needs: upload, check, list, download and delete objects under one prefix of one bucket, signed with
// AWS Signature Version 4. Uploads are single requests (up to 5 GB), hashed before they are sent, with
// Content-MD5 so the store rejects anything that arrives damaged.
package s3

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"guardian/internal/tlspolicy"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Config is one store. Name labels it in the audit log and the metrics (BACKUP_S3_NAME; the bucket if unset). Endpoint is the service URL (https://s3.eu-north-1.amazonaws.com,
// https://garage.example:3900); Prefix is put before every name ("guardian/" keeps the backups apart).
type Config struct {
	Name                             string
	Endpoint, Region, Bucket, Prefix string
	AccessKeyID, SecretAccessKey     string
	// PathStyle addresses the bucket as endpoint/bucket/key (Garage, MinIO, most self-hosted stores)
	// instead of bucket.endpoint/key (AWS's default).
	PathStyle bool
	// StorageClass for uploads, such as STANDARD_IA, GLACIER_IR or DEEP_ARCHIVE on AWS; empty for the
	// store's default.
	StorageClass string
	// CAFile, if set, holds the certificate authorities (PEM) trusted for this store instead of the system's:
	// a store with a private CA. Only the store's connections use it, not the database's.
	CAFile string
}

// ConfigFromEnv reads a store from BACKUP_S3_NAME, BACKUP_S3_ENDPOINT, _REGION, _BUCKET, _PREFIX, _PATH_STYLE,
// _STORAGE_CLASS, _CA_FILE, _ACCESS_KEY_ID and _SECRET_ACCESS_KEY.
func ConfigFromEnv() (Config, error) {
	c := Config{
		Name:     os.Getenv("BACKUP_S3_NAME"),
		Endpoint: os.Getenv("BACKUP_S3_ENDPOINT"), Region: os.Getenv("BACKUP_S3_REGION"),
		Bucket: os.Getenv("BACKUP_S3_BUCKET"), Prefix: os.Getenv("BACKUP_S3_PREFIX"),
		StorageClass: os.Getenv("BACKUP_S3_STORAGE_CLASS"), CAFile: os.Getenv("BACKUP_S3_CA_FILE"),
		AccessKeyID: os.Getenv("BACKUP_S3_ACCESS_KEY_ID"), SecretAccessKey: os.Getenv("BACKUP_S3_SECRET_ACCESS_KEY"),
	}
	if v := os.Getenv("BACKUP_S3_PATH_STYLE"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return c, fmt.Errorf("BACKUP_S3_PATH_STYLE must be true or false, got %q", v)
		}
		c.PathStyle = b
	}
	if c.Region == "" {
		c.Region = "us-east-1"
	}
	var missing []string
	for name, v := range map[string]string{"BACKUP_S3_ENDPOINT": c.Endpoint, "BACKUP_S3_BUCKET": c.Bucket,
		"BACKUP_S3_ACCESS_KEY_ID": c.AccessKeyID, "BACKUP_S3_SECRET_ACCESS_KEY": c.SecretAccessKey} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return c, fmt.Errorf("an S3 store needs %s", strings.Join(missing, ", "))
	}
	return c, nil
}

// Object is a stored object, named without the prefix.
type Object struct {
	Name         string
	Size         int64
	LastModified time.Time
}

// Client talks to one store.
type Client struct {
	cfg      Config
	endpoint *url.URL
	HTTP     *http.Client
	now      func() time.Time
}

// New checks cfg and returns its client.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(strings.TrimSuffix(cfg.Endpoint, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") {
		return nil, fmt.Errorf("the S3 endpoint must be an http:// or https:// URL without a path, got %q", cfg.Endpoint)
	}
	if cfg.Bucket == "" || strings.ContainsAny(cfg.Bucket, "/ ") {
		return nil, fmt.Errorf("invalid S3 bucket %q", cfg.Bucket)
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = tlspolicy.Apply(t.TLSClientConfig)
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading the S3 store's CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("the S3 store's CA file %s holds no PEM certificate", cfg.CAFile)
		}
		t.TLSClientConfig.RootCAs = pool
	}
	return &Client{cfg: cfg, endpoint: u, HTTP: &http.Client{Timeout: 30 * time.Minute, Transport: t}, now: time.Now}, nil
}

// Name is the store's name (Config.Name, or the bucket).
func (c *Client) Name() string {
	if c.cfg.Name != "" {
		return c.cfg.Name
	}
	return c.cfg.Bucket
}

// Insecure reports whether the store is reached without TLS. The backups are encrypted and signed, so it
// cannot read or alter them unnoticed, but it can see their sizes and drop them.
func (c *Client) Insecure() bool { return c.endpoint.Scheme == "http" }

// Describe names the store for messages: bucket and prefix at the endpoint.
func (c *Client) Describe() string {
	return fmt.Sprintf("s3://%s/%s at %s", c.cfg.Bucket, c.cfg.Prefix, c.endpoint.Host)
}

func (c *Client) objectURL(key string) *url.URL {
	u := *c.endpoint
	path := "/" + key
	if c.cfg.PathStyle {
		path = "/" + c.cfg.Bucket + path
	} else {
		u.Host = c.cfg.Bucket + "." + u.Host
	}
	u.Path, u.RawPath = path, uriEncode(path, false)
	return &u
}

func (c *Client) do(ctx context.Context, method string, u *url.URL, body io.ReadSeeker, size int64, payloadHash string, header http.Header) (*http.Response, error) {
	var rc io.ReadCloser
	if body != nil {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		rc = io.NopCloser(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rc)
	if err != nil {
		return nil, err
	}
	req.URL = u
	req.ContentLength = size
	for k, v := range header {
		req.Header[k] = v
	}
	sign(req, c.cfg.AccessKeyID, c.cfg.SecretAccessKey, c.cfg.Region, payloadHash, c.now())
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, c.Describe(), err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, responseError(method, resp)
	}
	return resp, nil
}

// Error is an answer of the store other than success.
type Error struct {
	Method, Code, Message string
	Status                int
}

func (e *Error) Error() string {
	if e.Code == "" {
		return fmt.Sprintf("S3 %s: HTTP %d", e.Method, e.Status)
	}
	return fmt.Sprintf("S3 %s: %s (HTTP %d): %s", e.Method, e.Code, e.Status, e.Message)
}

// ErrNotFound is a missing object.
var ErrNotFound = errors.New("no such object in the S3 store")

func responseError(method string, resp *http.Response) error {
	if resp.StatusCode == http.StatusNotFound && method != "PUT" {
		return ErrNotFound
	}
	var body struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_ = xml.Unmarshal(b, &body)
	return &Error{Method: method, Code: body.Code, Message: body.Message, Status: resp.StatusCode}
}

// Put uploads body (size bytes) as name, and then checks that the store holds that many bytes. The store
// checks the content against its SHA-256 (signed) and MD5 (Content-MD5) on arrival.
func (c *Client) Put(ctx context.Context, name string, body io.ReadSeeker, size int64) error {
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		return err
	}
	sh, m := sha256.New(), md5.New()
	n, err := io.Copy(io.MultiWriter(sh, m), body)
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("upload %s: read %d bytes, expected %d", name, n, size)
	}
	h := http.Header{}
	h.Set("Content-Md5", base64.StdEncoding.EncodeToString(m.Sum(nil)))
	h.Set("Content-Type", "application/octet-stream")
	if c.cfg.StorageClass != "" {
		h.Set("X-Amz-Storage-Class", c.cfg.StorageClass)
	}
	resp, err := c.do(ctx, "PUT", c.objectURL(c.cfg.Prefix+name), body, size, hex.EncodeToString(sh.Sum(nil)), h)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	stored, err := c.Head(ctx, name)
	if err != nil {
		return fmt.Errorf("check %s after uploading it: %w", name, err)
	}
	if stored.Size != size {
		return fmt.Errorf("the store holds %d bytes of %s, %d were sent", stored.Size, name, size)
	}
	return nil
}

// Head returns name's size and time.
func (c *Client) Head(ctx context.Context, name string) (Object, error) {
	resp, err := c.do(ctx, "HEAD", c.objectURL(c.cfg.Prefix+name), nil, 0, emptyHash, nil)
	if err != nil {
		return Object{}, err
	}
	resp.Body.Close()
	t, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return Object{Name: name, Size: resp.ContentLength, LastModified: t}, nil
}

// Get opens name for reading. A DEEP_ARCHIVE or GLACIER object must be restored in the store first
// (InvalidObjectState otherwise).
func (c *Client) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	resp, err := c.do(ctx, "GET", c.objectURL(c.cfg.Prefix+name), nil, 0, emptyHash, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Delete removes name. A missing object is not an error (S3 answers 204 either way).
func (c *Client) Delete(ctx context.Context, name string) error {
	resp, err := c.do(ctx, "DELETE", c.objectURL(c.cfg.Prefix+name), nil, 0, emptyHash, nil)
	if errors.Is(err, ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// List returns the objects whose names (after the prefix) start with start, sorted by name.
func (c *Client) List(ctx context.Context, start string) ([]Object, error) {
	var out []Object
	token := ""
	for {
		u := c.objectURL("")
		q := url.Values{"list-type": {"2"}, "prefix": {c.cfg.Prefix + start}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
		resp, err := c.do(ctx, "GET", u, nil, 0, emptyHash, nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Contents []struct {
				Key          string    `xml:"Key"`
				Size         int64     `xml:"Size"`
				LastModified time.Time `xml:"LastModified"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if err := xml.Unmarshal(bytes.TrimSpace(b), &page); err != nil {
			return nil, fmt.Errorf("S3 list: unreadable answer: %w", err)
		}
		for _, o := range page.Contents {
			out = append(out, Object{Name: strings.TrimPrefix(o.Key, c.cfg.Prefix), Size: o.Size, LastModified: o.LastModified})
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			break
		}
		token = page.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
