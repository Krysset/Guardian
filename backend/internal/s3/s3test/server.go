// Package s3test is an in-memory S3 store for tests: it checks every request's signature (s3.VerifySignature,
// whose signer is checked against AWS's own example), Content-MD5 and payload hash, and answers the requests the s3 package sends.
package s3test

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"time"

	"guardian/internal/s3"
)

// Server is the store. Bucket is the only bucket; requests are path-style.
type Server struct {
	*httptest.Server
	Bucket, AccessKey, SecretKey, Region string

	mu      sync.Mutex
	objects map[string]stored
	// Requests counts the requests by method.
	Requests map[string]int
	// PageSize splits listings into pages, to test continuation.
	PageSize int
}

type stored struct {
	body         []byte
	storageClass string
	modified     time.Time
}

// New starts a store.
func New(bucket, accessKey, secretKey, region string) *Server {
	s := &Server{Bucket: bucket, AccessKey: accessKey, SecretKey: secretKey, Region: region,
		objects: map[string]stored{}, Requests: map[string]int{}, PageSize: 1000}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// Keys lists the stored keys, sorted.
func (s *Server) Keys() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var keys []string
	for k := range s.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// StorageClass returns the storage class key was uploaded with.
func (s *Server) StorageClass(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.objects[key].storageClass
}

func fail(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, code)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.Requests[r.Method]++
	s.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != r.Header.Get("X-Amz-Content-Sha256") {
		fail(w, http.StatusBadRequest, "XAmzContentSHA256Mismatch")
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.Contains(auth, "Credential="+s.AccessKey+"/") || !strings.Contains(auth, "/"+s.Region+"/s3/aws4_request") ||
		!s3.VerifySignature(r, s.AccessKey, s.SecretKey, s.Region) {
		fail(w, http.StatusForbidden, "SignatureDoesNotMatch")
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket != s.Bucket {
		fail(w, http.StatusNotFound, "NoSuchBucket")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case r.Method == "PUT":
		m := md5.Sum(body)
		if base64.StdEncoding.EncodeToString(m[:]) != r.Header.Get("Content-Md5") {
			fail(w, http.StatusBadRequest, "BadDigest")
			return
		}
		s.objects[key] = stored{body, r.Header.Get("X-Amz-Storage-Class"), time.Now().UTC()}
	case r.Method == "GET" && key == "" && r.URL.Query().Get("list-type") == "2":
		s.list(w, r)
	case r.Method == "GET" || r.Method == "HEAD":
		o, ok := s.objects[key]
		if !ok {
			fail(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(o.body)))
		w.Header().Set("Last-Modified", o.modified.Format(http.TimeFormat))
		if r.Method == "GET" {
			w.Write(o.body)
		}
	case r.Method == "DELETE":
		delete(s.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		fail(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (s *Server) list(w http.ResponseWriter, r *http.Request) {
	prefix, after := r.URL.Query().Get("prefix"), r.URL.Query().Get("continuation-token")
	var keys []string
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) && k > after {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	type content struct {
		Key          string
		Size         int
		LastModified string
	}
	var res struct {
		XMLName               xml.Name `xml:"ListBucketResult"`
		Contents              []content
		IsTruncated           bool
		NextContinuationToken string `xml:",omitempty"`
	}
	for i, k := range keys {
		if i == s.PageSize {
			res.IsTruncated, res.NextContinuationToken = true, keys[i-1]
			break
		}
		o := s.objects[k]
		res.Contents = append(res.Contents, content{k, len(o.body), o.modified.Format(time.RFC3339)})
	}
	b, _ := xml.Marshal(res)
	w.Header().Set("Content-Type", "application/xml")
	w.Write(b)
}
