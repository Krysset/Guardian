package s3

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The signature matches AWS's own worked example (S3 API reference, "Signature Calculations for the
// Authorization Header": GET Object), and signatures made by minio-go's signer for the requests Guardian
// sends: an upload with Content-MD5 and a storage class, a listing with a continuation token, and a key with
// spaces, '$' and non-ASCII letters.
func TestSignatureVersion4(t *testing.T) {
	at := func(s string) time.Time {
		tm, _ := time.Parse(timeFormat, s)
		return tm
	}
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	sign(req, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", emptyHash, at("20130524T000000Z"))
	if got := req.Header.Get("Authorization"); got != "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "+
		"SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41" {
		t.Errorf("AWS's example: %s", got)
	}

	for _, c := range []struct {
		method, rawurl, hash, signature string
		header                          map[string]string
	}{
		{"PUT", "https://garage.example:3900/backups/guardian/guardian-20261205T020000Z.gbk",
			"5f70bf18a086007016e948b04aed3b82103a36bea41755b6cddfaf10ace3c6ef",
			"SignedHeaders=content-md5;content-type;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=1792cb607454606369b86a64a11a28c4fd6169487eeb8d595d9068b3a678d62d",
			map[string]string{"Content-Md5": "1B2M2Y8AsgTpgAmY7PhCfg==", "Content-Type": "application/octet-stream", "X-Amz-Storage-Class": "DEEP_ARCHIVE"}},
		{"GET", "https://bucket.s3.eu-north-1.amazonaws.com/?continuation-token=1%2FabC%2Bx%3D%3D&list-type=2&prefix=guardian%2Fguardian-", emptyHash,
			"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=b31080402585f15de219f963602c8ae3dc2342a66ddf827b667e32880c0f3568", nil},
		{"HEAD", "https://b.example.com/a%20b/c%24d/%C3%A5%C3%A4%C3%B6~x.gbk", emptyHash,
			"SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=212f96974bbfac1ae8c8097461857e27bce3914a258aecc9e2d2f641df1395e2", nil},
	} {
		u, _ := url.Parse(c.rawurl)
		req, _ := http.NewRequest(c.method, c.rawurl, nil)
		req.URL = u
		for k, v := range c.header {
			req.Header.Set(k, v)
		}
		req.Header.Set("User-Agent", "not signed")
		sign(req, "AKID", "SECRET/abc+def", "eu-north-1", c.hash, at("20261205T161844Z"))
		if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, c.signature) {
			t.Errorf("%s %s:\n got  %s\n want %s", c.method, c.rawurl, got, c.signature)
		}
	}
}
