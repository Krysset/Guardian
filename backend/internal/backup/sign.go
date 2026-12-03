package backup

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	"guardian/internal/auth"
)

// Backups are signed with the encryption keyring, so a file that someone made with only the age public
// key (which may sit next to the backups) does not restore.
//
// The manifest names the keyring key (signed_with), and the last line of the plaintext rows is
// {"t":"$signature","r":{"hmac":"<hex>"}}: an HMAC-SHA-384, keyed from that keyring key, over the manifest's
// lasting fields and every row line before it. It lives inside the rows rather than in the trailer so that
// decrypting a backup (`guardian backup decrypt`, which does not need the keyring) keeps it. A restore needs
// the keyring anyway, for the secrets in the rows, so this adds no key to look after; whoever holds the
// keyring could sign a backup, but could also read and change everything Guardian stores.

const (
	signatureTable = "$signature"
	macPurpose     = "backup signature"
)

// ErrUnsigned means a backup has no valid signature from this installation's keyring.
var ErrUnsigned = errors.New("the backup is not signed by this installation's keyring")

type signature struct {
	HMAC string `json:"hmac"`
}

// signedManifest is what of the manifest the signature covers: everything but how the payload is
// encrypted, which decrypting a backup changes.
type signedManifest struct {
	Format           int          `json:"format"`
	SchemaRevision   string       `json:"schema_revision"`
	CreatedAt        time.Time    `json:"created_at"`
	Issuer           string       `json:"issuer"`
	KeyringKeys      []string     `json:"keyring_keys"`
	SignedWith       string       `json:"signed_with"`
	AuditLogIncluded bool         `json:"audit_log_included"`
	Tables           []TableCount `json:"tables"`
}

// newMAC starts the signature of a backup with manifest m, keyed from the keyring key it names.
func newMAC(ring *auth.Keyring, m Manifest) (hash.Hash, error) {
	key, ok := ring.DeriveKey(m.SignedWith, macPurpose)
	if !ok {
		return nil, fmt.Errorf("%w: it is signed with keyring key %q, which this keyring lacks", ErrUnsigned, m.SignedWith)
	}
	mac := hmac.New(sha512.New384, key)
	b, err := json.Marshal(signedManifest{FormatVersion, m.SchemaRevision, m.CreatedAt, m.Issuer, m.KeyringKeys,
		m.SignedWith, m.AuditLogIncluded, m.Tables})
	if err != nil {
		return nil, err
	}
	mac.Write(append(b, '\n'))
	return mac, nil
}

// signatureLine is the last line of the rows, for the MAC so far.
func signatureLine(mac hash.Hash) []byte {
	b, _ := json.Marshal(struct {
		T string    `json:"t"`
		R signature `json:"r"`
	}{signatureTable, signature{hex.EncodeToString(mac.Sum(nil))}})
	return append(b, '\n')
}

// rowReader reads the plaintext row lines of a backup and checks the signature at their end.
type rowReader struct {
	r      *bufio.Reader
	mac    hash.Hash // nil: the signature is read but not checked (no keyring at hand)
	signed bool
}

// newRowReader reads the rows of a backup with manifest m. With a keyring it checks the signature, and
// refuses a backup without one.
func newRowReader(plain io.Reader, m Manifest, ring *auth.Keyring) (*rowReader, error) {
	rr := &rowReader{r: bufio.NewReaderSize(plain, 64<<10)}
	if ring != nil {
		if m.SignedWith == "" {
			return nil, fmt.Errorf("%w: its manifest names no signing key", ErrUnsigned)
		}
		mac, err := newMAC(ring, m)
		if err != nil {
			return nil, err
		}
		rr.mac = mac
	}
	return rr, nil
}

// next returns the next row, or io.EOF after the signature line, which must be the last.
func (rr *rowReader) next() (line, error) {
	b, err := rr.r.ReadBytes('\n')
	if errors.Is(err, io.EOF) && len(b) == 0 {
		if !rr.signed {
			return line{}, fmt.Errorf("%w: it has no signature line", ErrUnsigned)
		}
		return line{}, io.EOF
	}
	if err != nil {
		return line{}, fmt.Errorf("%w: %v", ErrDamaged, err)
	}
	if rr.signed {
		return line{}, fmt.Errorf("%w: rows after the signature", ErrDamaged)
	}
	var l line
	if err := json.Unmarshal(b, &l); err != nil {
		return line{}, fmt.Errorf("%w: unreadable row: %v", ErrDamaged, err)
	}
	if l.Table != signatureTable {
		if rr.mac != nil {
			rr.mac.Write(b)
		}
		return l, nil
	}
	var s signature
	if err := json.Unmarshal(l.Row, &s); err != nil {
		return line{}, fmt.Errorf("%w: unreadable signature", ErrDamaged)
	}
	if rr.mac != nil {
		got, err := hex.DecodeString(s.HMAC)
		if err != nil || !hmac.Equal(got, rr.mac.Sum(nil)) {
			return line{}, fmt.Errorf("%w: the signature does not match (made with another keyring, or changed since)", ErrUnsigned)
		}
	}
	rr.signed = true
	return rr.next()
}
