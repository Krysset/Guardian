package backup

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
	"time"

	"guardian/internal/auth"
	db "guardian/internal/store"
)

// The deletion log as a file: `guardian deletions export` and every backup with --out-dir or --s3 write
// it, `guardian restore --apply-deletions` reads it, so accounts erased after a backup was taken stay
// erased when it is restored. It holds account ids and times only.
//
// It is signed like a backup (sign.go): a restore erases every account it names, so a log that anyone with
// write access to the backup store could make would let them erase anyone. The last line is an
// HMAC-SHA-384, keyed from the keyring key the first line names, over every line before it.
//
//	GUARDIAN-DELETIONS 2 <keyring key id> <time written, RFC 3339>
//	{"account_id":"...","erased_at":"..."}
//	...
//	{"hmac":"<hex>"}

const (
	deletionsMagic   = "GUARDIAN-DELETIONS 2"
	deletionsPurpose = "deletion log signature"
)

// deletionsMAC starts the signature of a deletion log signed with keyring key id; false if the keyring
// lacks it.
func deletionsMAC(ring *auth.Keyring, id string) (hash.Hash, bool) {
	key, ok := ring.DeriveKey(id, deletionsPurpose)
	if !ok {
		return nil, false
	}
	return hmac.New(sha512.New384, key), true
}

// DeletionLog is a deletion log read back: its entries, and when it was written (signed with them, so a
// store writer cannot pass an old log off as the newest).
type DeletionLog struct {
	Entries   []db.Deletion
	WrittenAt time.Time
}

// WriteDeletions writes the deletion log, signed with the keyring's primary key.
func WriteDeletions(w io.Writer, ring *auth.Keyring, deletions []db.Deletion) error {
	id := ring.Primary().ID
	mac, _ := deletionsMAC(ring, id)
	bw := bufio.NewWriter(w)
	line := func(b []byte) {
		mac.Write(b)
		mac.Write([]byte("\n"))
		bw.Write(b)
		bw.WriteByte('\n')
	}
	line([]byte(deletionsMagic + " " + id + " " + time.Now().UTC().Format(time.RFC3339)))
	for _, d := range deletions {
		b, err := json.Marshal(d)
		if err != nil {
			return err
		}
		line(b)
	}
	sig, _ := json.Marshal(deletionsSignature{HMAC: hex.EncodeToString(mac.Sum(nil))})
	bw.Write(append(sig, '\n'))
	return bw.Flush()
}

type deletionsSignature struct {
	HMAC string `json:"hmac"`
}

// deletionsReader checks a deletion log line by line. A nil keyring takes the log unsigned (restore
// --allow-unsigned, which the restore's audit entry records), but its form must still be right.
type deletionsReader struct {
	ring    *auth.Keyring
	mac     hash.Hash
	out     []db.Deletion
	written time.Time
	line    int
	done    bool // the signature line was read
}

// header checks the first line.
func (d *deletionsReader) header(text string) error {
	rest, ok := strings.CutPrefix(strings.TrimSpace(text), deletionsMagic+" ")
	id, at, _ := strings.Cut(rest, " ")
	written, err := time.Parse(time.RFC3339, at)
	if !ok || id == "" || err != nil {
		return errors.New("not a Guardian deletion log (the first line is wrong); a log from before the logs were signed cannot be used")
	}
	d.written = written
	d.line = 1
	if d.ring != nil {
		if d.mac, ok = deletionsMAC(d.ring, id); !ok {
			return fmt.Errorf("%w: the deletion log is signed with keyring key %q, which this keyring lacks", ErrUnsigned, id)
		}
		d.mac.Write([]byte(strings.TrimSpace(text) + "\n"))
	}
	return nil
}

// next takes one line after the first; blank lines are skipped.
func (d *deletionsReader) next(text string) error {
	d.line++
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	if d.done {
		return fmt.Errorf("deletion log line %d comes after its signature", d.line)
	}
	var sig deletionsSignature
	if json.Unmarshal([]byte(text), &sig) == nil && sig.HMAC != "" {
		d.done = true
		if d.mac == nil {
			return nil
		}
		want, err := hex.DecodeString(sig.HMAC)
		if err != nil || !hmac.Equal(want, d.mac.Sum(nil)) {
			return fmt.Errorf("%w: the deletion log's signature does not match its entries", ErrUnsigned)
		}
		return nil
	}
	var entry db.Deletion
	if err := json.Unmarshal([]byte(text), &entry); err != nil || !db.IsUUID(entry.AccountID) {
		return fmt.Errorf("deletion log line %d is not an entry", d.line)
	}
	if d.mac != nil {
		d.mac.Write([]byte(text + "\n"))
	}
	d.out = append(d.out, entry)
	return nil
}

func (d *deletionsReader) finish() (DeletionLog, error) {
	if !d.done {
		return DeletionLog{}, fmt.Errorf("%w: the deletion log has no signature line (it may be cut short)", ErrUnsigned)
	}
	return DeletionLog{Entries: d.out, WrittenAt: d.written}, nil
}

// ReadDeletions reads a deletion log file and checks its signature with ring (nil: --allow-unsigned).
func ReadDeletions(r io.Reader, ring *auth.Keyring) (DeletionLog, error) {
	d := &deletionsReader{ring: ring}
	sc := bufio.NewScanner(r)
	if !sc.Scan() {
		return DeletionLog{}, errors.New("the deletion log is empty")
	}
	if err := d.header(sc.Text()); err != nil {
		return DeletionLog{}, err
	}
	for sc.Scan() {
		if err := d.next(sc.Text()); err != nil {
			return DeletionLog{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return DeletionLog{}, err
	}
	return d.finish()
}

// SplitDeletions reads a deletion log from the start of r, checks it like ReadDeletions, and returns it
// with the rest of r: the backup that follows it. It lets one stream carry both (`cat deletions.log
// plain.gbk | kubectl exec -i ... guardian restore --apply-deletions - -`), since the server's image has no
// way to copy a file in. The log ends at its signature line.
func SplitDeletions(r io.Reader, ring *auth.Keyring) (DeletionLog, io.Reader, error) {
	d := &deletionsReader{ring: ring}
	br := bufio.NewReader(r)
	first, err := br.ReadString('\n')
	if err != nil && err != io.EOF {
		return DeletionLog{}, nil, err
	}
	if herr := d.header(first); herr != nil {
		return DeletionLog{}, nil, fmt.Errorf("stdin does not start with a Guardian deletion log (with --apply-deletions -, send the log, then the backup): %w", herr)
	}
	for !d.done {
		text, err := br.ReadString('\n')
		if perr := d.next(text); perr != nil {
			return DeletionLog{}, nil, perr
		}
		if err == io.EOF {
			if !d.done {
				return DeletionLog{}, nil, fmt.Errorf("%w: the deletion log has no signature line (it may be cut short)", ErrUnsigned)
			}
			break
		}
		if err != nil {
			return DeletionLog{}, nil, err
		}
	}
	out, err := d.finish()
	if err != nil {
		return DeletionLog{}, nil, err
	}
	if _, perr := br.Peek(1); perr != nil {
		return DeletionLog{}, nil, errors.New("the deletion log is not followed by a backup")
	}
	return out, br, nil
}

// ErrNoAdminLeft means applying a deletion log would leave Guardian without an administrator.
var ErrNoAdminLeft = errors.New("applying the deletion log would erase every administrator, so nobody could manage Guardian; " +
	"the log is wrong for this backup, or restore without --apply-deletions and erase the accounts by hand")

// applyDeletions erases, inside tx, the accounts of the deletion log that the restored data still holds,
// and records every entry in the restored deletion log. It returns the usernames it erased (the operator
// sees them in the dry run). It refuses to leave Guardian without an active administrator: whatever the
// log says, someone must still be able to sign in and manage it.
func applyDeletions(ctx context.Context, tx *sql.Tx, deletions []db.Deletion) ([]string, error) {
	var erased []string
	for _, d := range deletions {
		var username sql.NullString
		if err := tx.QueryRowContext(ctx, `SELECT username FROM account WHERE id = $1`, d.AccountID).Scan(&username); err != nil &&
			!errors.Is(err, sql.ErrNoRows) {
			return erased, err
		}
		if err := db.EraseAccountTx(tx, d.AccountID); err != nil {
			return erased, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE deletion_log SET erased_at = LEAST(erased_at, $2) WHERE account_id = $1`,
			d.AccountID, d.ErasedAt); err != nil {
			return erased, err
		}
		if username.Valid {
			erased = append(erased, username.String)
		}
	}
	if len(erased) > 0 {
		var admins int
		// As the last-administrator rule counts them: active accounts in the group with no expiry.
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM group_member m JOIN user_group g ON g.id = m.group_id
			JOIN account a ON a.id = m.account_id
			WHERE g.key = $1 AND m.expires_at IS NULL AND a.status = 'active' AND a.deleted_at IS NULL`, db.AdminGroupKey).Scan(&admins); err != nil {
			return erased, err
		}
		if admins == 0 {
			return erased, ErrNoAdminLeft
		}
	}
	return erased, nil
}

func printDeletions(w io.Writer, deletions []db.Deletion, erased []string) {
	if len(deletions) > 0 {
		fmt.Fprintf(w, "Deletion log applied: %d entries, %d accounts erased that the backup still held", len(deletions), len(erased))
		if len(erased) > 0 {
			fmt.Fprintf(w, ": %s", strings.Join(erased, ", "))
		}
		fmt.Fprintln(w, ".")
	}
}

// ExportDeletions writes the database's deletion log to w, signed with ring.
func ExportDeletions(ctx context.Context, conn *sql.DB, ring *auth.Keyring, w io.Writer) (int, error) {
	deletions, err := db.ListDeletions(ctx, conn)
	if err != nil {
		return 0, err
	}
	return len(deletions), WriteDeletions(w, ring, deletions)
}
