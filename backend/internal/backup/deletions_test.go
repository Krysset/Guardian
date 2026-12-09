package backup

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"guardian/internal/auth"
	db "guardian/internal/store"
)

func signedLog(t *testing.T, ids ...string) string {
	t.Helper()
	var entries []db.Deletion
	for _, id := range ids {
		var d db.Deletion
		d.AccountID = id
		entries = append(entries, d)
	}
	var b bytes.Buffer
	if err := WriteDeletions(&b, testRing, entries); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

const (
	idA = "7b6a2f4e-3a52-4f6e-9a6c-2d1c0e8b9a10"
	idB = "0f1e2d3c-4b5a-4968-8776-655443322110"
)

// A deletion log followed by a backup on one stream splits into the log and the backup, byte for byte.
//
// Covers: P2
func TestSplitDeletionsSeparatesTheLogFromTheBackup(t *testing.T) {
	log := signedLog(t, idA)
	body := "age-encryption.org/v1\n-> X25519 abc\n{not a log line}\n"
	split, rest, err := SplitDeletions(strings.NewReader(log+body), testRing)
	deletions := split.Entries
	if err != nil || len(deletions) != 1 {
		t.Fatalf("split: %v %v", deletions, err)
	}
	got, _ := io.ReadAll(rest)
	if string(got) != body {
		t.Errorf("the backup came out as %q", got)
	}
	for _, bad := range []string{body, log, deletionsMagic + " k1 2026-12-01T00:00:00Z\n{\"account_id\":\"nope\"}\n" + body} {
		if _, _, err := SplitDeletions(strings.NewReader(bad), testRing); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}

// A restore erases every account its deletion log names, so the log is signed like a backup: one that
// someone with only write access to the backup store made or changed is refused, whole or cut short.
//
// Covers: P2
func TestDeletionLogsMustBeSigned(t *testing.T) {
	genuine := signedLog(t, idA)
	if d, err := ReadDeletions(strings.NewReader(genuine), testRing); err != nil || len(d.Entries) != 1 || d.Entries[0].AccountID != idA {
		t.Fatalf("a genuine log: %v %v", d, err)
	}
	lines := strings.Split(strings.TrimSpace(genuine), "\n")
	forgedEntry := strings.Replace(genuine, idA, idB, 1)
	added := lines[0] + "\n" + lines[1] + "\n" + strings.Replace(lines[1], idA, idB, 1) + "\n" + lines[2] + "\n"
	for name, bad := range map[string]string{
		"an entry changed":       forgedEntry,
		"an entry added":         added,
		"the signature removed":  lines[0] + "\n" + lines[1] + "\n",
		"an entry removed":       lines[0] + "\n" + lines[2] + "\n",
		"signed by another ring": signedLogWith(t, otherRing, idA),
		"the old unsigned form":  "GUARDIAN-DELETIONS 1\n" + lines[1] + "\n",
		"a line after the end":   genuine + lines[1] + "\n",
		"its time changed":       strings.Replace(genuine, lines[0], lines[0][:len(lines[0])-20]+"2001-01-01T00:00:00Z", 1),
	} {
		_, err := ReadDeletions(strings.NewReader(bad), testRing)
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, _, err := SplitDeletions(strings.NewReader(bad+"age-encryption.org/v1\n"), testRing); err == nil && name != "a line after the end" {
			t.Errorf("%s: SplitDeletions accepted", name) // there, what follows the signature is the backup
		}
	}
	if _, err := ReadDeletions(strings.NewReader(forgedEntry), testRing); !errors.Is(err, ErrUnsigned) {
		t.Errorf("a changed entry: %v, want ErrUnsigned", err)
	}
	// --allow-unsigned (a nil keyring) takes a changed log, but not a malformed one.
	if d, err := ReadDeletions(strings.NewReader(forgedEntry), nil); err != nil || d.Entries[0].AccountID != idB {
		t.Errorf("unsigned allowed: %v %v", d, err)
	}
	if _, err := ReadDeletions(strings.NewReader(lines[0]+"\nnot json\n"), nil); err == nil {
		t.Error("unsigned allowed took a malformed log")
	}
}

func signedLogWith(t *testing.T, ring *auth.Keyring, id string) string {
	t.Helper()
	var d db.Deletion
	d.AccountID = id
	var b bytes.Buffer
	if err := WriteDeletions(&b, ring, []db.Deletion{d}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A file chosen as the newest by its name must not have been signed earlier than the name says: a store
// writer cannot pass an old backup or deletion log off as the newest by renaming it.
//
// Covers: P2
func TestRenamedBackupsAreNotTheNewest(t *testing.T) {
	named := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	for signed, older := range map[time.Time]bool{
		named:                        false,
		named.Add(30 * time.Second):  false,
		named.Add(-30 * time.Second): false, // clock and naming leeway
		named.Add(-2 * time.Minute):  true,
		named.AddDate(0, -1, 0):      true,
	} {
		if OlderThanItsName(signed, named) != older {
			t.Errorf("signed %s, named %s: older = %v", signed, named, !older)
		}
	}
	if OlderThanItsName(named.AddDate(-1, 0, 0), time.Time{}) {
		t.Error("a file chosen by its full name has no name time to check")
	}
}
