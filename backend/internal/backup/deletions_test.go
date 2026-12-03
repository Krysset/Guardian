package backup

import (
	"io"
	"strings"
	"testing"
)

// A deletion log followed by a backup on one stream splits into the log and the backup, byte for byte.
func TestSplitDeletionsSeparatesTheLogFromTheBackup(t *testing.T) {
	log := deletionsMagic + "\n" + `{"account_id":"7b6a2f4e-3a52-4f6e-9a6c-2d1c0e8b9a10","erased_at":"2026-12-01T10:00:00Z"}` + "\n\n"
	body := "age-encryption.org/v1\n-> X25519 abc\n{not a log line}\n"
	deletions, rest, err := SplitDeletions(strings.NewReader(log + body))
	if err != nil || len(deletions) != 1 {
		t.Fatalf("split: %v %v", deletions, err)
	}
	got, _ := io.ReadAll(rest)
	if string(got) != body {
		t.Errorf("the backup came out as %q", got)
	}
	for _, bad := range []string{body, log, deletionsMagic + "\n{\"account_id\":\"nope\"}\n" + body} {
		if _, _, err := SplitDeletions(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}
