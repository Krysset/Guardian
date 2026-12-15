package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	db "guardian/internal/store"
)

// Key maintenance runs every minute on every replica: it reloads the keyring file, moves the signing keys
// along their schedule, reloads the signing keys, and re-encrypts values still under an older keyring key.

// replicaID names this process in keyring_replica: the pod's name (its host name), or a random name.
var replicaID = func() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	id, _ := RandomToken(8)
	return "replica-" + id
}()

// keyMaintenanceInterval is how often RunKeyMaintenance runs.
const keyMaintenanceInterval = time.Minute

var keyringValues = promauto.NewGaugeVec(prometheus.GaugeOpts{
	Namespace: "guardian", Name: "keyring_values",
	Help: "Encrypted values in the database per keyring key. A key may be removed from the keyring once it has none.",
}, []string{"key_id"})

// DefaultSchedule is the signing-key schedule: 90 days per key, published an hour before it signs, and
// five minutes of clock skew after the longest token lifetime before a retiring key is unpublished.
var DefaultSchedule = db.KeySchedule{Lifetime: 90 * 24 * time.Hour, Pending: time.Hour, Skew: 5 * time.Minute}

// ValuesPerKey counts the stored values under each keyring key id.
func ValuesPerKey(ctx context.Context) (map[string]int, error) { return db.ValuesPerKeyID(ctx) }

// CheckKeyring returns an error if the keyring lacks a key that stored values need, or has a different key
// under a needed id (one stored value per key id must open with it). Guardian refuses to start with such a
// keyring, and a reload keeps the previous one: a wrong key would break two-factor and signing, and values
// written with it would stay unreadable after the right key came back.
func CheckKeyring(ctx context.Context, r *Keyring) error {
	values, err := db.OneEncryptedValuePerKey(ctx)
	if err != nil {
		return err
	}
	var missing, wrong []string
	for _, v := range values {
		id := keyIDOf(v.Value)
		switch {
		case id == "":
			missing = append(missing, "(values in an older format: recreate the database)")
		case !r.Has(id):
			missing = append(missing, id)
		default:
			if _, err := r.decrypt(v.Value, AAD(v.Table, v.Column, v.Row)); err != nil {
				wrong = append(wrong, id)
			}
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return fmt.Errorf("the keyring lacks key(s) %s, which stored values are encrypted with", strings.Join(missing, ", "))
	}
	if len(wrong) > 0 {
		slices.Sort(wrong)
		return fmt.Errorf("the keyring's key(s) %s do not open the values stored under that id: a different key was given the same id", strings.Join(wrong, ", "))
	}
	return nil
}

// loadKeyringFile reads a keyring file.
func loadKeyringFile(path string) (*Keyring, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := ParseKeyring(string(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Reencrypt rewrites every stored value that is not under the primary key, and returns how many it moved.
func Reencrypt(ctx context.Context) (int, error) {
	r := CurrentKeyring()
	if r == nil {
		return 0, errors.New("the encryption keyring is not set")
	}
	values, err := db.EncryptedValuesNotUnder(ctx, r.Primary().ID)
	if err != nil {
		return 0, err
	}
	moved := 0
	for _, v := range values {
		aad := AAD(v.Table, v.Column, v.Row)
		plain, err := Decrypt(v.Value, aad)
		if err != nil {
			return moved, fmt.Errorf("%s of %s: %w", v.Table, v.Row, err)
		}
		next, err := Encrypt(plain, aad)
		if err != nil {
			return moved, err
		}
		if ok, err := db.ReplaceEncryptedValue(ctx, v, next); err != nil {
			return moved, err
		} else if ok {
			moved++
		}
	}
	return moved, nil
}

// MaintainKeys runs one round of key maintenance. keyringFile is "" when the keyring came from the
// environment (it cannot change then).
func MaintainKeys(ctx context.Context, keys *Keys, schedule db.KeySchedule, keyringFile string) {
	if keyringFile != "" {
		if r, err := loadKeyringFile(keyringFile); err != nil {
			slog.Error("reloading the keyring failed; keeping the previous one", "error", err)
		} else if old := CurrentKeyring(); old != nil && sameKeyring(old, r) {
			// Unchanged: nothing to check or load.
		} else if err := CheckKeyring(ctx, r); err != nil {
			slog.Error("the new keyring is refused; keeping the previous one", "error", err)
		} else {
			SetKeyring(r)
			slog.Info("loaded a changed keyring", "primary", r.Primary().ID, "keys", len(r.keys))
		}
	}
	steps, err := db.AdvanceSigningKeys(ctx, schedule, NewSigningKey)
	if err != nil {
		slog.Error("the signing-key schedule failed", "error", err)
	}
	for _, s := range steps {
		slog.Info("signing key "+strings.TrimPrefix(s.Event, "signing_key."), "kid", s.KID)
		db.Audit(ctx, s.Event, "", "", "", map[string]any{"kid": s.KID, "by": "schedule"})
	}
	if err := keys.Reload(ctx); err != nil {
		slog.Error("reloading the signing keys failed; keeping the previous ones", "error", err)
	}
	// Values move to this replica's primary key only once every replica reports the same one: while a
	// rotated Secret reaches the pods at different times, one still on the old key would move them back.
	if r := CurrentKeyring(); r != nil {
		if agreed, err := db.ReportPrimaryKey(ctx, replicaID, r.Primary().ID); err != nil {
			slog.Error("reporting the keyring's primary key failed", "error", err)
		} else if !agreed {
			slog.Info("waiting for every replica to encrypt with the same keyring key before re-encrypting", "key_id", r.Primary().ID)
		} else if n, err := Reencrypt(ctx); err != nil {
			slog.Error("re-encrypting with the keyring's primary key failed", "error", err)
		} else if n > 0 {
			slog.Info("re-encrypted values with the keyring's primary key", "count", n, "key_id", r.Primary().ID)
		}
	}
	updateKeyringMetric(ctx)
}

func sameKeyring(a, b *Keyring) bool {
	if len(a.keys) != len(b.keys) {
		return false
	}
	for i := range a.keys {
		if a.keys[i].ID != b.keys[i].ID || a.keys[i].Fingerprint() != b.keys[i].Fingerprint() {
			return false
		}
	}
	return true
}

func updateKeyringMetric(ctx context.Context) {
	counts, err := ValuesPerKey(ctx)
	if err != nil {
		return
	}
	keyringValues.Reset()
	if r := CurrentKeyring(); r != nil {
		for _, k := range r.keys {
			keyringValues.WithLabelValues(k.ID).Set(0)
		}
	}
	for id, n := range counts {
		keyringValues.WithLabelValues(id).Set(float64(n))
	}
}

// RunKeyMaintenance runs MaintainKeys every keyMaintenanceInterval until ctx ends.
func RunKeyMaintenance(ctx context.Context, keys *Keys, schedule db.KeySchedule, keyringFile string) {
	go func() {
		t := time.NewTicker(keyMaintenanceInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				MaintainKeys(ctx, keys, schedule, keyringFile)
			}
		}
	}()
}
