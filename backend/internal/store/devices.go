package store

import "context"

// RememberDevice records that the account signed in from the browser whose cookie hashes to deviceHash. It
// says whether the browser is new to the account, and whether the account had signed in from any other
// browser before: a new browser of an account that had others is what the new-sign-in email is about.
func RememberDevice(ctx context.Context, accountID, deviceHash string) (isNew, hadOthers bool, err error) {
	err = pool(ctx).QueryRow(`WITH others AS (
		    SELECT count(*) AS n FROM known_device WHERE account_id = $1 AND device_hash <> $2),
		up AS (
		    INSERT INTO known_device (account_id, device_hash) VALUES ($1, $2)
		    ON CONFLICT (account_id, device_hash) DO UPDATE SET last_seen = now()
		    RETURNING (xmax = 0) AS inserted)
		SELECT up.inserted, others.n > 0 FROM up, others`, accountID, deviceHash).Scan(&isNew, &hadOthers)
	return isNew, hadOthers, err
}
