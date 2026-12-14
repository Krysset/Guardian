package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sync/atomic"
)

// AuditEvent is one line of the audit log that a change writes in its own transaction: if the entry cannot
// be written, the change is rolled back, so no account, group, app or right changes without a record.
// Event is the event type (group.member_added); Actor the account that did it; App the app it concerns,
// if any; IP the actor's address; Meta the details. The store function adds what only it knows (the id
// of what it created, the time an erasure is due) to Meta.
type AuditEvent struct {
	Event, Actor, App, IP string
	Meta                  map[string]any
}

// Event builds an AuditEvent.
func Event(event, actor, app, ip string, meta map[string]any) AuditEvent {
	return AuditEvent{Event: event, Actor: actor, App: app, IP: ip, Meta: meta}
}

// set adds a detail the store function knows, after the caller built the entry.
func (e *AuditEvent) set(key string, value any) {
	if e.Meta == nil {
		e.Meta = map[string]any{}
	}
	e.Meta[key] = value
}

type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func (e AuditEvent) write(x execer) error {
	meta := e.Meta
	if meta == nil {
		meta = map[string]any{}
	}
	b, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	_, err = x.Exec(
		`INSERT INTO audit_log (event_type, actor_account_id, actor_app_id, ip_address, metadata)
		 VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, '')::uuid, NULLIF($4, '')::inet, $5::jsonb)`,
		e.Event, e.Actor, e.App, e.IP, string(b))
	return err
}

var auditFailures atomic.Int64

// AuditFailures is how many audit entries written on their own (Audit) this process failed to write.
func AuditFailures() int64 { return auditFailures.Load() }

// writeEvents writes events in the change's transaction, each with the details keysAndValues adds (what
// only the change knows, such as the id of what it created).
func writeEvents(tx execer, events []AuditEvent, keysAndValues ...any) error {
	for _, e := range events {
		for i := 0; i+1 < len(keysAndValues); i += 2 {
			e.set(keysAndValues[i].(string), keysAndValues[i+1])
		}
		if err := e.write(tx); err != nil {
			return fmt.Errorf("writing the audit log: %w", err)
		}
	}
	return nil
}

// appEvents puts the app's id (known once it is created) on events that do not name one.
func appEvents(events []AuditEvent, appID string) []AuditEvent {
	for i := range events {
		if events[i].App == "" {
			events[i].App = appID
		}
	}
	return events
}
