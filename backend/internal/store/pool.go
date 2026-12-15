package store

import (
	"context"
	"database/sql"
	"regexp"
)

// How a request's context reaches Postgres. Every store function takes the context of the request (or job)
// it works for, and reaches the database through pool(ctx) or a transaction it began there:
//
//   - A read (a SELECT) stops when the context is cancelled: the browser went away, the request ended, or
//     the server is shutting down. The driver asks Postgres to cancel the statement, and the pool's
//     connection is free again at once instead of when the query would have finished.
//   - A write (INSERT, UPDATE, DELETE, a locking read) and every transaction run to the end even then
//     (context.WithoutCancel): a sign-in failure is counted and audited, a token rotation is completed,
//     whether or not anyone waits for the answer. Hanging up is never a way to skip a rate limit or an
//     audit entry. The database timeouts (DB_STATEMENT_TIMEOUT and the rest) still bound them.
//
// Either way the context's values (the request's trace id) go along.

// writes matches SQL that changes rows or locks them.
var writes = regexp.MustCompile(`(?i)\b(INSERT|UPDATE|DELETE|TRUNCATE|MERGE)\b`)

// keep is ctx without its cancellation, for work that must finish.
func keep(ctx context.Context) context.Context { return context.WithoutCancel(ctx) }

// forStatement is the context a statement runs under: ctx for a read, keep(ctx) for a write.
func forStatement(ctx context.Context, query string) context.Context {
	if writes.MatchString(query) {
		return keep(ctx)
	}
	return ctx
}

// conn is the pool as one request or job uses it.
type conn struct{ ctx context.Context }

// pool is the database pool for work done on behalf of ctx.
func pool(ctx context.Context) conn { return conn{ctx} }

func (c conn) Exec(query string, args ...any) (sql.Result, error) {
	return GetDatabaseConnection().ExecContext(forStatement(c.ctx, query), query, args...)
}

func (c conn) Query(query string, args ...any) (*sql.Rows, error) {
	return GetDatabaseConnection().QueryContext(forStatement(c.ctx, query), query, args...)
}

func (c conn) QueryRow(query string, args ...any) *sql.Row {
	return GetDatabaseConnection().QueryRowContext(forStatement(c.ctx, query), query, args...)
}

// Begin starts a transaction that runs to the end whatever happens to ctx: a transaction is a change, and a
// change is all or nothing because Guardian decides, not because the caller hung up.
func (c conn) Begin() (*txn, error) {
	ctx := keep(c.ctx)
	tx, err := GetDatabaseConnection().BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return &txn{Tx: tx, ctx: ctx}, nil
}

// txn is a transaction with the context its statements run under.
type txn struct {
	*sql.Tx
	ctx context.Context
}

func (t *txn) Exec(query string, args ...any) (sql.Result, error) {
	return t.Tx.ExecContext(t.ctx, query, args...)
}

func (t *txn) Query(query string, args ...any) (*sql.Rows, error) {
	return t.Tx.QueryContext(t.ctx, query, args...)
}

func (t *txn) QueryRow(query string, args ...any) *sql.Row {
	return t.Tx.QueryRowContext(t.ctx, query, args...)
}
