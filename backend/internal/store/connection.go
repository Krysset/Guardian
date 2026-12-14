package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib" // also registers the "pgx" database/sql driver
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"guardian/internal/config"
	"guardian/internal/tlspolicy"
	"guardian/migrations"
)

var (
	database *sql.DB
	once     sync.Once
)

// Open connects to PostgreSQL and applies pending migrations. It waits and retries until the database is
// reachable, so Guardian can start before its database does; cancelling ctx stops the wait. Only the
// first call has an effect.
func Open(ctx context.Context, cfg config.Database) (*sql.DB, error) {
	var err error
	once.Do(func() {
		var db *sql.DB
		if db, err = connect(ctx, cfg); err != nil {
			return
		}
		if err = initializeDB(ctx, db, cfg); err != nil {
			db.Close()
			return
		}
		database = db
	})
	if err != nil {
		return nil, err
	}
	if database == nil {
		return nil, errors.New("store: an earlier Open failed")
	}
	return database, nil
}

// GrantRuntimeRole gives role what Guardian needs at run time on everything in its schema, now and for
// tables later migrations add: reading and writing rows, emptying tables (a restore does), and using
// sequences. Not creating, changing or dropping anything: that stays with the role that migrates, which
// calls this after migrating.
func GrantRuntimeRole(ctx context.Context, conn *sql.DB, role string) error {
	var schema string
	if err := conn.QueryRowContext(ctx, `SELECT current_schema()`).Scan(&schema); err != nil {
		return err
	}
	s, r := pgx.Identifier{schema}.Sanitize(), pgx.Identifier{role}.Sanitize()
	for _, stmt := range []string{
		`GRANT USAGE ON SCHEMA ` + s + ` TO ` + r,
		`GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA ` + s + ` TO ` + r,
		`GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA ` + s + ` TO ` + r,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA ` + s + ` GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON TABLES TO ` + r,
		`ALTER DEFAULT PRIVILEGES IN SCHEMA ` + s + ` GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO ` + r,
	} {
		if _, err := conn.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("granting %s its rights: %w", role, err)
		}
	}
	slog.InfoContext(ctx, "granted the runtime role its rights", "role", role, "schema", schema)
	return nil
}

// IsSuperuser reports whether Guardian's database role is a Postgres superuser. It need not be: it only
// creates its own tables and reads and writes rows, and a superuser could also run commands on the database
// server and read its files, so an SQL injection or a leaked password would reach that far.
func IsSuperuser(ctx context.Context) (bool, error) { return isSuperuser(ctx, GetDatabaseConnection()) }

func isSuperuser(ctx context.Context, conn *sql.DB) (bool, error) {
	var super bool
	err := conn.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super)
	return super, err
}

// GetDatabaseConnection returns the pool opened by Open.
func GetDatabaseConnection() *sql.DB {
	if database == nil {
		panic("store: GetDatabaseConnection called before Open")
	}
	return database
}

// openPool opens the pool (without connecting yet), with TLS_POST_QUANTUM's key exchange on every TLS
// connection to Postgres, the fallbacks of sslmode=prefer or allow included, and cfg.Timeouts set on every
// session.
func openPool(cfg config.Database) (*sql.DB, error) {
	pc, err := pgx.ParseConfig(cfg.DSN())
	if err != nil {
		return nil, err
	}
	for name, d := range map[string]time.Duration{
		"statement_timeout":                   cfg.Timeouts.Statement,
		"lock_timeout":                        cfg.Timeouts.Lock,
		"idle_in_transaction_session_timeout": cfg.Timeouts.IdleInTransaction,
	} {
		pc.RuntimeParams[name] = strconv.FormatInt(d.Milliseconds(), 10) // 0: no limit
	}
	if pc.TLSConfig != nil {
		tlspolicy.Apply(pc.TLSConfig)
	}
	for _, f := range pc.Fallbacks {
		if f.TLSConfig != nil {
			tlspolicy.Apply(f.TLSConfig)
		}
	}
	return stdlib.OpenDB(*pc), nil
}

func connect(ctx context.Context, cfg config.Database) (*sql.DB, error) {
	for {
		db, err := openPool(cfg)
		if err == nil {
			err = db.PingContext(ctx)
		}
		if err == nil {
			configurePool(db, cfg.MaxConns)
			slog.InfoContext(ctx, "connected to the database", "host", cfg.Host, "port", cfg.Port, "database", cfg.Name)
			return db, nil
		}
		if db != nil {
			db.Close()
		}
		slog.WarnContext(ctx, "database not reachable, retrying in 3 seconds", "error", err)
		if err := wait(ctx, 3*time.Second); err != nil {
			return nil, fmt.Errorf("gave up waiting for the database: %w", err)
		}
	}
}

func initializeDB(ctx context.Context, db *sql.DB, cfg config.Database) error {
	if cfg.Migrate == "wait" {
		// DB_MIGRATE=wait: `guardian migrate` (the chart's init container) applies the schema; wait until it has.
		for {
			err := VerifySchemaRevision(ctx, db)
			if err == nil || !errors.Is(err, ErrSchemaRevision) {
				return err
			}
			slog.InfoContext(ctx, "waiting for the database schema to be applied (guardian migrate)", "detail", err.Error())
			if err := wait(ctx, 3*time.Second); err != nil {
				return fmt.Errorf("gave up waiting for the database schema: %w", err)
			}
		}
	}
	// Migrations run on a pool of their own, without the request timeouts: one may rewrite a large table.
	mdb, err := openPool(cfg.ForMaintenance())
	if err != nil {
		return err
	}
	defer mdb.Close()
	for {
		err := Migrate(ctx, mdb)
		if err == nil {
			return VerifySchemaRevision(ctx, db)
		}
		slog.WarnContext(ctx, "database migration failed, retrying in 3 seconds", "error", err)
		if err := wait(ctx, 3*time.Second); err != nil {
			return fmt.Errorf("gave up migrating the database: %w", err)
		}
	}
}

// ErrSchemaRevision means the database was created by another revision of migration 1.
var ErrSchemaRevision = errors.New("this database was created by a different development version of Guardian. " +
	"Until Guardian 1.0 the first migration is still edited in place, so the database cannot be upgraded: " +
	"recreate it (with the compose setup: docker compose down -v), or restore a backup into a new one")

// VerifySchemaRevision checks that the database was created by the migration 1 that this binary ships
// with (see SCHEMA REVISION in migrations/00001_init.sql). Without it, a database from an older
// development version would start fine and then fail on the first query that needs a newer table.
func VerifySchemaRevision(ctx context.Context, db *sql.DB) error {
	var stored string
	err := db.QueryRowContext(ctx, `SELECT fingerprint FROM schema_revision LIMIT 1`).Scan(&stored)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.As(err, &pgErr) && pgErr.Code == "42P01": // no row, or no such table
		return ErrSchemaRevision
	case err != nil:
		return err
	case stored != migrations.InitFingerprint:
		return fmt.Errorf("%w (database revision %s, expected %s)", ErrSchemaRevision, stored, migrations.InitFingerprint)
	}
	return nil
}

// Migrate applies every migration that the database has not seen yet, in order. Each migration runs in
// its own transaction. A Postgres session lock makes replicas that start together take turns, so a
// migration never runs twice.
func Migrate(ctx context.Context, db *sql.DB) error {
	// Ask for the lock once a second, for up to five minutes. goose's default asks every five seconds,
	// which delays every replica that starts while another one holds the lock.
	locker, err := lock.NewPostgresSessionLocker(lock.WithLockTimeout(1, 300))
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS, goose.WithSessionLocker(locker))
	if err != nil {
		return err
	}
	results, err := provider.Up(ctx)
	for _, r := range results {
		if r.Error == nil {
			slog.InfoContext(ctx, "applied database migration", "version", r.Source.Version, "file", r.Source.Path, "duration", r.Duration.String())
		}
	}
	return err
}

// wait pauses for d, or returns early with the context's error when it is cancelled.
func wait(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// configurePool bounds connections per pod. Total = replicas x DB_MAX_CONNS must stay below
// Postgres max_connections (put PgBouncer in front if you scale beyond that).
func configurePool(db *sql.DB, maxConns int) {
	db.SetMaxOpenConns(maxConns)
	db.SetMaxIdleConns(maxConns)
	db.SetConnMaxLifetime(30 * time.Minute)
	// Connections opened for a burst close again once idle, instead of holding a Postgres backend each.
	db.SetConnMaxIdleTime(5 * time.Minute)
}
