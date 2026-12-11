package store_test

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"guardian/internal/config"
	db "guardian/internal/store"
	"guardian/internal/testutil"
)

// Covers: P12
// Guardian tells a superuser role from an ordinary one, so it can warn when it runs as a superuser.
func TestGuardianKnowsWhetherItsRoleIsASuperuser(t *testing.T) {
	testutil.RequireTestDB(t)
	ctx := context.Background()
	var want bool
	if err := db.GetDatabaseConnection().QueryRow(`SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&want); err != nil {
		t.Fatal(err)
	}
	if got, err := db.IsSuperuser(ctx); err != nil || got != want {
		t.Fatalf("IsSuperuser = %v, %v; the test role's rolsuper is %v", got, err, want)
	}
	if !want {
		t.Skip("the test role is not a superuser, so it cannot make an ordinary one")
	}

	// An ordinary role, as the bundled Postgres gives Guardian.
	testutil.Exec(t, `DROP ROLE IF EXISTS guardian_plain_test`)
	testutil.Exec(t, `CREATE ROLE guardian_plain_test LOGIN PASSWORD 'plain-test-password' NOSUPERUSER`)
	t.Cleanup(func() { db.GetDatabaseConnection().Exec(`DROP ROLE IF EXISTS guardian_plain_test`) })
	cfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	pc, err := pgx.ParseConfig(cfg.DSN())
	if err != nil {
		t.Fatal(err)
	}
	pc.User, pc.Password = "guardian_plain_test", "plain-test-password"
	conn := stdlib.OpenDB(*pc)
	defer conn.Close()
	if got, err := db.IsSuperuserOn(ctx, conn); err != nil || got {
		t.Errorf("an ordinary role: IsSuperuser = %v, %v", got, err)
	}
}

// openAs connects to dbName as user, with the test database's other settings.
func openAs(t *testing.T, dbName, user, password string) *sql.DB {
	t.Helper()
	cfg, err := config.LoadDatabase()
	if err != nil {
		t.Fatal(err)
	}
	pc, err := pgx.ParseConfig(cfg.DSN())
	if err != nil {
		t.Fatal(err)
	}
	pc.Database, pc.User, pc.Password = dbName, user, password
	conn := stdlib.OpenDB(*pc)
	t.Cleanup(func() { conn.Close() })
	return conn
}

// Covers: P13
// Migrations run as their own role, which owns the tables; Guardian's role then reads and writes rows,
// empties tables and resets sequences (a restore does both), but cannot create, change or drop anything.
func TestMigrationsRunAsTheirOwnRoleAndGuardianOnlyUsesRows(t *testing.T) {
	testutil.RequireTestDB(t)
	ctx := context.Background()
	admin := db.GetDatabaseConnection()
	var super bool
	admin.QueryRow(`SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super)
	if !super {
		t.Skip("the test role is not a superuser, so it cannot make roles and databases")
	}
	const dbName = "guardian_roles_test"
	setup := []string{
		`DROP DATABASE IF EXISTS ` + dbName + ` WITH (FORCE)`,
		`DROP ROLE IF EXISTS roles_test_migrate`, `DROP ROLE IF EXISTS roles_test_app`,
		`CREATE ROLE roles_test_migrate LOGIN PASSWORD 'migrate-pw' NOSUPERUSER`,
		`CREATE ROLE roles_test_app LOGIN PASSWORD 'app-pw' NOSUPERUSER`,
		`CREATE DATABASE ` + dbName + ` OWNER roles_test_migrate`,
		`REVOKE ALL ON DATABASE ` + dbName + ` FROM PUBLIC`,
		`GRANT CONNECT, TEMPORARY ON DATABASE ` + dbName + ` TO roles_test_migrate, roles_test_app`,
	}
	for _, stmt := range setup {
		if _, err := admin.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	t.Cleanup(func() {
		admin.Exec(`DROP DATABASE IF EXISTS ` + dbName + ` WITH (FORCE)`)
		admin.Exec(`DROP ROLE IF EXISTS roles_test_migrate`)
		admin.Exec(`DROP ROLE IF EXISTS roles_test_app`)
	})

	migrate := openAs(t, dbName, "roles_test_migrate", "migrate-pw")
	if err := db.Migrate(ctx, migrate); err != nil {
		t.Fatalf("migrating as an ordinary role: %v", err)
	}
	if err := db.GrantRuntimeRole(ctx, migrate, "roles_test_app"); err != nil {
		t.Fatal(err)
	}
	// Running it again (every start does) changes nothing and does not fail.
	if err := db.Migrate(ctx, migrate); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantRuntimeRole(ctx, migrate, "roles_test_app"); err != nil {
		t.Fatal(err)
	}

	app := openAs(t, dbName, "roles_test_app", "app-pw")
	if err := db.VerifySchemaRevision(ctx, app); err != nil {
		t.Fatalf("Guardian's role cannot read the schema revision: %v", err)
	}
	// Every table: rows in and out, and emptying.
	var missing []string
	rows, err := app.QueryContext(ctx, `SELECT t.tablename, p FROM pg_tables t, unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE']) p
		WHERE t.schemaname = current_schema() AND NOT has_table_privilege(current_user, format('%I.%I', t.schemaname, t.tablename), p)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var name, p string
		rows.Scan(&name, &p)
		missing = append(missing, name+" "+p)
	}
	rows.Close()
	if len(missing) > 0 {
		t.Errorf("Guardian's role lacks rights on: %v", missing)
	}
	// What a restore does.
	for _, stmt := range []string{
		`TRUNCATE audit_log`,
		`SELECT setval(pg_get_serial_sequence('audit_log', 'id'), 42, false)`,
	} {
		if _, err := app.ExecContext(ctx, stmt); err != nil {
			t.Errorf("Guardian's role cannot %s: %v", stmt, err)
		}
	}
	// And nothing that changes the schema.
	for _, stmt := range []string{
		`CREATE TABLE roles_test_new (x int)`,
		`ALTER TABLE audit_log ADD COLUMN roles_test int`,
		`DROP TABLE audit_log`,
		`CREATE INDEX roles_test_ix ON audit_log (id)`,
		`DELETE FROM goose_db_version WHERE false`, // rows yes: this passes
	} {
		_, err := app.ExecContext(ctx, stmt)
		if strings.HasPrefix(stmt, "DELETE") {
			if err != nil {
				t.Errorf("%s: %v", stmt, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("Guardian's role could %s", stmt)
		}
	}
}
