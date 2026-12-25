package dbmigrate

// PostgreSQL tests for the role hardening migration. Roles are cluster-wide, so every role a
// test creates has a unique name and is dropped when the test ends. Creating roles with
// SUPERUSER, BYPASSRLS or REPLICATION needs a superuser connection (dbtest.SuperDSN).

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"kut.corp/suite/db/postgres"
	"kut.corp/suite/server/internal/dbtest"
)

// openDSN opens a handle for a connection string and closes it when the test ends.
func openDSN(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

// superOn returns a superuser handle to the named database.
func superOn(t *testing.T, database string) *sql.DB {
	t.Helper()
	dsn, err := dbtest.WithDatabase(dbtest.SuperDSN(t), database)
	if err != nil {
		t.Fatal(err)
	}
	return openDSN(t, dsn)
}

// tempRole creates a uniquely named role with the given attributes and memberships, and drops it
// when the test ends. It takes the t of the (sub)test that uses it, so a failure ends only that test.
func tempRole(t *testing.T, ctx context.Context, super *sql.DB, attrs string, parents ...string) string {
	t.Helper()
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := "kut_t_" + hex.EncodeToString(b)
	if !strings.Contains(attrs, "LOGIN") {
		attrs = "NOLOGIN " + attrs
	}
	if _, err := super.ExecContext(ctx, `CREATE ROLE `+name+` `+attrs); err != nil {
		t.Fatalf("create role %s: %v", name, err)
	}
	t.Cleanup(func() { super.ExecContext(context.Background(), `DROP ROLE IF EXISTS `+name) }) //nolint:errcheck // best effort
	for _, p := range parents {
		if _, err := super.ExecContext(ctx, `GRANT `+p+` TO `+name); err != nil {
			t.Fatalf("grant %s to %s: %v", p, name, err)
		}
	}
	return name
}

func roleExists(t *testing.T, ctx context.Context, db *sql.DB, name string) bool {
	t.Helper()
	var ok bool
	if err := db.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func serverVersionNum(t *testing.T, ctx context.Context, db *sql.DB) int {
	t.Helper()
	var num int
	if err := db.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&num); err != nil {
		t.Fatal(err)
	}
	return num
}

// ownTable makes owner the owner of a new table in the scratch database behind super and drops
// what the role owns when the test ends, before the role itself is dropped.
func ownTable(t *testing.T, ctx context.Context, super *sql.DB, owner string) {
	t.Helper()
	table := "own_" + owner
	dbtest.OwnerExec(t, super, `CREATE TABLE `+table+` (x int)`)
	dbtest.OwnerExec(t, super, `ALTER TABLE `+table+` OWNER TO `+owner)
	t.Cleanup(func() { super.ExecContext(context.Background(), `DROP OWNED BY `+owner) }) //nolint:errcheck // best effort
}

type guardCase struct {
	name string
	role func(t *testing.T) string
	want string // empty: accepted; otherwise a substring of the error
}

func TestPGRoleGuard(t *testing.T) {
	db, ctx, s := newScratch(t)
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	super := openDSN(t, dbtest.SuperDSN(t))
	scratchSuper := superOn(t, s.Name)
	num := serverVersionNum(t, ctx, db)
	mk := func(t *testing.T, attrs string, parents ...string) string {
		return tempRole(t, ctx, super, attrs, parents...)
	}

	bypassRole := mk(t, "BYPASSRLS")
	adminMember := mk(t, "", "kut_admin")
	grantOptions := func(options string) func(t *testing.T) string {
		return func(t *testing.T) string {
			if num < 160000 {
				t.Skip("GRANT options need PostgreSQL 16")
			}
			role := mk(t, "")
			dbtest.OwnerExec(t, super, `GRANT kut_admin TO `+role+` WITH `+options)
			return role
		}
	}
	cases := []guardCase{
		{"clean role", func(t *testing.T) string { return mk(t, "") }, ""},
		{"clean role with a login", func(t *testing.T) string { return mk(t, "LOGIN") }, ""},
		{"member of an unprivileged role", func(t *testing.T) string { return mk(t, "", mk(t, "")) }, ""},
		{"superuser", func(t *testing.T) string { return mk(t, "SUPERUSER") }, "must be NOSUPERUSER"},
		{"bypassrls", func(t *testing.T) string { return mk(t, "BYPASSRLS") }, "must be NOSUPERUSER"},
		{"createrole", func(t *testing.T) string { return mk(t, "CREATEROLE") }, "must be NOSUPERUSER"},
		{"createdb", func(t *testing.T) string { return mk(t, "CREATEDB") }, "must be NOSUPERUSER"},
		{"replication", func(t *testing.T) string { return mk(t, "REPLICATION") }, "must be NOSUPERUSER"},
		{"member of kut_admin", func(t *testing.T) string { return mk(t, "", "kut_admin") }, "REVOKE kut_admin FROM"},
		{"member of kut_admin without inheritance", func(t *testing.T) string { return mk(t, "NOINHERIT", "kut_admin") }, "kut_admin"},
		{"member of kut_admin with INHERIT FALSE", grantOptions("INHERIT FALSE"), "kut_admin"},
		{"member of kut_admin with SET FALSE", grantOptions("SET FALSE"), "kut_admin"},
		{"member of kut_admin with INHERIT FALSE and SET FALSE", grantOptions("INHERIT FALSE, SET FALSE"), "kut_admin"},
		{"member of kut_platform", func(t *testing.T) string { return mk(t, "", "kut_platform") }, "kut_platform"},
		{"indirect member of kut_admin", func(t *testing.T) string { return mk(t, "", adminMember) }, "kut_admin"},
		{"member of a bypassrls role", func(t *testing.T) string { return mk(t, "", bypassRole) }, bypassRole},
		{"member of a role that creates roles", func(t *testing.T) string { return mk(t, "", mk(t, "CREATEROLE")) }, "must not be a member"},
		{"owner of a table", func(t *testing.T) string {
			role := mk(t, "")
			ownTable(t, ctx, scratchSuper, role)
			return role
		}, "owns objects"},
		{"member of a role that owns a table", func(t *testing.T) string {
			owner := mk(t, "")
			ownTable(t, ctx, scratchSuper, owner)
			return mk(t, "", owner)
		}, "owns objects"},
		{"missing role", func(t *testing.T) string { return "kut_t_missing_role" }, "does not exist"},
	}
	// Every predefined role is refused by its pg_ prefix, including ones a version lacks (skipped).
	for _, predefined := range strings.Fields(`pg_read_all_data pg_write_all_data pg_execute_server_program
		pg_read_server_files pg_write_server_files pg_read_all_stats pg_monitor pg_signal_backend
		pg_read_all_settings pg_stat_scan_tables pg_checkpoint pg_create_subscription
		pg_use_reserved_connections pg_maintain`) {
		predefined := predefined
		cases = append(cases, guardCase{"member of " + predefined, func(t *testing.T) string {
			if !roleExists(t, ctx, db, predefined) {
				t.Skipf("%s does not exist on this server", predefined)
			}
			return mk(t, "", predefined)
		}, predefined})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			role := c.role(t)
			_, err := db.ExecContext(ctx, `SELECT public.kut_assert_app_role($1)`, role)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("a clean role was refused: %v", err)
			case c.want != "" && err == nil:
				t.Fatalf("role %s was accepted", role)
			case c.want != "" && !strings.Contains(err.Error(), c.want):
				t.Fatalf("error %q does not mention %q", err, c.want)
			}
		})
	}

	var public bool
	if err := db.QueryRowContext(ctx,
		`SELECT has_function_privilege('public', 'public.kut_assert_app_role(text)', 'EXECUTE')`).Scan(&public); err != nil || public {
		t.Fatalf("PUBLIC must not execute the guard: %v err=%v", public, err)
	}
}

// ownSchemaBeforeFifteen hands the schema public to the owner role on servers where the
// bootstrap superuser owns it, so the migration can change its privileges. From PostgreSQL 15 the
// database owner already owns it.
func ownSchemaBeforeFifteen(t *testing.T, ctx context.Context, super *sql.DB) {
	t.Helper()
	var num int
	if err := super.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&num); err != nil {
		t.Fatal(err)
	}
	if num < 150000 {
		dbtest.OwnerExec(t, super, `ALTER SCHEMA public OWNER TO kut_owner`)
	}
}

// appCanCreate reports whether the application login can create a table and a function in public.
func appCanCreate(t *testing.T, ctx context.Context, app *sql.DB, suffix string) (table, function bool) {
	t.Helper()
	_, errTable := app.ExecContext(ctx, `CREATE TABLE app_made_`+suffix+` (x int)`)
	_, errFunc := app.ExecContext(ctx, `CREATE FUNCTION app_made_`+suffix+`() RETURNS int LANGUAGE sql AS 'SELECT 1'`)
	for _, err := range []error{errTable, errFunc} {
		if err != nil && !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	return errTable == nil, errFunc == nil
}

func ownerCanCreate(t *testing.T, ctx context.Context, owner *sql.DB) {
	t.Helper()
	if _, err := owner.ExecContext(ctx, `CREATE TABLE owner_made (x int)`); err != nil {
		t.Fatalf("the owner role lost CREATE on public: %v", err)
	}
}

func TestPGAppRoleCannotCreateInPublic(t *testing.T) {
	dbtest.AppDSN(t)
	db, ctx, s := newScratch(t)
	ownSchemaBeforeFifteen(t, ctx, superOn(t, s.Name))
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	app := openDSN(t, s.AppDSN)
	if table, fn := appCanCreate(t, ctx, app, "a"); table || fn {
		t.Fatalf("kut_app created objects in public: table=%v function=%v", table, fn)
	}
	var has bool
	if err := db.QueryRowContext(ctx, `SELECT has_schema_privilege('kut_app', 'public', 'CREATE')`).Scan(&has); err != nil || has {
		t.Fatalf("has_schema_privilege = %v err=%v, want false", has, err)
	}
	ownerCanCreate(t, ctx, db)
}

// syncBuffer is a writer the connection goroutines and the test can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureWarnings redirects the server warnings printed by connections opened with Open.
func captureWarnings(t *testing.T) *syncBuffer {
	t.Helper()
	buf := &syncBuffer{}
	prev := noticeOut
	noticeOut = buf
	t.Cleanup(func() { noticeOut = prev })
	return buf
}

// Only warnings reach the operator; routine notices stay quiet.
func TestWarnOnlyPassesWarningsOnly(t *testing.T) {
	buf := captureWarnings(t)
	warnOnly(nil, &pgconn.Notice{Severity: "NOTICE", Message: "relation already exists, skipping"})
	warnOnly(nil, &pgconn.Notice{Severity: "WARNING", Message: "kut_app can still create objects"})
	got := buf.String()
	if strings.Contains(got, "skipping") || !strings.Contains(got, "warning: kut_app can still create objects") {
		t.Fatalf("unexpected output %q", got)
	}
}

// When the schema belongs to someone else the migration cannot revoke CREATE. It must not fail
// and must say what the schema owner has to run; after that statement the guarantee holds and the
// owner role can still create objects.
func TestPGSchemaCreateWarnsWhenNotSchemaOwner(t *testing.T) {
	dbtest.AppDSN(t)
	_, ctx, s := newScratch(t)
	super := superOn(t, s.Name)
	dbtest.OwnerExec(t, super, `ALTER SCHEMA public OWNER TO CURRENT_USER`)
	dbtest.OwnerExec(t, super, `GRANT CREATE ON SCHEMA public TO PUBLIC`)

	warnings := captureWarnings(t)
	owner := openDSN(t, s.OwnerDSN)

	if _, err := Up(ctx, owner); err != nil {
		t.Fatalf("up must not fail for a schema the migration role does not own: %v", err)
	}
	for _, want := range []string{"warning", "REVOKE CREATE ON SCHEMA public FROM PUBLIC", "GRANT CREATE ON SCHEMA public TO kut_owner"} {
		if !strings.Contains(warnings.String(), want) {
			t.Errorf("notices do not contain %q:\n%s", want, warnings.String())
		}
	}
	app := openDSN(t, s.AppDSN)
	if table, _ := appCanCreate(t, ctx, app, "b"); !table {
		t.Fatal("kut_app should still be able to create while the schema owner has not acted")
	}

	dbtest.OwnerExec(t, super, `REVOKE CREATE ON SCHEMA public FROM PUBLIC`)
	dbtest.OwnerExec(t, super, `GRANT CREATE ON SCHEMA public TO kut_owner`)
	if table, fn := appCanCreate(t, ctx, app, "c"); table || fn {
		t.Fatalf("kut_app created objects after the schema owner step: table=%v function=%v", table, fn)
	}
	ownerCanCreate(t, ctx, owner)
}

func TestPGPlatformRole(t *testing.T) {
	dbtest.AppDSN(t)
	db, ctx, s := newScratch(t)
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	var login, super, bypass, createDB, createRole, repl, member bool
	if err := db.QueryRowContext(ctx, `
SELECT rolcanlogin, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolreplication,
       pg_has_role('kut_platform', 'kut_admin', 'MEMBER')
  FROM pg_roles WHERE rolname = 'kut_platform'`).
		Scan(&login, &super, &bypass, &createDB, &createRole, &repl, &member); err != nil {
		t.Fatalf("kut_platform missing: %v", err)
	}
	if login || super || bypass || createDB || createRole || repl || !member {
		t.Fatalf("kut_platform attributes: login=%v super=%v bypassrls=%v createdb=%v createrole=%v replication=%v member-of-kut_admin=%v",
			login, super, bypass, createDB, createRole, repl, member)
	}

	const insert = `INSERT INTO devices (hostname_encrypted, mac_address_encrypted, mac_address_bidx, tenant_id)
		VALUES ($1, $1, $1, $2)`
	dbtest.OwnerExec(t, db, insert, []byte{1}, "alpha")
	dbtest.OwnerExec(t, db, insert, []byte{2}, "beta")

	// The superuser assumes the platform role; the row-level security of that role applies.
	su := superOn(t, s.Name)
	tx, err := su.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // read-only
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE kut_platform`); err != nil {
		t.Fatal(err)
	}
	var tenants int
	if err := tx.QueryRowContext(ctx, `SELECT count(DISTINCT tenant_id) FROM devices`).Scan(&tenants); err != nil || tenants != 2 {
		t.Fatalf("kut_platform sees %d tenants (err=%v), want 2", tenants, err)
	}
	if _, err := tx.ExecContext(ctx, `UPDATE audit_log SET action = action`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("kut_platform must not update audit_log: %v", err)
	}
	tx.Rollback() //nolint:errcheck // read-only

	app := openDSN(t, s.AppDSN)
	conn, err := app.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := tenantDevices(t, ctx, conn, nil); len(got) != 0 {
		t.Fatalf("kut_app sees %q with no tenant set", got)
	}
	for _, role := range []string{"kut_admin", "kut_platform"} {
		var isMember bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_has_role(current_user, $1, 'MEMBER')`, role).Scan(&isMember); err != nil || isMember {
			t.Fatalf("kut_app is a member of %s (err=%v)", role, err)
		}
		if _, err := conn.ExecContext(ctx, `SET ROLE `+role); err == nil {
			t.Fatalf("kut_app could SET ROLE %s", role)
		}
	}
	if _, err := conn.ExecContext(ctx, `SELECT count(*) FROM tokens`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("kut_app must not read tokens: %v", err)
	}
}

// Down of the role migration restores the earlier grants and Up applies again. The roles stay.
func TestPGRoleMigrationDown(t *testing.T) {
	db, ctx, s := newScratch(t)
	ownSchemaBeforeFifteen(t, ctx, superOn(t, s.Name))
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	p, err := newProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, 2); err != nil {
		t.Fatalf("down: %v", err)
	}
	// 00002 granted kut_app read and write on everything but the append-only tables.
	was := grantTables([]string{"SELECT", "INSERT", "UPDATE", "DELETE"}, nil)
	checkRoleGrants(t, ctx, db, "kut_app", was)
	none := map[string][]string{}
	for table := range was {
		none[table] = nil
	}
	checkRoleGrants(t, ctx, db, "kut_platform", none)
	var num int
	var canCreate bool
	if err := db.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int, has_schema_privilege('kut_app', 'public', 'CREATE')`).Scan(&num, &canCreate); err != nil {
		t.Fatal(err)
	}
	if canCreate != (num < 150000) {
		t.Fatalf("after down kut_app CREATE on public = %v on server_version_num %d", canCreate, num)
	}
	for _, role := range []string{"kut_app", "kut_platform"} {
		if !roleExists(t, ctx, db, role) {
			t.Fatalf("down dropped role %s", role)
		}
	}
	var fn bool
	if err := db.QueryRowContext(ctx, `SELECT to_regprocedure('public.kut_assert_app_role(text)') IS NOT NULL`).Scan(&fn); err != nil || fn {
		t.Fatalf("the guard survived down: %v err=%v", fn, err)
	}

	if _, err := Up(ctx, db); err != nil {
		t.Fatalf("up after down: %v", err)
	}
	checkRoleGrants(t, ctx, db, "kut_app", expectedAppGrants)
	checkRoleGrants(t, ctx, db, "kut_platform", expectedPlatformGrants)
}

// The Down of 00002 ends with DROP ROLE kut_app. Roles are cluster-wide and other databases hold
// privileges for it, so the statements run in a transaction that is always rolled back: the test
// shows the revokes work and that the role drop either succeeds or is refused because of
// dependent objects, without ever removing the role other tests use.
func TestPGDatabaseRolesDownIsReversible(t *testing.T) {
	db, ctx := scratchDB(t)
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	p, err := newProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(ctx, 2); err != nil {
		t.Fatal(err)
	}
	b, err := postgres.Migrations.ReadFile("migrations/00002_database_roles.sql")
	if err != nil {
		t.Fatal(err)
	}
	raw := string(b)
	down := stripSQLComments(raw[strings.Index(raw, "-- +goose Down"):])
	stmts := strings.Split(down, ";")

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // the role must survive this test
	dropped := false
	for _, st := range stmts {
		st = strings.TrimSpace(st)
		if st == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(st), "DROP ROLE") {
			_, err := tx.ExecContext(ctx, st)
			var pgErr *pgconn.PgError
			switch {
			case err == nil:
				dropped = true
			case errors.As(err, &pgErr) && pgErr.Code == "2BP01":
				// other databases still hold privileges for the role
			default:
				t.Fatalf("drop role: %v", err)
			}
			continue
		}
		if _, err := tx.ExecContext(ctx, st); err != nil {
			t.Fatalf("%s: %v", st, err)
		}
		if strings.HasPrefix(strings.ToUpper(st), "REVOKE ALL") {
			var n int
			if err := tx.QueryRowContext(ctx, `
SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
   AND has_table_privilege('kut_app', c.oid, 'SELECT')`).Scan(&n); err != nil || n != 0 {
				t.Fatalf("kut_app still reads %d tables after the revoke (err=%v)", n, err)
			}
		}
	}
	t.Logf("role dropped inside the rolled-back transaction: %v", dropped)
	tx.Rollback() //nolint:errcheck
	if !roleExists(t, ctx, db, "kut_app") {
		t.Fatal("kut_app disappeared")
	}
}

// A kut_app that is a member of kut_admin stops the role migration, and the failed migration
// leaves nothing behind. The membership is cluster-wide, so it is removed again even when the
// test fails.
func TestPGMigrationRefusesPrivilegedAppRole(t *testing.T) {
	db, ctx, _ := newScratch(t)
	super := openDSN(t, dbtest.SuperDSN(t))
	p, err := newProvider(db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 2); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { super.ExecContext(context.Background(), `REVOKE kut_admin FROM kut_app`) }) //nolint:errcheck // restores the cluster
	dbtest.OwnerExec(t, super, `GRANT kut_admin TO kut_app`)

	_, err = Up(ctx, db)
	if err == nil || !strings.Contains(err.Error(), "REVOKE kut_admin FROM kut_app") {
		t.Fatalf("up must fail and name the fix, got %v", err)
	}
	var version int
	var guard, platformReads, appReadsTokens bool
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(max(version_id), 0) FROM goose_db_version WHERE is_applied`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `
SELECT to_regprocedure('public.kut_assert_app_role(text)') IS NOT NULL,
       CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'kut_platform')
            THEN has_table_privilege('kut_platform', 'devices', 'SELECT') ELSE false END,
       has_table_privilege('kut_app', 'tokens', 'SELECT')`).Scan(&guard, &platformReads, &appReadsTokens); err != nil {
		t.Fatal(err)
	}
	if version != 2 || guard || platformReads || !appReadsTokens {
		t.Fatalf("a failed migration left state: version=%d guard=%v kut_platform reads devices=%v kut_app reads tokens=%v",
			version, guard, platformReads, appReadsTokens)
	}
}

// A superuser applies the role migration while PUBLIC supplied CREATE on the schema to a
// non-superuser table owner. The owner keeps CREATE, so its next migration still runs.
func TestPGSchemaCreateKeptForTableOwnerAfterSuperuserRun(t *testing.T) {
	dbtest.AppDSN(t)
	owner, ctx, s := newScratch(t)
	super := superOn(t, s.Name)
	dbtest.OwnerExec(t, super, `ALTER SCHEMA public OWNER TO CURRENT_USER`)
	dbtest.OwnerExec(t, super, `GRANT CREATE ON SCHEMA public TO PUBLIC`)

	p, err := newProvider(owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := Up(ctx, super); err != nil {
		t.Fatalf("up as superuser: %v", err)
	}
	ownerCanCreate(t, ctx, owner)
	app := openDSN(t, s.AppDSN)
	if table, fn := appCanCreate(t, ctx, app, "d"); table || fn {
		t.Fatalf("kut_app created objects: table=%v function=%v", table, fn)
	}
}

// Severity is translated by the server, so the decision rests on the untranslated field.
func TestWarnOnlyIgnoresTranslatedSeverity(t *testing.T) {
	buf := captureWarnings(t)
	warnOnly(nil, &pgconn.Notice{Severity: "HINWEIS", SeverityUnlocalized: "NOTICE", Message: "routine"})
	warnOnly(nil, &pgconn.Notice{Severity: "WARNUNG", SeverityUnlocalized: "WARNING", Message: "translated"})
	if got := buf.String(); got != "migrate: database warning: translated\n" {
		t.Fatalf("unexpected output %q", got)
	}
}
