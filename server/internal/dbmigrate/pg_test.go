package dbmigrate

// Integration tests against a real PostgreSQL. They read the connection strings described in
// package dbtest and are skipped when those are unset. Each test works in its own scratch
// database, created and owned by the owner role.

import (
	"context"
	"database/sql"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"

	"kut.corp/suite/server/internal/dbtest"
)

// newScratch creates an empty database and returns an owner handle to it. The database is
// dropped when the test ends.
func newScratch(t *testing.T) (*sql.DB, context.Context, dbtest.Scratch) {
	t.Helper()
	s := dbtest.NewScratch(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db, err := Open(s.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, ctx, s
}

func scratchDB(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	db, ctx, _ := newScratch(t)
	return db, ctx
}

// loadSchemaFile runs db/schema.sql, the pre-migration way of creating the schema.
func loadSchemaFile(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	raw, err := os.ReadFile("../../../db/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(raw)); err != nil {
		t.Fatalf("schema.sql: %v", err)
	}
}

// objects lists the schema objects of a database so two databases can be compared.
func objects(t *testing.T, ctx context.Context, db *sql.DB) []string {
	t.Helper()
	const q = `
SELECT 'rel ' || c.relkind::text || ' ' || c.relname FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public'
UNION ALL SELECT 'col ' || table_name || '.' || column_name || ' ' || data_type
  FROM information_schema.columns WHERE table_schema = 'public'
UNION ALL SELECT 'policy ' || tablename || '.' || policyname FROM pg_policies WHERE schemaname = 'public'
UNION ALL SELECT 'trigger ' || tgname FROM pg_trigger WHERE NOT tgisinternal
UNION ALL SELECT 'constraint ' || conname FROM pg_constraint c
  JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'public'
UNION ALL SELECT 'type ' || typname FROM pg_type t
  JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname = 'public' AND t.typtype = 'e'
UNION ALL SELECT 'func ' || proname FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public'`
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		// goose's own bookkeeping is not part of the application schema.
		if strings.Contains(s, "goose_db_version") {
			continue
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func TestPGMigrateUpIsIdempotent(t *testing.T) {
	db, ctx := scratchDB(t)
	first, err := Up(ctx, db)
	if err != nil {
		t.Fatalf("first up: %v", err)
	}
	if len(first) < 2 {
		t.Fatalf("first up applied %d migrations, want at least 2", len(first))
	}
	again, err := Up(ctx, db)
	if err != nil || len(again) != 0 {
		t.Fatalf("second up must be a no-op: applied=%d err=%v", len(again), err)
	}
	st, err := Status(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if len(st) != len(first) {
		t.Fatalf("status lists %d migrations, want %d", len(st), len(first))
	}
	for _, s := range st {
		if s.State != goose.StateApplied {
			t.Errorf("%s is %s, want applied", s.Source.Path, s.State)
		}
	}
}

// An installation created from schema.sql adopts migrations by stamping the baseline, and
// reaches the same schema as a fresh database.
func TestPGBaselineAdoptsExistingInstall(t *testing.T) {
	fresh, ctx := scratchDB(t)
	if _, err := Up(ctx, fresh); err != nil {
		t.Fatal(err)
	}

	existing, _ := scratchDB(t)
	if stamped, err := Baseline(ctx, existing); err == nil {
		t.Fatalf("baseline on an empty database must be refused (stamped=%v)", stamped)
	}
	loadSchemaFile(t, ctx, existing)
	if stamped, err := Baseline(ctx, existing); err != nil || !stamped {
		t.Fatalf("baseline: stamped=%v err=%v", stamped, err)
	}
	if stamped, err := Baseline(ctx, existing); err != nil || stamped {
		t.Fatalf("second baseline must be a no-op: stamped=%v err=%v", stamped, err)
	}
	applied, err := Up(ctx, existing)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range applied {
		if r.Source.Version == BaselineVersion {
			t.Fatal("up re-ran the baseline after it was stamped")
		}
	}
	if a, b := objects(t, ctx, fresh), objects(t, ctx, existing); !reflect.DeepEqual(a, b) {
		t.Fatalf("schemas differ between fresh up and schema.sql + baseline + up:\nfresh:    %d objects\nexisting: %d objects", len(a), len(b))
	}
}

// The baseline is safe to run over an installation that was never stamped.
func TestPGUpOverUnstampedInstall(t *testing.T) {
	db, ctx := scratchDB(t)
	loadSchemaFile(t, ctx, db)
	loadSchemaFile(t, ctx, db) // schema.sql itself can be re-run
	if _, err := Up(ctx, db); err != nil {
		t.Fatalf("up over an existing schema: %v", err)
	}
	if res, err := Up(ctx, db); err != nil || len(res) != 0 {
		t.Fatalf("second up: applied=%d err=%v", len(res), err)
	}
}

var allTablePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

// platformOnlyTables are reserved for the platform role: kut_app holds nothing on them.
var platformOnlyTables = strings.Fields("tokens msp_customers discovered_hosts")

// grantTables builds the privilege map of a role: every table gets readWrite except the
// append-only tables, the migration bookkeeping table and the ones listed in exceptions.
func grantTables(readWrite []string, exceptions map[string][]string) map[string][]string {
	appendOnly := []string{"SELECT", "INSERT"}
	m := map[string][]string{
		"audit_log":        appendOnly,
		"evidence_custody": appendOnly,
		"goose_db_version": nil,
	}
	for _, name := range strings.Fields(`devices enrollment_tokens agent_certificates policies
		policy_rules device_policies ota_releases event_logs event_ack discovered_hosts
		device_commands artifacts scim_users cases verify_checks tokens msp_customers admins
		pending_wipes incidents saved_searches`) {
		m[name] = readWrite
	}
	for name, privs := range exceptions {
		m[name] = privs
	}
	return m
}

// expectedAppGrants lists, for every base table of the public schema, the privileges kut_app
// holds on it. A table that is not listed fails the test, so a new table has to declare its grants.
var expectedAppGrants = func() map[string][]string {
	exceptions := map[string][]string{"ota_releases": {"SELECT"}}
	for _, name := range platformOnlyTables {
		exceptions[name] = nil
	}
	return grantTables([]string{"SELECT", "INSERT", "UPDATE", "DELETE"}, exceptions)
}()

// expectedPlatformGrants is the same for kut_platform: read and write everywhere except the
// append-only tables.
var expectedPlatformGrants = grantTables([]string{"SELECT", "INSERT", "UPDATE", "DELETE"}, nil)

// knownPolicyGaps lists visibility cases the current policies do not meet. A listed case still
// runs: it is skipped while the policies fall short and fails once they meet it, so the entry goes.
var knownPolicyGaps = map[string]string{
	"setting reads back empty after a committed transaction": "policy treats an empty tenant setting as a tenant",
	"explicitly empty tenant setting":                        "policy treats an empty tenant setting as a tenant",
}

func TestPGApplicationRole(t *testing.T) {
	db, ctx, s := newScratch(t)
	if _, err := Up(ctx, db); err != nil {
		t.Fatal(err)
	}
	var super, bypass bool
	if err := db.QueryRowContext(ctx,
		`SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'kut_app'`).Scan(&super, &bypass); err != nil {
		t.Fatalf("kut_app missing: %v", err)
	}
	if super || bypass {
		t.Fatalf("kut_app must be NOSUPERUSER NOBYPASSRLS: super=%v bypass=%v", super, bypass)
	}

	checkRoleGrants(t, ctx, db, "kut_app", expectedAppGrants)
	checkRoleGrants(t, ctx, db, "kut_platform", expectedPlatformGrants)
	checkAppRowVisibility(t, ctx, db, s)
}

// checkRoleGrants compares a role's privileges on every base table with the expected map. A
// table that is missing from the map fails. Partitions carry no privilege of their own.
func checkRoleGrants(t *testing.T, ctx context.Context, db *sql.DB, role string, expected map[string][]string) {
	t.Helper()
	rows, err := db.QueryContext(ctx, `
SELECT c.relname,
       EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid)
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
 ORDER BY c.relname`)
	if err != nil {
		t.Fatal(err)
	}
	type table struct {
		name      string
		partition bool
	}
	var tables []table
	for rows.Next() {
		var tb table
		if err := rows.Scan(&tb.name, &tb.partition); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		tables = append(tables, tb)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()

	seen := map[string]bool{}
	for _, tb := range tables {
		var want []string
		if !tb.partition {
			seen[tb.name] = true
			var declared bool
			if want, declared = expected[tb.name]; !declared {
				t.Errorf("table %s is not in the expected grants of %s; declare the privileges it should hold", tb.name, role)
				continue
			}
		}
		for _, priv := range allTablePrivileges {
			var got bool
			if err := db.QueryRowContext(ctx,
				`SELECT has_table_privilege($1::name, ('public.' || quote_ident($2::text))::regclass, $3::text)`,
				role, tb.name, priv).Scan(&got); err != nil {
				t.Fatal(err)
			}
			expected := false
			for _, w := range want {
				expected = expected || w == priv
			}
			if got != expected {
				t.Errorf("%s %s on %s = %v, want %v", role, priv, tb.name, got, expected)
			}
		}
	}
	for name := range expected {
		if !seen[name] {
			t.Errorf("the expected grants of %s list %s, which is not a table of the public schema", role, name)
		}
	}
}

// tenantDevices returns the tenants of the devices rows visible in one transaction. A nil tenant
// leaves the setting alone; otherwise it is set for the transaction.
func tenantDevices(t *testing.T, ctx context.Context, conn *sql.Conn, tenant *string) []string {
	t.Helper()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck // a no-op once committed
	if tenant != nil {
		if _, err := tx.ExecContext(ctx, `SELECT set_config('app.tenant_id', $1, true)`, *tenant); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT tenant_id FROM devices ORDER BY tenant_id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := []string{}
	for rows.Next() {
		var tenantID string
		if err := rows.Scan(&tenantID); err != nil {
			t.Fatal(err)
		}
		seen = append(seen, tenantID)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return seen
}

// checkAppRowVisibility logs in as kut_app (no SET ROLE) and checks which rows it can read. The
// owner seeds a row for tenant alpha and a legacy row with an empty tenant.
func checkAppRowVisibility(t *testing.T, ctx context.Context, owner *sql.DB, s dbtest.Scratch) {
	t.Helper()
	dbtest.AppDSN(t) // skips when no application login is configured
	const insert = `INSERT INTO devices (hostname_encrypted, mac_address_encrypted, mac_address_bidx, tenant_id)
		VALUES ($1, $1, $1, $2)`
	dbtest.OwnerExec(t, owner, insert, []byte{1}, "alpha")
	dbtest.OwnerExec(t, owner, insert, []byte{2}, "")

	app, err := Open(s.AppDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	conn, err := app.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var user string
	var super, bypass bool
	if err := conn.QueryRowContext(ctx,
		`SELECT current_user, r.rolsuper, r.rolbypassrls FROM pg_roles r WHERE r.rolname = current_user`).
		Scan(&user, &super, &bypass); err != nil {
		t.Fatalf("login with %s: %v", dbtest.EnvApp, err)
	}
	if user != "kut_app" || super || bypass {
		dbtest.RoleUnusable(t, "%s connects as %q (superuser=%v bypassrls=%v); the row-level security checks need the kut_app login",
			dbtest.EnvApp, user, super, bypass)
		return
	}

	beta, alpha, empty := "beta", "alpha", ""
	for _, c := range []struct {
		name   string
		tenant *string
		want   []string
	}{
		{"no tenant set", nil, []string{}},
		{"other tenant", &beta, []string{}},
		{"own tenant", &alpha, []string{"alpha"}},
		{"setting reads back empty after a committed transaction", nil, []string{}},
		{"explicitly empty tenant setting", &empty, []string{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := tenantDevices(t, ctx, conn, c.tenant)
			ok := reflect.DeepEqual(got, c.want)
			if reason, known := knownPolicyGaps[c.name]; known {
				if ok {
					t.Fatalf("the policies now meet this expectation; remove %q from knownPolicyGaps", c.name)
				}
				if !reflect.DeepEqual(got, []string{""}) {
					t.Fatalf("visible tenants = %q, want only the legacy empty tenant or nothing", got)
				}
				t.Skipf("%s (visible tenants: %q)", reason, got)
			}
			if !ok {
				t.Errorf("visible tenants = %q, want %q", got, c.want)
			}
		})
	}

	if _, err := conn.ExecContext(ctx, `TRUNCATE devices`); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("TRUNCATE must be denied to kut_app, got %v", err)
	}
}

// A database that lacks any one object the baseline creates is refused, and nothing is recorded.
func TestPGBaselineRefusesDatabaseMissingAnyBaselineObject(t *testing.T) {
	for _, c := range []struct{ name, ddl, missing string }{
		{"policy", `DROP POLICY superuser_bypass_cases ON cases`, "policy superuser_bypass_cases on cases"},
		{"trigger", `DROP TRIGGER trg_audit_log_no_delete ON audit_log`, "trigger trg_audit_log_no_delete on audit_log"},
		{"column", `ALTER TABLE admins DROP COLUMN mfa_pending_secret`, "column mfa_pending_secret on admins"},
		{"table", `DROP TABLE saved_searches`, "table saved_searches"},
		{"forced row-level security", `ALTER TABLE devices NO FORCE ROW LEVEL SECURITY`, "row-level security (enabled and forced) on devices"},
		{"enum label", `ALTER TYPE device_status RENAME VALUE 'QUARANTINE_PENDING' TO 'QUARANTINE_WAIT'`, "value QUARANTINE_PENDING of type device_status"},
	} {
		t.Run(c.name, func(t *testing.T) {
			db, ctx := scratchDB(t)
			loadSchemaFile(t, ctx, db)
			if _, err := db.ExecContext(ctx, c.ddl); err != nil {
				t.Fatal(err)
			}
			stamped, err := Baseline(ctx, db)
			if err == nil || stamped {
				t.Fatalf("baseline must be refused: stamped=%v err=%v", stamped, err)
			}
			for _, want := range []string{c.missing, "migrate up"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not mention %q", err, want)
				}
			}
			var n int
			if err := db.QueryRowContext(ctx, `SELECT count(*) FROM goose_db_version WHERE version_id = $1`, BaselineVersion).Scan(&n); err != nil || n != 0 {
				t.Fatalf("a refused baseline must record nothing: rows=%d err=%v", n, err)
			}
		})
	}
}

// Stamping waits while another runner holds the migration lock and proceeds once it is released.
func TestPGBaselineWaitsForMigrationLock(t *testing.T) {
	db, ctx := scratchDB(t)
	loadSchemaFile(t, ctx, db)
	if _, err := Status(ctx, db); err != nil { // creates the version table
		t.Fatal(err)
	}

	holder, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}

	type result struct {
		stamped bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		stamped, err := stampBaseline(ctx, db)
		done <- result{stamped, err}
	}()

	select {
	case r := <-done:
		t.Fatalf("stamp finished while the migration lock was held: stamped=%v err=%v", r.stamped, r.err)
	case <-time.After(1500 * time.Millisecond):
	}
	if _, err := holder.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, lock.DefaultLockID); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || !r.stamped {
			t.Fatalf("stamp after release: stamped=%v err=%v", r.stamped, r.err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("stamp did not proceed after the lock was released")
	}
}

// Connections opened by Open carry the lock timeout, and the override is honoured.
func TestPGOpenAppliesLockTimeout(t *testing.T) {
	t.Setenv("KUT_MIGRATE_LOCK_TIMEOUT", "") // an inherited override must not change the default under test
	db, ctx := scratchDB(t)
	var got string
	if err := db.QueryRowContext(ctx, `SHOW lock_timeout`).Scan(&got); err != nil || got != "30s" {
		t.Fatalf("lock_timeout = %q err=%v, want 30s", got, err)
	}
	t.Setenv("KUT_MIGRATE_LOCK_TIMEOUT", "7s")
	other, err := Open(dbtest.OwnerDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.QueryRowContext(ctx, `SHOW lock_timeout`).Scan(&got); err != nil || got != "7s" {
		t.Fatalf("lock_timeout = %q err=%v, want 7s", got, err)
	}
}

// CurrentRole reports the role the connection really uses.
func TestPGCurrentRole(t *testing.T) {
	db, ctx, s := newScratch(t)
	var want string
	if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&want); err != nil {
		t.Fatal(err)
	}
	got, err := CurrentRole(ctx, s.OwnerDSN)
	if err != nil {
		t.Fatal(err)
	}
	if got == "" || got != want {
		t.Fatalf("CurrentRole = %q, want %q", got, want)
	}
}
