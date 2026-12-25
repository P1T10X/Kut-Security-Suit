// Package dbtest holds the helpers shared by tests that run against a real PostgreSQL. A test
// skips when the connection string it needs is unset. KUT_DATABASE_URL doubles as the owner
// URL when KUT_TEST_OWNER_DATABASE_URL is not set.
package dbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" database/sql driver
)

// Environment variables: the owner role (migrations, seeding, scratch databases), the
// application login under test and, for tests that create privileged throwaway roles, a
// superuser.
const (
	EnvOwner = "KUT_TEST_OWNER_DATABASE_URL"
	EnvApp   = "KUT_DATABASE_URL"
	EnvSuper = "KUT_TEST_SUPERUSER_DATABASE_URL"
)

func fromEnv(t testing.TB, keys ...string) string {
	t.Helper()
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	t.Skipf("%s not set; PostgreSQL test skipped", strings.Join(keys, " or "))
	return ""
}

// OwnerDSN returns the owner connection string, or skips the test.
func OwnerDSN(t testing.TB) string { t.Helper(); return fromEnv(t, EnvOwner, EnvApp) }

// AppDSN returns the application login connection string, or skips the test.
func AppDSN(t testing.TB) string { t.Helper(); return fromEnv(t, EnvApp) }

// SuperDSN returns the superuser connection string. A test that needs it, for example to create
// a role with BYPASSRLS, skips locally and fails under CI when it is missing.
func SuperDSN(t testing.TB) string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(EnvSuper))
	if v == "" {
		RoleUnusable(t, "%s not set; this test needs a superuser connection", EnvSuper)
	}
	return v
}

// WithDatabase returns dsn pointed at another database of the same server.
func WithDatabase(dsn, name string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil {
		return "", err
	}
	u.Path = "/" + name
	return u.String(), nil
}

// OwnerExec runs a statement on an owner connection and fails the test if it errors.
func OwnerExec(t testing.TB, db *sql.DB, query string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, query, args...); err != nil {
		t.Fatalf("owner statement failed: %v\n%s", err, query)
	}
}

// RoleUnusable reports that the connection under test is not the role the test needs. A local
// run skips the test; under CI it fails, because a skip there would hide the check the job runs.
func RoleUnusable(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv("CI") == "true" {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// Scratch is an empty database created for one test and dropped when it ends.
type Scratch struct {
	Name     string
	OwnerDSN string // the scratch database as the owner role
	AppDSN   string // the scratch database as the application login
}

// NewScratch creates a scratch database owned by the owner role and registers its removal.
func NewScratch(t testing.TB) Scratch {
	t.Helper()
	ownerDSN := OwnerDSN(t)
	admin, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })

	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	name := "kut_mig_" + hex.EncodeToString(b)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatalf("create scratch database: %v", err)
	}
	t.Cleanup(func() { dropScratch(t, admin, name) })

	s := Scratch{Name: name}
	if s.OwnerDSN, err = WithDatabase(ownerDSN, name); err != nil {
		t.Fatal(err)
	}
	if app := strings.TrimSpace(os.Getenv(EnvApp)); app != "" {
		if s.AppDSN, err = WithDatabase(app, name); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// dropScratch removes a scratch database. A session of another role, such as a lingering
// application login, cannot be terminated by the owner, so the drop is retried briefly and a
// final failure is logged rather than hidden.
func dropScratch(t testing.TB, admin *sql.DB, name string) {
	var err error
	for i := 0; i < 5; i++ {
		if _, err = admin.ExecContext(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`); err == nil {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("drop scratch database %s: %v", name, err)
}
