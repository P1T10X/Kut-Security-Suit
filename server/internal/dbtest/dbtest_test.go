package dbtest

import "testing"

func TestWithDatabaseKeepsCredentialsAndOptions(t *testing.T) {
	got, err := WithDatabase("postgres://kut_app:pw@db.example:5432/kut?sslmode=disable", "scratch_1")
	if err != nil {
		t.Fatal(err)
	}
	if want := "postgres://kut_app:pw@db.example:5432/scratch_1?sslmode=disable"; got != want {
		t.Fatalf("WithDatabase = %q, want %q", got, want)
	}
}
