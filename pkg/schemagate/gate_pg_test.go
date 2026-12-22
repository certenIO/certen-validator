package schemagate

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lib/pq"

	schema "github.com/certen/independant-validator/db"
)

func testServer(t *testing.T) string {
	t.Helper()
	base := strings.TrimSpace(os.Getenv("CERTEN_TEST_DB"))
	if base == "" {
		t.Fatal("CERTEN_TEST_DB is required: this test runs against PostgreSQL (a skipped gate is not a green gate)")
	}
	return base
}

func randomName(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + hex.EncodeToString(b)
}

// throwaway creates an empty database on the test server and returns its URL; it is dropped when the test ends.
func throwaway(t *testing.T) string {
	t.Helper()
	base := testServer(t)
	admin, err := sql.Open("postgres", base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	name := randomName("gate_")
	if _, err := admin.Exec("CREATE DATABASE " + pq.QuoteIdentifier(name)); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP DATABASE IF EXISTS " + pq.QuoteIdentifier(name) + " WITH (FORCE)") })
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func open(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.Ping(); err != nil {
		t.Fatal(err)
	}
	return db
}

// state is everything a write of the schema would change: the history rows and the catalog fingerprint of every table,
// column, index, constraint, function and trigger.
type state struct{ history, fingerprint string }

func snapshot(t *testing.T, db *sql.DB) state {
	t.Helper()
	var exists bool
	if err := db.QueryRow("SELECT to_regclass('public.certen_schema_history') IS NOT NULL").Scan(&exists); err != nil {
		t.Fatal(err)
	}
	var s state
	if exists {
		if err := db.QueryRow("SELECT coalesce(string_agg(version||':'||sha256||':'||applied_by, ',' ORDER BY version), '') FROM public.certen_schema_history").Scan(&s.history); err != nil {
			t.Fatal(err)
		}
	} else {
		s.history = "<no history table>"
	}
	fp, err := (schema.Runner{DB: db}).Fingerprint(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	s.fingerprint = fp
	return s
}

// migrated returns a database the owner has brought to this catalog's latest version (here with the same runner the owner
// uses, as test setup), and that version.
func migrated(t *testing.T) (string, *sql.DB, string) {
	t.Helper()
	dsn := throwaway(t)
	db := open(t, dsn)
	if err := (schema.Runner{DB: db}).Up(context.Background(), "owner-in-test"); err != nil {
		t.Fatalf("set up the owner's schema: %v", err)
	}
	latest, err := schema.LatestVersion()
	if err != nil {
		t.Fatal(err)
	}
	return dsn, db, latest
}

func TestCheckStartsOnTheCurrentSchemaAndWritesNothing(t *testing.T) {
	_, db, latest := migrated(t)
	before := snapshot(t, db)
	got, err := Check(context.Background(), db)
	if err != nil || got != latest {
		t.Fatalf("current schema: Check = %q, %v; want %q, nil", got, err, latest)
	}
	if after := snapshot(t, db); after != before {
		t.Fatalf("Check changed the database:\nbefore %+v\nafter  %+v", before, after)
	}
}

func TestCheckRefusesAnOlderSchemaAndWritesNothing(t *testing.T) {
	_, db, latest := migrated(t)
	if _, err := db.Exec("DELETE FROM public.certen_schema_history WHERE version = $1", latest); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, db)
	_, err := Check(context.Background(), db)
	if err == nil || !strings.Contains(err.Error(), "older than required migration "+latest) {
		t.Fatalf("schema one migration behind: Check gave %v, want a refusal naming %s", err, latest)
	}
	if after := snapshot(t, db); after != before {
		t.Fatalf("Check changed the database:\nbefore %+v\nafter  %+v", before, after)
	}
}

func TestCheckRefusesAnAlteredMigration(t *testing.T) {
	_, db, _ := migrated(t)
	if _, err := db.Exec("UPDATE public.certen_schema_history SET sha256 = repeat('0', 64) WHERE version = '00031'"); err != nil {
		t.Fatal(err)
	}
	if _, err := Check(context.Background(), db); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("altered 00031: Check gave %v, want a checksum refusal", err)
	}
}

// On an empty database the old start path (MIGRATE_ON_START, schemamigrate, migrate up) created the history table and
// applied the catalog. Check refuses and leaves the database empty.
func TestCheckRefusesAnEmptyDatabaseAndCreatesNothing(t *testing.T) {
	db := open(t, throwaway(t))
	before := snapshot(t, db)
	if _, err := Check(context.Background(), db); err == nil || !strings.Contains(err.Error(), "schema history unavailable") {
		t.Fatalf("empty database: Check gave %v, want a refusal", err)
	}
	if after := snapshot(t, db); after != before {
		t.Fatalf("Check changed an empty database:\nbefore %+v\nafter  %+v", before, after)
	}
}

// The validator's login needs no right to write the schema: a role that can only read certen_schema_history passes Check.
func TestCheckNeedsOnlyTheRightToReadTheHistory(t *testing.T) {
	dsn, db, latest := migrated(t)
	role := randomName("gate_ro_")
	pass := randomName("p")
	for _, q := range []string{
		"CREATE ROLE " + pq.QuoteIdentifier(role) + " LOGIN PASSWORD " + pq.QuoteLiteral(pass),
		"REVOKE CREATE ON SCHEMA public FROM PUBLIC",
		"GRANT USAGE ON SCHEMA public TO " + pq.QuoteIdentifier(role),
		"GRANT SELECT ON public.certen_schema_history TO " + pq.QuoteIdentifier(role),
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() {
		admin, err := sql.Open("postgres", testServer(t))
		if err == nil {
			_, _ = db.Exec("REVOKE ALL ON public.certen_schema_history FROM " + pq.QuoteIdentifier(role))
			_, _ = db.Exec("REVOKE ALL ON SCHEMA public FROM " + pq.QuoteIdentifier(role))
			db.Close()
			_, _ = admin.Exec("DROP ROLE IF EXISTS " + pq.QuoteIdentifier(role))
			admin.Close()
		}
	})
	u, _ := url.Parse(dsn)
	u.User = url.UserPassword(role, pass)
	ro := open(t, u.String())
	if got, err := Check(context.Background(), ro); err != nil || got != latest {
		t.Fatalf("read-only role: Check = %q, %v", got, err)
	}
	// The near miss: the same role cannot write, so a gate that wrote would have failed here.
	if _, err := ro.Exec("CREATE TABLE public.gate_probe (x int)"); err == nil {
		t.Fatal("the read-only role could create a table: this test would not notice a writing gate")
	}
}

// buildSchemamigrate builds cmd/schemamigrate of this repository once per test binary.
func buildSchemamigrate(t *testing.T) string {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "schemamigrate")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", exe, "./cmd/schemamigrate")
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/schemamigrate: %v\n%s", err, out)
	}
	return exe
}

// The validator image's schemamigrate is the container every validator waits for (compose: schema-migrate,
// service_completed_successfully). It is run exactly as compose runs it, and it only verifies.
func TestTheSchemamigrateCommandOnlyVerifies(t *testing.T) {
	exe := buildSchemamigrate(t)
	run := func(dsn string) (string, error) {
		cmd := exec.Command(exe, "-applied-by", "deploy")
		cmd.Env = append(os.Environ(), "DATABASE_URL="+dsn)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	emptyDSN := throwaway(t)
	empty := open(t, emptyDSN)
	before := snapshot(t, empty)
	if out, err := run(emptyDSN); err == nil {
		t.Errorf("empty database: schemamigrate exited 0, want a refusal\n%s", out)
	}
	if after := snapshot(t, empty); after != before {
		t.Errorf("empty database: schemamigrate wrote:\nbefore %+v\nafter  %+v", before, after)
	}

	oldDSN, old, latest := migrated(t)
	if _, err := old.Exec("DELETE FROM public.certen_schema_history WHERE version = $1", latest); err != nil {
		t.Fatal(err)
	}
	before = snapshot(t, old)
	if out, err := run(oldDSN); err == nil {
		t.Errorf("older schema: schemamigrate exited 0, want a refusal\n%s", out)
	}
	if after := snapshot(t, old); after != before {
		t.Errorf("older schema: schemamigrate wrote:\nbefore %+v\nafter  %+v", before, after)
	}

	curDSN, cur, _ := migrated(t)
	before = snapshot(t, cur)
	if out, err := run(curDSN); err != nil {
		t.Errorf("current schema: schemamigrate failed: %v\n%s", err, out)
	}
	if after := snapshot(t, cur); after != before {
		t.Errorf("current schema: schemamigrate wrote:\nbefore %+v\nafter  %+v", before, after)
	}
}
