package schemagate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	schema "github.com/certen/independant-validator/db"
	"github.com/certen/independant-validator/pkg/envvar"
)

func TestMigrateOnStartIsRefusedAndTheDefaultVerifies(t *testing.T) {
	if err := StartMode(false); err != nil {
		t.Fatalf("the default (verify) was refused: %v", err)
	}
	if err := StartMode(true); !errors.Is(err, ErrMigrateOnStart) {
		t.Fatalf("MIGRATE_ON_START=true gave %v, want ErrMigrateOnStart", err)
	}
}

func TestOnlyReadOnlyMigrateSubcommandsAreAdmitted(t *testing.T) {
	for _, args := range [][]string{{"verify"}, {"verify", "--require", "00031"}, {"fingerprint"}, {"catalog"}, {"adopt", "--dry-run"}} {
		if err := Subcommand(args); err != nil {
			t.Errorf("migrate %v was refused: %v", args, err)
		}
	}
	for _, args := range [][]string{{"up"}, {"adopt"}, {"data", "backfill"}} {
		if err := Subcommand(args); !errors.Is(err, ErrWriteRefused) {
			t.Errorf("migrate %v gave %v, want ErrWriteRefused", args, err)
		}
	}
	for _, args := range [][]string{nil, {"down"}} {
		if err := Subcommand(args); err == nil || errors.Is(err, ErrWriteRefused) {
			t.Errorf("migrate %v gave %v, want an unknown-subcommand error", args, err)
		}
	}
}

// writerMethods are the schema.Runner methods that write the schema or its history.
var writerMethods = map[string]bool{"Up": true, "Adopt": true, "Data": true}

// schemaWriters lists every call of a writing Runner method in a non-test Go file that imports the schema package. The
// schema package itself (db/) is the owner's runner, kept byte-equal to certen-proofs-service's lifted copy, and is not
// scanned; nothing outside it may call its writers.
func schemaWriters(name string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	local := ""
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if p == "github.com/certen/independant-validator/db" {
			local = "schema"
			if im.Name != nil {
				local = im.Name.Name
			}
		}
	}
	if local == "" {
		return nil, nil
	}
	// Every selector of a writing method counts, called or not: a method value (up := runner.Up) or a method expression
	// (schema.Runner.Up) reaches the same writer as a call.
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok && writerMethods[s.Sel.Name] {
			out = append(out, fmt.Sprintf("%s:%d %s", name, fset.Position(s.Sel.Pos()).Line, s.Sel.Name))
		}
		return true
	})
	return out, nil
}

// ddl matches a string that changes the schema or its rights.
var ddl = regexp.MustCompile(`(?i)\b(CREATE|ALTER|DROP)\s+(TABLE|INDEX|UNIQUE\s+INDEX|SCHEMA|FUNCTION|PROCEDURE|TRIGGER|VIEW|MATERIALIZED\s+VIEW|TYPE|SEQUENCE|EXTENSION|ROLE|DATABASE|POLICY|OR\s+REPLACE)\b|\b(GRANT|REVOKE)\b[^;]*\bON\b|\b(?-i:TRUNCATE)\s+(TABLE\s+|ONLY\s+)?["a-z_]|\bCOMMENT\s+ON\b`)

// ddlAllowed are the files outside db/ whose DDL text is not the validator's: each with the reason.
var ddlAllowed = map[string]string{
	"internal/testdb/testdb.go": "creates a per-package test database; imported only by tests",
}

// ddlLiterals lists every string literal of a Go file that holds schema-changing SQL. Raw SQL sent through any handle
// (db.Exec("ALTER TABLE ...")) writes the schema as surely as a Runner method.
func ddlLiterals(name string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		v, err := strconv.Unquote(lit.Value)
		if err == nil && ddl.MatchString(v) {
			out = append(out, fmt.Sprintf("%s:%d DDL %q", name, fset.Position(lit.Pos()).Line, ddl.FindString(v)))
		}
		return true
	})
	return out, nil
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repository root not found at %s: %v", root, err)
	}
	return root
}

// anotherRepository says that a folder directly under the root holds the Go module of another repository: CI checks
// certen-proofs-service out there (schema.yml). What the scans leave out of this repository is named in them.
func anotherRepository(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == "." || strings.ContainsRune(rel, filepath.Separator) {
		return false
	}
	name := func(dir string) string {
		b, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
		line, _, _ := strings.Cut(string(b), "\n")
		return strings.TrimSpace(strings.TrimPrefix(line, "module "))
	}
	module := name(dir)
	return module != "" && !strings.HasPrefix(module+"/", name(root)+"/")
}

// No code of the validator - its main, its commands, its packages - calls a Runner method that writes the schema.
func TestNoValidatorCodeWritesTheSchema(t *testing.T) {
	root := repoRoot(t)
	var found []string
	scanned := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(strings.TrimPrefix(p, root))
		if d.IsDir() {
			if anotherRepository(root, p) {
				return filepath.SkipDir
			}
			switch strings.TrimPrefix(rel, "/") {
			case "db", ".git", "accumulate-lite-client-2", "vendor", "node_modules":
				return filepath.SkipDir
			}
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(rel, "/")
		w, err := schemaWriters(name, b)
		if err != nil {
			return err
		}
		scanned++
		found = append(found, w...)
		o, err := outsideDB(name, filepath.Dir(p), b)
		if err != nil {
			return err
		}
		found = append(found, o...)
		if _, ok := ddlAllowed[name]; !ok {
			d, err := ddlLiterals(name, b)
			if err != nil {
				return err
			}
			found = append(found, d...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 200 {
		t.Fatalf("only %d Go files were scanned: the walk is not reading the repository", scanned)
	}
	for _, f := range found {
		t.Errorf("writes the shared schema: %s", f)
	}
}

func TestOnlyAnotherRepositoryIsLeftOut(t *testing.T) {
	root := t.TempDir()
	const own = "github.com/certen/independant-validator"
	for dir, module := range map[string]string{".": own, "certen-proofs-service": "github.com/certen/proofs-service", "genesis": own + "/genesis",
		"pkg/other": "example.com/other", "certen-contracts/kit": "certen.dev/kit", "likewise": own + "-tools"} {
		if err := errors.Join(os.MkdirAll(filepath.Join(root, dir), 0o755), os.WriteFile(filepath.Join(root, dir, "go.mod"), []byte("module "+module+"\r\n\ngo 1.25\n"), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	for dir, want := range map[string]bool{".": false, "certen-proofs-service": true, "likewise": true, "genesis": false, "pkg": false, "pkg/other": false,
		"certen-contracts": false, "certen-contracts/kit": false} {
		if got := anotherRepository(root, filepath.Join(root, dir)); got != want {
			t.Errorf("%s: %v", dir, got)
		}
	}
}

func TestTheWriterScanFindsAPlantedWriter(t *testing.T) {
	planted := []byte("package main\n\nimport s \"github.com/certen/independant-validator/db\"\n\nfunc f(r s.Runner) { _ = r.Verify(nil, \"\"); _ = r.Up(nil, \"x\") }\n")
	got, err := schemaWriters("planted.go", planted)
	if err != nil || len(got) != 1 || !strings.HasSuffix(got[0], " Up") {
		t.Fatalf("planted writer: got %v, %v", got, err)
	}
	other := []byte("package main\n\nfunc f(x interface{ Up() }) { x.Up() }\n")
	if got, _ := schemaWriters("other.go", other); len(got) != 0 {
		t.Fatalf("a file without the schema import was reported: %v", got)
	}
	value := []byte("package main\n\nimport \"github.com/certen/independant-validator/db\"\n\nfunc f(r schema.Runner) { up := r.Up; _ = up; _ = schema.Runner.Adopt }\n")
	if got, _ := schemaWriters("value.go", value); len(got) != 2 {
		t.Fatalf("a method value and a method expression: got %v, want both", got)
	}
	for _, src := range []string{
		"db.Exec(\"ALTER TABLE t ADD COLUMN x int\")", "db.Exec(`create index i on t (x)`)", "db.Exec(\"DROP TABLE t\")",
		"db.Exec(\"GRANT SELECT ON t TO r\")", "db.Exec(\"TRUNCATE TABLE t\")", "db.Exec(\"CREATE OR REPLACE FUNCTION f() RETURNS int AS 'select 1' LANGUAGE sql\")",
	} {
		got, err := ddlLiterals("ddl.go", []byte("package main\n\nfunc f() { "+src+" }\n"))
		if err != nil || len(got) != 1 {
			t.Errorf("planted DDL %s: got %v, %v", src, got, err)
		}
	}
	for _, src := range []string{"log.Print(\"create the table later\")", "db.Query(\"SELECT 1 FROM t WHERE x = 'DROP'\")", "db.Exec(\"UPDATE t SET x = 1\")"} {
		if got, _ := ddlLiterals("ok.go", []byte("package main\n\nfunc f() { "+src+" }\n")); len(got) != 0 {
			t.Errorf("not DDL, reported: %s -> %v", src, got)
		}
	}
}

// catalogFile is one migration file: its name (version and slug, which fixes the order) and the SHA-256 of its bytes.
type catalogFile struct{ Name, SHA256 string }

func readCatalogDir(dir string) ([]catalogFile, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.sql"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []catalogFile
	for _, n := range names {
		b, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		out = append(out, catalogFile{filepath.Base(n), hex.EncodeToString(sum[:])})
	}
	return out, nil
}

// compareWithOwner returns every way this catalog differs from the owner's. The owner may be ahead (a migration it applies
// first, before this repository copies it); this catalog may not hold a file the owner lacks, nor differ in a name, an
// order or a byte.
func compareWithOwner(mine, owner []catalogFile) []string {
	var bad []string
	if len(mine) == 0 || len(owner) == 0 {
		return []string{fmt.Sprintf("empty catalog: %d here, %d at the owner", len(mine), len(owner))}
	}
	for i, m := range mine {
		if i >= len(owner) {
			bad = append(bad, fmt.Sprintf("%s is not in the owner's catalog: the validator would demand a schema nobody applies", m.Name))
			continue
		}
		o := owner[i]
		if m.Name != o.Name {
			bad = append(bad, fmt.Sprintf("position %d: %s here, %s at the owner", i, m.Name, o.Name))
			continue
		}
		if m.SHA256 != o.SHA256 {
			bad = append(bad, fmt.Sprintf("%s: SHA-256 %s here, %s at the owner", m.Name, m.SHA256, o.SHA256))
		}
	}
	return bad
}

// ProofsServiceEnv names a checkout of certen-proofs-service; its lift/db/migrations is the owner's catalog.
const ProofsServiceEnv = "CERTEN_PROOFS_SERVICE_DIR"

// The catalog here is the owner's, file for file, byte for byte, in the same order.
func TestCatalogIsTheProofsServiceCatalog(t *testing.T) {
	dir := strings.TrimSpace(os.Getenv(ProofsServiceEnv))
	if dir == "" {
		t.Fatalf("%s is required: it names a checkout of certen-proofs-service, the owner of the schema (a skipped gate is not a green gate)", ProofsServiceEnv)
	}
	owner, err := readCatalogDir(filepath.Join(dir, "lift", "db", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	mine, err := readCatalogDir(filepath.Join(repoRoot(t), "db", "migrations"))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range compareWithOwner(mine, owner) {
		t.Error(b)
	}
	// What the binary embeds is what the files hold.
	embedded, err := schema.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	if len(embedded) != len(mine) {
		t.Fatalf("the binary embeds %d migrations, the directory holds %d", len(embedded), len(mine))
	}
	for i, m := range embedded {
		if m.Name != mine[i].Name || hex.EncodeToString(m.SHA256[:]) != mine[i].SHA256 {
			t.Errorf("embedded %s differs from the file %s", m.Name, mine[i].Name)
		}
	}
	// T-44: a catalog that holds every owner migration holds the owner's fingerprints too, one per reviewed PostgreSQL major
	// and the baseline, file for file and byte for byte.
	if len(mine) == len(owner) {
		for _, b := range compareFingerprints(filepath.Join(repoRoot(t), "db"), filepath.Join(dir, "lift", "db")) {
			t.Error(b)
		}
	}
	t.Logf("%d migrations here equal the owner's first %d (owner holds %d)", len(mine), len(mine), len(owner))
}

// compareFingerprints returns every way the *.fingerprint files of two catalog directories differ: a name on one side only,
// a different byte, or none at all.
func compareFingerprints(mineDir, ownerDir string) []string {
	read := func(dir string) (map[string]string, error) {
		names, err := filepath.Glob(filepath.Join(dir, "*.fingerprint"))
		out := map[string]string{}
		for _, n := range names {
			b, rerr := os.ReadFile(n)
			if rerr != nil {
				return nil, rerr
			}
			sum := sha256.Sum256(b)
			out[filepath.Base(n)] = hex.EncodeToString(sum[:])
		}
		return out, err
	}
	mine, err := read(mineDir)
	if err != nil {
		return []string{err.Error()}
	}
	owner, err := read(ownerDir)
	if err != nil {
		return []string{err.Error()}
	}
	if len(mine) == 0 || len(owner) == 0 {
		return []string{fmt.Sprintf("no fingerprint files: %d here, %d at the owner", len(mine), len(owner))}
	}
	var bad []string
	for n, sum := range owner {
		if m, ok := mine[n]; !ok {
			bad = append(bad, fmt.Sprintf("fingerprint %s is the owner's only", n))
		} else if m != sum {
			bad = append(bad, fmt.Sprintf("fingerprint %s: SHA-256 %s here, %s at the owner", n, m, sum))
		}
	}
	for n := range mine {
		if _, ok := owner[n]; !ok {
			bad = append(bad, fmt.Sprintf("fingerprint %s is not in the owner's catalog", n))
		}
	}
	sort.Strings(bad)
	return bad
}

func TestFingerprintComparisonReportsEachDrift(t *testing.T) {
	files := map[string]string{"schema.fingerprint": "aa\n", "schema.pg16.fingerprint": "bb\n", "baseline.fingerprint": "cc\n"}
	write := func(t *testing.T, f map[string]string) string {
		dir := t.TempDir()
		for n, b := range f {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	owner := write(t, files)
	if bad := compareFingerprints(write(t, files), owner); len(bad) != 0 {
		t.Fatalf("equal fingerprints were reported: %v", bad)
	}
	for name, tc := range map[string]struct {
		change func(map[string]string)
		want   string
	}{
		"a changed byte":         {func(f map[string]string) { f["schema.pg16.fingerprint"] = "bX\n" }, "SHA-256"},
		"a major missing here":   {func(f map[string]string) { delete(f, "schema.pg16.fingerprint") }, "the owner's only"},
		"a major of its own":     {func(f map[string]string) { f["schema.pg17.fingerprint"] = "dd\n" }, "not in the owner's catalog"},
		"no fingerprints at all": {func(f map[string]string) { clear(f) }, "no fingerprint files"},
	} {
		f := map[string]string{}
		for n, b := range files {
			f[n] = b
		}
		tc.change(f)
		if bad := strings.Join(compareFingerprints(write(t, f), owner), "\n"); !strings.Contains(bad, tc.want) {
			t.Errorf("%s: got %q, want a report containing %q", name, bad, tc.want)
		}
	}
}

func TestCatalogComparisonReportsEachDrift(t *testing.T) {
	owner := []catalogFile{{"00000_a.sql", "aa"}, {"00001_b.sql", "bb"}, {"00002_c.sql", "cc"}}
	if bad := compareWithOwner(owner[:2], owner); len(bad) != 0 {
		t.Fatalf("a catalog behind the owner was refused: %v", bad)
	}
	for name, tc := range map[string]struct {
		mine []catalogFile
		want string
	}{
		"a changed byte":         {[]catalogFile{{"00000_a.sql", "aa"}, {"00001_b.sql", "bX"}}, "SHA-256"},
		"a migration of its own": {append(append([]catalogFile{}, owner...), catalogFile{"00003_d.sql", "dd"}), "not in the owner's catalog"},
		"a renamed migration":    {[]catalogFile{{"00000_a.sql", "aa"}, {"00001_x.sql", "bb"}}, "position 1"},
		"a swapped order":        {[]catalogFile{{"00001_b.sql", "bb"}, {"00000_a.sql", "aa"}}, "position 0"},
		"an empty catalog":       {nil, "empty catalog"},
	} {
		bad := compareWithOwner(tc.mine, owner)
		if len(bad) == 0 || !strings.Contains(strings.Join(bad, "\n"), tc.want) {
			t.Errorf("%s: got %v, want a report containing %q", name, bad, tc.want)
		}
	}
}

// staleWriterText is operator advice that sends someone to a path the validator now refuses.
// MIGRATE_ON_START is matched set in any form: VAR=value (env files, shell, compose lists), VAR: value (YAML maps), "VAR":
// "value" (JSON), with or without quotes or spaces around the separator.
var staleWriterText = regexp.MustCompile(`(?i)migrate\s+up\b|MIGRATE_ON_START["']?\s*[:=]\s*["']?\s*(true|1|t|yes|y|on)\b`)

func TestTheStaleTextRuleSeesEveryForm(t *testing.T) {
	for _, line := range []string{
		"MIGRATE_ON_START=true", "      - MIGRATE_ON_START=1", `      MIGRATE_ON_START: "true"`, "      MIGRATE_ON_START: 'on'",
		"      MIGRATE_ON_START: yes", `  "MIGRATE_ON_START": "TRUE",`, "export MIGRATE_ON_START = Y", "MIGRATE_ON_START=\"t\"",
		"run ./validator migrate up first", "./validator migrate  up",
	} {
		if !staleWriterText.MatchString(line) {
			t.Errorf("not seen: %s", line)
		}
	}
	for _, line := range []string{
		"MIGRATE_ON_START=false", `      MIGRATE_ON_START: "false"`, "MIGRATE_ON_START: 0", "# MIGRATE_ON_START is refused when true-ish",
		"./validator migrate verify", "MIGRATE_ON_START: off",
	} {
		if staleWriterText.MatchString(line) {
			t.Errorf("seen, but it is not a switch-on: %s", line)
		}
	}
}

// No message, script, compose file or example setting outside the schema runner and this package tells an operator to make
// the validator write the schema.
func TestNoOperatorTextPointsAtARefusedWriter(t *testing.T) {
	root := repoRoot(t)
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(p, root)), "/")
		if d.IsDir() {
			if anotherRepository(root, p) {
				return filepath.SkipDir
			}
			switch rel {
			case "db", "docs", ".git", "accumulate-lite-client-2", "vendor", "node_modules", "pkg/schemagate":
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		if strings.HasSuffix(base, "_test.go") || !(strings.HasSuffix(base, ".go") || strings.HasSuffix(base, ".sh") ||
			strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".example") ||
			strings.HasPrefix(base, "Dockerfile")) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(b), "\n") {
			if staleWriterText.MatchString(line) {
				found = append(found, fmt.Sprintf("%s:%d %s", rel, i+1, strings.TrimSpace(line)))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		t.Errorf("points at a refused writer: %s", f)
	}
}

// The deploy preflight (deploy/schema-owner-preflight.sh) says "ok" for exactly the MIGRATE_ON_START values a validator
// starts with: the shell rule and the Go start rule (envvar.Bool, then StartMode) agree on every spelling.
func TestThePreflightAgreesWithTheStartRule(t *testing.T) {
	script := filepath.Join(repoRoot(t), "deploy", "schema-owner-preflight.sh")
	values := []string{"", "false", "FALSE", "False", "0", "f", "F", "no", "No", "n", "off", "OFF", " false ",
		"true", "TRUE", "True", "1", "t", "T", "yes", "YES", "y", "Y", "on", "On", " true", "maybe", "2", "enabled"}
	for _, v := range values {
		cmd := exec.Command("bash", "-c", `SCHEMA_PREFLIGHT_LIB=1 . "$1" && migrate_on_start_verdict "$2"`, "preflight", filepath.ToSlash(script), v)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("run the preflight rule with bash: %v\n%s", err, out)
		}
		shell := strings.TrimSpace(string(out))
		t.Setenv("MIGRATE_ON_START", v)
		on, err := envvar.Bool("MIGRATE_ON_START", false)
		if err == nil {
			err = StartMode(on)
		}
		goVerdict := "ok"
		if err != nil {
			goVerdict = "refused"
		}
		if shell != goVerdict {
			t.Errorf("MIGRATE_ON_START=%q: the preflight says %s, the validator would be %s", v, shell, goVerdict)
		}
	}
}

// The deploy itself runs the preflight on every validator and the schema check, and both stop it before any restart.
func TestTheDeployRunsThePreflightBeforeAnyRestart(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "deploy", "deploy-validators.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	pre := strings.Index(s, "\ndeploy/schema-owner-preflight.sh \"${SERVICES[@]}\" \\\n    || die ")
	check := strings.Index(s, "./validator migrate verify")
	restart := strings.Index(s, `log "Rolling restart"`)
	if pre < 0 || check < 0 || restart < 0 || !(pre < restart && check < restart) {
		t.Fatalf("preflight at %d, schema check at %d, restart at %d: both checks must run, and stop the deploy, before the restart", pre, check, restart)
	}
	if strings.Contains(s, "migrate up") {
		t.Fatal("the deploy still runs migrate up")
	}
}

// dbReadOnly are the exports of the schema package (db/) that code outside it may use: types and functions that read the
// catalog or the database and never write. writerMethods are the writers, which no code outside db/ may name. Every
// export of db/ is one or the other; a new one fails TestEveryDBExportIsClassified until it is classified here.
var dbReadOnly = map[string]bool{
	"Runner": true, "Migration": true, "Migrations": true, "LatestVersion": true, "ApprovedFingerprint": true,
	"BaselineFingerprint": true, "Lint": true, "Verify": true, "Fingerprint": true, "Catalog": true, "AdoptionPreflight": true,
	// T-44: the server's major (one SELECT of server_version_num) and the per-major fingerprint choice and its refusals.
	"ServerMajor": true, "MajorOfVersionNum": true, "BaselineMajor": true, "ErrUnknownServerMajor": true, "ErrBaselineMajor": true,
}

// dbExports lists the exported package-level names and methods declared in the non-test Go files of dir.
func dbExports(dir string) ([]string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		af, err := parser.ParseFile(token.NewFileSet(), f, b, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		for _, d := range af.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() {
					out = append(out, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						if sp.Name.IsExported() {
							out = append(out, sp.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range sp.Names {
							if n.IsExported() {
								out = append(out, n.Name)
							}
						}
					}
				}
			}
		}
	}
	return out, nil
}

func TestEveryDBExportIsClassified(t *testing.T) {
	names, err := dbExports(filepath.Join(repoRoot(t), "db"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) < 10 {
		t.Fatalf("only %d exports read from db/: the scan is not reading it", len(names))
	}
	for _, n := range names {
		if !dbReadOnly[n] && !writerMethods[n] {
			t.Errorf("db/ exports %s, which is neither a known read-only name nor a known writer: classify it (a validator may only read the schema)", n)
		}
	}
}

// sqlFileLiteral is a string naming an SQL file: code that reads one at run time can run what it holds.
var sqlFileLiteral = regexp.MustCompile(`(?i)\.sql\b`)

// outsideDB reports, for one non-test Go file outside db/: any use of the schema package beyond its read-only names, any
// go:embed that takes an SQL file in, and any string naming an SQL file.
func outsideDB(name, dir string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var out []string
	local := ""
	for _, im := range f.Imports {
		if p, _ := strconv.Unquote(im.Path.Value); p == "github.com/certen/independant-validator/db" {
			local = "schema"
			if im.Name != nil {
				local = im.Name.Name
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if id, ok := n.X.(*ast.Ident); ok && local != "" && id.Name == local && !dbReadOnly[n.Sel.Name] {
				out = append(out, fmt.Sprintf("%s:%d uses %s.%s, not a read-only name of the schema package", name, fset.Position(n.Pos()).Line, local, n.Sel.Name))
			}
		case *ast.BasicLit:
			if n.Kind == token.STRING {
				if v, err := strconv.Unquote(n.Value); err == nil && sqlFileLiteral.MatchString(v) {
					out = append(out, fmt.Sprintf("%s:%d names an SQL file: %q", name, fset.Position(n.Pos()).Line, v))
				}
			}
		}
		return true
	})
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if !strings.HasPrefix(c.Text, "//go:embed") {
				continue
			}
			for _, pat := range strings.Fields(strings.TrimPrefix(c.Text, "//go:embed")) {
				pat = strings.TrimPrefix(strings.Trim(pat, "\"`"), "all:")
				matches, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(pat)))
				if err != nil {
					return nil, err
				}
				for _, m := range matches {
					_ = filepath.WalkDir(m, func(p string, d fs.DirEntry, err error) error {
						if err == nil && !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".sql") {
							out = append(out, fmt.Sprintf("%s:%d embeds SQL %s", name, fset.Position(c.Pos()).Line, filepath.Base(p)))
						}
						return nil
					})
				}
			}
		}
	}
	return out, nil
}

// sqlFilesAllowed are the directories outside db/ (docs/ and testdata/ aside) that may hold .sql files, with the reason.
var sqlFilesAllowed = map[string]string{
	"pkg/database/migrations": "the legacy catalog, frozen at 020 and applied by nothing (pkg/database/legacy_catalog_frozen_test.go)",
}

func TestNoSQLFileOutsideTheCatalog(t *testing.T) {
	root := repoRoot(t)
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(p, root)), "/")
		if d.IsDir() {
			if anotherRepository(root, p) {
				return filepath.SkipDir
			}
			switch rel {
			case "db", "docs", ".git", "accumulate-lite-client-2", "vendor", "node_modules":
				return filepath.SkipDir
			}
			if d.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ".sql") {
			if _, ok := sqlFilesAllowed[filepath.ToSlash(filepath.Dir(rel))]; !ok {
				found = append(found, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range found {
		t.Errorf("an SQL file outside the schema catalog: %s", f)
	}
}

func TestTheOutsideScanFindsPlantedUses(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "review_ddl.sql"), []byte("ALTER TABLE t ADD COLUMN x int;"), 0o644); err != nil {
		t.Fatal(err)
	}
	for src, want := range map[string]int{
		"package m\n\nimport schema \"github.com/certen/independant-validator/db\"\n\nfunc f() { _ = schema.EnsureHistory(nil) }\n": 1,
		"package m\n\nimport \"embed\"\n\n//go:embed review_ddl.sql\nvar ddl string\n\nvar _ embed.FS\n":                            1,
		"package m\n\nimport \"embed\"\n\n//go:embed *\nvar all embed.FS\n":                                                         1,
		"package m\n\nimport \"os\"\n\nfunc f() { _, _ = os.ReadFile(\"review_ddl.sql\") }\n":                                       1,
		"package m\n\nimport schema \"github.com/certen/independant-validator/db\"\n\nfunc f() { _, _ = schema.LatestVersion() }\n": 0,
	} {
		got, err := outsideDB("planted.go", dir, []byte(src))
		if err != nil || len(got) != want {
			t.Errorf("%s: got %v, %v; want %d findings", src, got, err, want)
		}
	}
}

// writeStub puts a fake docker on a directory: for each service it prints the file <dir>/<service>, or fails when that
// file says FAIL.
func writeStub(t *testing.T, dir string, answers map[string]string) {
	t.Helper()
	stub := "#!/usr/bin/env bash\n# fake docker: compose run --rm --no-deps -T --entrypoint /bin/sh SERVICE -c ...\nsvc=$8\nd=$(dirname \"$0\")\n" +
		"a=$(cat \"$d/$svc\")\n[ \"$a\" = FAIL ] && exit 1\nprintf '%s\\n' \"$a\"\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	for svc, a := range answers {
		if err := os.WriteFile(filepath.Join(dir, svc), []byte(a), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The preflight's exit status is its verdict: the deploy stops on it, so a status that ignores a refused value or an
// unreadable service would switch the preflight off.
func TestThePreflightExitsNonZeroOnAnyRefusal(t *testing.T) {
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "deploy", "schema-owner-preflight.sh"))
	for _, c := range []struct {
		name    string
		answers map[string]string
		want    int
	}{
		{"false everywhere", map[string]string{"validator-1": "false", "validator-2": "0"}, 0},
		{"unset", map[string]string{"validator-1": ""}, 0},
		{"one true", map[string]string{"validator-1": "false", "validator-2": "true"}, 1},
		{"switched on by 1", map[string]string{"validator-1": "1"}, 1},
		{"unreadable", map[string]string{"validator-1": "FAIL"}, 1},
		{"unreadable after ok", map[string]string{"validator-1": "off", "validator-2": "FAIL"}, 1},
		{"unknown text", map[string]string{"validator-1": "maybe"}, 1},
	} {
		dir := t.TempDir()
		writeStub(t, dir, c.answers)
		svcs := make([]string, 0, len(c.answers))
		for s := range c.answers {
			svcs = append(svcs, s)
		}
		sort.Strings(svcs)
		args := append([]string{"-c", `PATH="$(cd "$1" && pwd):$PATH"; shift; exec bash "$@"`, "preflight", filepath.ToSlash(dir), script}, svcs...)
		out, err := exec.Command("bash", args...).CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if code != c.want {
			t.Errorf("%s: the preflight exited %d, want %d:\n%s", c.name, code, c.want, out)
		}
		if !strings.Contains(string(out), "validator-1:") {
			t.Errorf("%s: the stub docker was not the one called:\n%s", c.name, out)
		}
	}
}
