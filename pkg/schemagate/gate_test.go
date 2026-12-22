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
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	schema "github.com/certen/independant-validator/db"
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
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if s, ok := c.Fun.(*ast.SelectorExpr); ok && writerMethods[s.Sel.Name] {
			out = append(out, fmt.Sprintf("%s:%d %s", name, fset.Position(c.Pos()).Line, s.Sel.Name))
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
		w, err := schemaWriters(strings.TrimPrefix(rel, "/"), b)
		if err != nil {
			return err
		}
		scanned++
		found = append(found, w...)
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
	t.Logf("%d migrations here equal the owner's first %d (owner holds %d)", len(mine), len(mine), len(owner))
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
