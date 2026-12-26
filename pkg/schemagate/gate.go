// Package schemagate is the validator's only contact with the shared schema of certen_proofs.
//
// The schema belongs to certen-proofs-service: its schemamigrate command applies the catalog (the same files, order and
// SHA-256 sums as db/migrations here) before the validators roll. A validator reads certen_schema_history, refuses to
// start on a schema older than its own catalog, and writes nothing: no history row, no table, no DDL.
package schemagate

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	schema "github.com/certen/independant-validator/db"
)

// Owner names who applies the shared schema; every refusal below points there.
const Owner = "certen-proofs-service (schemamigrate)"

// ErrMigrateOnStart refuses MIGRATE_ON_START=true. The setting used to make the validator apply the catalog at start.
var ErrMigrateOnStart = errors.New("MIGRATE_ON_START=true is refused: the validator never writes the shared schema; " + Owner + " applies it before the validators start")

// ErrWriteRefused is returned for every migrate subcommand that would write the schema or its history.
var ErrWriteRefused = errors.New("the validator never writes the shared schema; " + Owner + " applies it")

// StartMode is the decision on MIGRATE_ON_START: false (the default) verifies, true is refused.
func StartMode(migrateOnStart bool) error {
	if migrateOnStart {
		return ErrMigrateOnStart
	}
	return nil
}

// Subcommand admits the read-only migrate subcommands (verify, fingerprint, catalog, adopt --dry-run) and refuses the ones
// that write (up, data, adopt). args are the words after "migrate", already checked for shape by the caller.
func Subcommand(args []string) error {
	if len(args) == 0 {
		return errors.New("no migrate subcommand")
	}
	switch args[0] {
	case "verify", "fingerprint", "catalog":
		return nil
	case "adopt":
		if len(args) == 2 && args[1] == "--dry-run" {
			return nil
		}
		return fmt.Errorf("migrate adopt: %w", ErrWriteRefused)
	case "up", "data":
		return fmt.Errorf("migrate %s: %w", args[0], ErrWriteRefused)
	default:
		return fmt.Errorf("unknown migrate subcommand %q", args[0])
	}
}

// Check verifies, without writing, that the database holds every migration of this binary's catalog through its latest
// version, each with the catalog's SHA-256. It returns that version. A missing history, a missing or altered migration, or
// a gap is an error naming what is wrong; newer history rows (the owner applied a migration this binary does not know) are
// accepted.
func Check(ctx context.Context, db *sql.DB) (string, error) {
	required, err := schema.LatestVersion()
	if err != nil {
		return "", fmt.Errorf("load the schema catalog: %w", err)
	}
	if err := (schema.Runner{DB: db}).Verify(ctx, required); err != nil {
		return required, fmt.Errorf("the shared schema does not satisfy this validator's catalog through %s (%s applies it): %w", required, Owner, err)
	}
	return required, nil
}
