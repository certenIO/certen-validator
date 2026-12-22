// schemamigrate checks the shared schema catalog against a database, once, and exits. It writes nothing.
//
// The shared schema of certen_proofs belongs to certen-proofs-service (VR C14 WP3): its own schemamigrate applies the
// catalog (the same files, order and SHA-256 sums as db/migrations here) before the validators roll. This command is the
// container every validator waits for (compose: schema-migrate, service_completed_successfully): it exits 0 when the
// database holds this catalog through its latest version, and fails, naming what is missing or different, otherwise - so
// a validator never starts on a schema older than it needs.
//
//	DATABASE_URL=... schemamigrate            # verify; write nothing
//	DATABASE_URL=... schemamigrate -verify    # the same
//
// -applied-by is still accepted, because the deployed compose service passes it; it names a writer, and there is none.
package main

import (
	"context"
	"database/sql"
	"flag"
	"log"
	"os"

	_ "github.com/lib/pq"

	"github.com/certen/independant-validator/pkg/schemagate"
)

func main() {
	flag.Bool("verify", true, "verify only (the only mode: this command never writes)")
	appliedBy := flag.String("applied-by", "", "accepted for the deployed compose command; nothing is written, so it is not recorded")
	flag.Parse()

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatalf("opening database: %v", err)
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		log.Fatalf("connecting to database: %v", err)
	}
	if *appliedBy != "" {
		log.Printf("-applied-by %q: this command writes nothing; %s applies the schema", *appliedBy, schemagate.Owner)
	}
	required, err := schemagate.Check(context.Background(), db)
	if err != nil {
		log.Fatalf("schema does NOT satisfy catalog version %s: %v", required, err)
	}
	log.Printf("schema satisfies catalog version %s (verified; nothing written)", required)
}
