// Copyright 2026 Certen Protocol

package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/config"
	"github.com/certen/independant-validator/pkg/midnightlane"
)

// The entry midnight-pubkey prints is the one the validator's own start accepts: it parses as a roster, and the key the
// validator then loads from the same path passes CheckOwnKey. No secret appears in it.
func TestMidnightRosterEntryIsTheKeyTheValidatorStartsWith(t *testing.T) {
	const seed = "5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed5eed"
	t.Setenv("MIDNIGHT_KEY_SEED", seed)
	t.Setenv("MIDNIGHT_KEY_PATH", filepath.Join(t.TempDir(), "midnight_key_validator-3.hex"))
	cfg := &config.Config{ValidatorID: "validator-3"}

	line, err := midnightRosterEntry(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(line, seed) || !strings.HasPrefix(line, "validator-3:") || !strings.HasSuffix(line, ":1") {
		t.Fatalf("entry %q", line)
	}
	again, err := midnightRosterEntry(cfg)
	if err != nil || again != line {
		t.Fatalf("second run %q, %v", again, err)
	}

	roster, err := midnightlane.ParseRoster(line)
	if err != nil {
		t.Fatal(err)
	}
	// The saved key is what the validator loads at start: the file wins over any secret it could derive from.
	t.Setenv("MIDNIGHT_KEY_SEED", strings.Repeat("ab", 32))
	key, err := midnightKey(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := roster.CheckOwnKey("validator-3", key); err != nil {
		t.Fatal(err)
	}
}

func TestMidnightPubkeyRefusesArguments(t *testing.T) {
	var out, errb bytes.Buffer
	if code := runMidnightPubkey([]string{"x"}, &out, &errb); code != 2 || out.Len() != 0 {
		t.Fatalf("code %d, out %q", code, out.String())
	}
}
