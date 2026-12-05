// Copyright 2026 Certen Protocol

package midnight

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// The genuine check over states serialized by Midnight's own runtime (mnstate/testdata/state_vectors.json, made by
// midnight/scripts/state-vectors.mjs): which are CERTEN accounts of which version, and which are refused.
func TestCheckGenuinePerVersion(t *testing.T) {
	raw, err := os.ReadFile("mnstate/testdata/state_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct{ Name, Kind, Hex string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{ // genuine, and its version
		"account-with-verifier-keys":    1,
		"account-v2-with-verifier-keys": 2,
		"onchain-9a51fbf9-latest":       1,
		"onchain-a733746d-latest":       1,
	}
	refused := map[string]string{
		"account-fresh":                   "verifier key",        // operations without keys
		"account-v2-fresh":                "verifier key",        // the same for version 2
		"account-keys-balance-committee":  "upgradable",          // a maintenance committee
		"onchain-9a51fbf9-deploy":         "upgradable",          // as deployed, before the authority was replaced
		"account-v2-ledger-v1-operations": "a version 2 account", // version 2 ledger, version 1 operations
		"account-v1-ledger-v2-operations": "a version 1 account", // version 1 ledger, version 2 operations
		"clearance-fresh":                 "not an array of 8",   // not an account at all
	}
	seen := 0
	for _, v := range doc.Vectors {
		b, err := hex.DecodeString(v.Hex)
		if err != nil {
			t.Fatal(err)
		}
		if version, ok := want[v.Name]; ok {
			seen++
			_, a, err := CheckGenuine(b)
			if err != nil {
				t.Fatalf("%s: %v", v.Name, err)
			}
			if a.Version != version {
				t.Fatalf("%s: version %d, want %d", v.Name, a.Version, version)
			}
		}
		if why, ok := refused[v.Name]; ok {
			seen++
			_, _, err := CheckGenuine(b)
			if !errors.Is(err, ErrNotGenuine) || !strings.Contains(err.Error(), why) {
				t.Fatalf("%s: %v, want a refusal for %q", v.Name, err, why)
			}
		}
	}
	if seen != len(want)+len(refused) {
		t.Fatalf("checked %d vectors, want %d", seen, len(want)+len(refused))
	}
}

// Version 2 keeps version 1's three circuits: the same keys, so an account of either version runs them alike.
func TestVersion2KeepsVersion1Circuits(t *testing.T) {
	for name, k := range AccountVerifierKeys[1] {
		if AccountVerifierKeys[2][name] != k {
			t.Fatalf("%s: version 2 key %s, version 1 %s", name, AccountVerifierKeys[2][name], k)
		}
	}
	if len(AccountVerifierKeys[2]) != 5 {
		t.Fatalf("version 2 has %d operations", len(AccountVerifierKeys[2]))
	}
}
