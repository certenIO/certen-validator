package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// The printed JSON holds only public values, they form a valid set entry, and the secret in the file appears
// nowhere in the output. The secret itself is never printed by the test either.
func TestKeygenPrintsOnlyPublicValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kernel-v1.key")
	var out bytes.Buffer
	if err := run([]string{"-out", path, "-id", "validator-9", "-power", "2"}, &out); err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), bytes.TrimSpace(secret)) {
		t.Fatal("the secret appears in the output")
	}
	var o output
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		t.Fatalf("output is not the expected JSON: %v", err)
	}
	f := v1set.File{
		Network:               "0x" + strings.Repeat("11", 32),
		AccumulateNetworkName: "TestNet",
		Validators:            []v1set.FileValidator{{ID: o.ID, PublicKey: o.PublicKey, ProofOfPossession: o.ProofOfPossession, Power: o.Power}},
		Chains:                []v1set.FileChain{{ChainID: "1", Verifier: "0x" + strings.Repeat("22", 20)}},
	}
	raw, _ := json.Marshal(f)
	s, err := v1set.Parse(raw)
	if err != nil {
		t.Fatalf("the printed values do not form a set entry: %v", err)
	}
	k, err := v1set.LoadKey(path, v1set.LoadOptions{SkipModeCheck: runtime.GOOS == "windows"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.MatchesSet(s, "validator-9"); err != nil {
		t.Fatal(err)
	}
	// A second run onto the same path refuses and prints nothing.
	var again bytes.Buffer
	if err := run([]string{"-out", path}, &again); err == nil || again.Len() != 0 {
		t.Fatal("overwrote an existing key file")
	}
}

func TestKeygenNeedsOut(t *testing.T) {
	var out bytes.Buffer
	if err := run(nil, &out); err == nil || out.Len() != 0 {
		t.Fatal("ran without -out")
	}
}
