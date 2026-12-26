// Copyright 2026 Certen Protocol

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	sw "github.com/certen/independant-validator/pkg/finality/arbfinal/synthworld"
)

// publishedSet4 is the fourth published set, relative to the vectorgen package (where the generator tests run).
const publishedSet4 = "../testdata/finality_arb_final4"

// TestGenerate4 writes the fourth set. With ARBFINAL4_OUT and ARBFINAL4_FROM set it writes the set judged from the worlds in ARBFINAL4_FROM
// (the way the set was first published, from the TS-held supplement of BETA); without them it regenerates the set from the published one
// into a temporary directory and requires every file, the README and the manifest included, to be byte-identical to the published files.
func TestGenerate4(t *testing.T) {
	if out := os.Getenv("ARBFINAL4_OUT"); out != "" {
		if err := generate4(out, os.Getenv("ARBFINAL4_FROM")); err != nil {
			t.Fatal(err)
		}
		return
	}
	// The set was published under the pins 9f4fc10f, which are kept byte for byte.
	raw, err := os.ReadFile("../../testdata/pins_published_9f4fc10f/finality-pins.json")
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != "9f4fc10feca95909272c9f6eaef1a38d7a06110cfead0a88cb79e8ffd7a3d1cf" {
		t.Fatalf("the pins of the publication hash to %x", s)
	}
	base := sw.BasePins
	sw.BasePins = func() []byte { return raw }
	defer func() { sw.BasePins = base }()
	tmp := t.TempDir()
	if err := generate4(tmp, publishedSet4); err != nil {
		t.Fatal(err)
	}
	n := 0
	err = filepath.Walk(publishedSet4, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(publishedSet4, p)
		want, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		got, err := os.ReadFile(filepath.Join(tmp, rel))
		if err != nil {
			t.Errorf("%s is published but was not regenerated: %v", rel, err)
			return nil
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: the regenerated file differs from the published one", rel)
		}
		n++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var regenerated int
	_ = filepath.Walk(tmp, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			regenerated++
		}
		return nil
	})
	if regenerated != n || n != 17 {
		t.Errorf("%d published files, %d regenerated", n, regenerated)
	}
}
