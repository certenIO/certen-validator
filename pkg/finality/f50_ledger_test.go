// Copyright 2026 Certen Protocol

package finality

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// VR-F50: the embedded Sepolia ledger runs from the root pin (period 1378) to period 1445, one chained entry per period, and it is an
// extension (V2_SPEC_S7 4.3) of the published pins 9f4fc10f, which testdata/pins_published_9f4fc10f keeps byte for byte.

func f50Base(t *testing.T) (*Pins, []byte) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "pins_published_9f4fc10f", "finality-pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	if s := sha256.Sum256(raw); hex.EncodeToString(s[:]) != "9f4fc10feca95909272c9f6eaef1a38d7a06110cfead0a88cb79e8ffd7a3d1cf" {
		t.Fatalf("the published pins fixture hashes to %x", s)
	}
	p, err := ParsePinsOverride(raw)
	if err != nil {
		t.Fatal(err)
	}
	return p, raw
}

// ledgerOnlySHA256 is the file with the ledger extension of VR-F50 and nothing else.
const ledgerOnlySHA256 = "ffa70d97d383fb5833a6d4e16d8534bb2635720c1fd6230e4c7595e4d130e976"

// ledgerOnly is the embedded file without the two implementations of Base's dispute games that T-145 added (0x4234216f.. of 2026-11-04 and 0xbd53275a.. of
// 2026-12-05). An extension of the ledger may change nothing else, so it is judged on these bytes. That their hash is the one of VR-F50 shows that T-145 added
// those two rows and changed nothing.
func ledgerOnly(t *testing.T) []byte {
	t.Helper()
	var all map[string]any
	d := json.NewDecoder(bytes.NewReader(EmbeddedPinsBytes()))
	d.UseNumber()
	if err := d.Decode(&all); err != nil {
		t.Fatal(err)
	}
	rows := all["base_sepolia"].(map[string]any)["impl_pins"].(map[string]any)
	for _, code := range []string{"0x8880d99d523fdfa74d48e83e7cd9f2ce05823964481c164b96d7b3be7b9357ad", "0x5b70dcfd6e9093ad1ad7fb642ca7304b7e6c0d6e35ca27626c2a7ac01cc307a2"} {
		if rows[code] == nil {
			t.Fatalf("%s is not pinned", code)
		}
		delete(rows, code)
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(all); err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(out.Bytes()); hex.EncodeToString(sum[:]) != ledgerOnlySHA256 {
		t.Fatalf("without the two rows the file hashes to %x", sum)
	}
	return out.Bytes()
}

func TestVRF50TheEmbeddedLedgerRunsFrom1378To1445AndReDerivesFromTheRootPin(t *testing.T) {
	p, err := EmbeddedPins()
	if err != nil {
		t.Fatal(err)
	}
	a := p.EthSepolia.Anchors
	if len(a) != 68 || a[0].Period != 1378 || a[len(a)-1].Period != 1445 {
		t.Fatalf("%d anchors, %d..%d", len(a), a[0].Period, a[len(a)-1].Period)
	}
	for i := 1; i < len(a); i++ {
		if a[i].Period != a[i-1].Period+1 {
			t.Fatalf("anchor %d is period %d after %d", i, a[i].Period, a[i-1].Period)
		}
	}
	links, err := EmbeddedLedgerLinks()
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 68 {
		t.Fatalf("%d embedded links", len(links))
	}
	if err := p.VerifyLedger(links); err != nil {
		t.Fatal(err)
	}
}

func TestVRF50TheEmbeddedPinsExtendThePublishedPinsAndAForgedOrMissingLinkIsRefused(t *testing.T) {
	base, _ := f50Base(t)
	links, err := EmbeddedLedgerLinks()
	if err != nil {
		t.Fatal(err)
	}
	ext, err := base.Extend(ledgerOnly(t), links)
	if err != nil {
		t.Fatalf("near miss: the embedded file over the published one is refused: %v", err)
	}
	if h, _ := ext.Identity(); h != ledgerOnlySHA256 {
		t.Fatalf("extension identity %s, not %s", h, ledgerOnlySHA256)
	}
	// a forged link: one byte of the sync aggregate signature of period 1400's link flipped
	forged := make(map[uint64][]byte, len(links))
	for k, v := range links {
		forged[k] = v
	}
	if len(links[1400]) < 26000 {
		t.Fatalf("no embedded link of period 1400 (%d B)", len(links[1400]))
	}
	b := append([]byte(nil), links[1400]...)
	b[len(b)-20] ^= 0x01
	forged[1400] = b
	if _, err := base.Extend(ledgerOnly(t), forged); err == nil {
		t.Fatal("a forged link of period 1400 was accepted")
	} else {
		var st *State
		if !errors.As(err, &st) {
			t.Fatalf("not a named state: %v", err)
		}
	}
	// a missing link
	delete(forged, 1400)
	if _, err := base.Extend(ledgerOnly(t), forged); err == nil {
		t.Fatal("a ledger with no link for period 1400 was accepted")
	}
}
