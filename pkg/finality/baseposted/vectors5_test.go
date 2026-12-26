// Copyright 2026 Certen Protocol

package baseposted

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/finality"
)

// SetName5 is the post-Denim vector set (RB11-D-POST): real legs of Base Sepolia blocks whose five-block timestamp seconds the
// timestamp-keyed lookup could not tell apart. Sets 1 to 4 are never edited.
const SetName5 = "finality_base_posted5"

var setDir5 = filepath.Join("testdata", SetName5)

// publishedPinsDigest is the digest of the pins file the set was judged under; the manifest carries it.
const publishedPinsDigest5 = "9f4fc10feca95909272c9f6eaef1a38d7a06110cfead0a88cb79e8ffd7a3d1cf"

type manifest5 struct {
	Format string            `json:"format"`
	Set    string            `json:"set"`
	Pins   string            `json:"pins_sha256_embedded"`
	Cases  []string          `json:"cases"`
	Files  map[string]string `json:"files"`
}

func loadManifest5(t *testing.T) manifest5 {
	t.Helper()
	raw, err := ReadFile(setDir5, "manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := ReadFile(setDir5, "MANIFEST.sha256")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(want)) != FileSHA256(raw) {
		t.Fatalf("MANIFEST.sha256 %s, manifest hashes to %s", strings.TrimSpace(string(want)), FileSHA256(raw))
	}
	var m manifest5
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSet5ManifestPinsEveryFileAndTheEmbeddedPinsDigest(t *testing.T) {
	m := loadManifest5(t)
	if m.Set != SetName5 || m.Format != "certen-base-posted-vectors/1" || len(m.Cases) < 14 {
		t.Fatalf("set %q format %q with %d cases", m.Set, m.Format, len(m.Cases))
	}
	if m.Pins != publishedPinsDigest5 {
		t.Fatalf("the set was judged under pins %s, the manifest says %s", publishedPinsDigest5, m.Pins)
	}
	// VR-F50: the verifier now embeds an extension of the pins the set was judged under (V2_SPEC_S7 4.3), not those pins themselves:
	// the published file is kept byte for byte, it hashes to the manifest's digest, and Extend accepts the embedded file over it, so
	// every value the set was judged under is unchanged (the root and every non-ledger field) and only ledger entries were appended.
	old, err := os.ReadFile(filepath.Join("..", "testdata", "pins_published_9f4fc10f", "finality-pins.json"))
	if err != nil {
		t.Fatal(err)
	}
	if FileSHA256(old) != m.Pins {
		t.Fatalf("the published pins file hashes to %s, the set was judged under %s", FileSHA256(old), m.Pins)
	}
	base, err := finality.ParsePinsOverride(old)
	if err != nil {
		t.Fatal(err)
	}
	links, err := finality.EmbeddedLedgerLinks()
	if err != nil {
		t.Fatal(err)
	}
	ledger := withoutLaterGames(t)
	ext, err := base.Extend(ledger, links)
	if err != nil {
		t.Fatalf("the embedded pins %s, but for the two later games, do not extend the pins the set was judged under: %v", finality.PinsSHA256, err)
	}
	if h, _ := ext.Identity(); h != FileSHA256(ledger) {
		t.Fatalf("the extension hashes to %s, its bytes to %s", h, FileSHA256(ledger))
	}
	listed := map[string]bool{"manifest.json": true, "MANIFEST.sha256": true, ".gitattributes": true}
	for name, h := range m.Files {
		b, err := ReadFile(setDir5, name)
		if err != nil {
			t.Fatal(err)
		}
		if FileSHA256(b) != h {
			t.Errorf("%s: manifest says %s, file hashes to %s", name, h, FileSHA256(b))
		}
		listed[name] = true
	}
	err = filepath.Walk(setDir5, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(setDir5, p)
		if !listed[filepath.ToSlash(rel)] {
			t.Errorf("%s is in the set directory but not in the manifest", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestSet5PinsMainCarriesTheEmbeddedBaseSepoliaSectionByteForByteInValue(t *testing.T) {
	var emb, set map[string]json.RawMessage
	// the two later builds of the dispute game are of level 3, which this set does not judge
	if err := json.Unmarshal(withoutLaterGames(t), &emb); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadFile(setDir5, "pins/main.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		t.Fatal(err)
	}
	var a, b any
	if err := json.Unmarshal(emb["base_sepolia"], &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(set["base_sepolia"], &b); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, b) {
		t.Fatal("pins/main.json base_sepolia differs from the embedded pins: the set would be judged under another post_denim row")
	}
	if !bytes.Contains(emb["base_sepolia"], []byte("post_denim")) {
		t.Fatal("the embedded pins carry no post_denim row")
	}
}

func TestSet5EveryCaseIsJudgedByTheRealVerifierToItsExpectedBytes(t *testing.T) {
	m := loadManifest5(t)
	nOK, nState := 0, 0
	for _, id := range m.Cases {
		raw, err := ReadFile(setDir5, "cases/"+id+".json")
		if err != nil {
			t.Fatal(err)
		}
		var c Case
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		var e Expect
		if err := json.Unmarshal(c.Expect, &e); err != nil {
			t.Fatal(err)
		}
		got, err := c.Run(setDir5)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if want := ExpectBytes(e); !bytes.Equal(got, want) {
			t.Errorf("%s:\n want %s\n got  %s", id, want, got)
		}
		if e.Result == "ok" {
			nOK++
		} else {
			nState++
		}
	}
	if nOK < 6 || nState < 8 {
		t.Fatalf("%d valid and %d refused cases", nOK, nState)
	}
}

// Set 1 holds the real pre-Denim legs: under pins that gained the post_denim row they are judged exactly as the published set says,
// pre-Denim blocks keep the timestamp-keyed lookup.
func TestSet1PreDenimLegsAreJudgedTheSameUnderPinsWithThePostDenimRow(t *testing.T) {
	var emb map[string]json.RawMessage
	if err := json.Unmarshal(finality.EmbeddedPinsBytes(), &emb); err != nil {
		t.Fatal(err)
	}
	var embBase map[string]json.RawMessage
	if err := json.Unmarshal(emb["base_sepolia"], &embBase); err != nil {
		t.Fatal(err)
	}
	row := embBase["post_denim"]
	if len(row) == 0 {
		t.Fatal("the embedded pins carry no post_denim row")
	}
	edit := func(raw []byte) ([]byte, error) {
		raw, err := SupplyBaseSepoliaPins(raw, PublishedSetPinSupply)
		if err != nil {
			return nil, err
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		var sec map[string]json.RawMessage
		if err := json.Unmarshal(m["base_sepolia"], &sec); err != nil {
			return nil, err
		}
		sec["post_denim"] = row
		m["base_sepolia"], _ = json.Marshal(sec)
		return json.MarshalIndent(m, "", "  ")
	}
	n := 0
	for _, id := range []string{"valid_a", "valid_b", "valid_a_denim_after_block", "batch_not_found_for_timestamp", "leg_parent_hash_altered", "deposit_epoch_number_altered"} {
		raw, err := ReadFile(setDir, "cases/"+id+".json")
		if err != nil {
			t.Fatal(err)
		}
		var c Case
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatal(err)
		}
		var e Expect
		if err := json.Unmarshal(c.Expect, &e); err != nil {
			t.Fatal(err)
		}
		got, err := c.RunEdited(setDir, edit)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if want := ExpectBytes(e); !bytes.Equal(got, want) {
			t.Errorf("%s under the post_denim pins:\n want %s\n got  %s", id, want, got)
		}
		n++
	}
	if n != 6 {
		t.Fatal(n)
	}
}

// withoutLaterGames is the embedded pins file without the two implementations of Base's dispute games that T-145 added. An extension of the ledger changes
// nothing else, and the hash, that of the file of VR-F50, shows that T-145 added those two rows and changed nothing.
func withoutLaterGames(t *testing.T) []byte {
	t.Helper()
	var all map[string]any
	d := json.NewDecoder(bytes.NewReader(finality.EmbeddedPinsBytes()))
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
	if h := FileSHA256(out.Bytes()); h != "ffa70d97d383fb5833a6d4e16d8534bb2635720c1fd6230e4c7595e4d130e976" {
		t.Fatalf("without the two rows the file hashes to %s", h)
	}
	return out.Bytes()
}
