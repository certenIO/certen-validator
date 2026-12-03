package mnstate

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"testing"
)

func vectorBytes(t testing.TB, vf *vectorFile, name string) []byte {
	t.Helper()
	for _, v := range vf.Vectors {
		if v.Name == name {
			return mustHexT(t, v.Hex)
		}
	}
	t.Fatalf("no vector %s", name)
	return nil
}

func isSentinel(err error) bool {
	for _, s := range []error{ErrTag, ErrVersion, ErrTruncated, ErrTrailing, ErrMalformed, ErrUnsupported, ErrNotAccount} {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

func TestRefusesWrongTagAndVersion(t *testing.T) {
	vf := loadVectors(t)
	b := vectorBytes(t, vf, "account-fresh")
	body := b[len(Tag):]
	cases := []struct {
		in   []byte
		want error
	}{
		{nil, ErrTag},
		{[]byte("midnight:"), ErrTag},
		{append([]byte("midnight:contract-state:"), body...), ErrTag},
		{append([]byte("midnight:contract-stat[v8]:"), body...), ErrTag},
		{append([]byte("Midnight:contract-state[v8]:"), body...), ErrTag},
		{append([]byte("midnight:verifier-key[v7]:"), body...), ErrTag},
		{append([]byte("midnight:charged-state[v1]:"), body...), ErrTag},
		{body, ErrTag},
		{append([]byte("midnight:contract-state[v7]:"), body...), ErrVersion},
		{append([]byte("midnight:contract-state[v9]:"), body...), ErrVersion},
		{append([]byte("midnight:contract-state[v80]:"), body...), ErrVersion},
		{append([]byte("midnight:contract-state[v8"), body...), ErrVersion},
		{[]byte("midnight:contract-state[v8]"), ErrVersion},
	}
	for i, c := range cases {
		_, err := Decode(c.in)
		if !errors.Is(err, c.want) {
			t.Errorf("case %d (%q...): got %v, want %v", i, c.in[:min(len(c.in), 30)], err, c.want)
		}
	}
	// the tag alone, then nothing
	if _, err := Decode([]byte(Tag)); !errors.Is(err, ErrTruncated) {
		t.Errorf("tag only: %v", err)
	}
}

func TestRefusesTrailingBytes(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		b := mustHexT(t, v.Hex)
		for _, extra := range [][]byte{{0}, {1}, {0xff}, b[len(Tag):], bytes.Repeat([]byte{0}, 100)} {
			in := append(bytes.Clone(b), extra...)
			if _, err := Decode(in); !errors.Is(err, ErrTrailing) {
				t.Fatalf("%s + %d bytes: %v, want ErrTrailing", v.Name, len(extra), err)
			}
		}
	}
}

func TestRefusesEveryTruncation(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		b := mustHexT(t, v.Hex)
		step := 1 // every prefix of the smaller vectors, about 1500 evenly spaced prefixes of the larger ones
		if len(b) > 3000 {
			step = len(b)/1500 + 1
		}
		for n := 0; n < len(b); n += step {
			_, err := Decode(b[:n])
			if err == nil {
				t.Fatalf("%s truncated to %d bytes: accepted", v.Name, n)
			}
			if !isSentinel(err) {
				t.Fatalf("%s truncated to %d bytes: error %v is not a package error", v.Name, n, err)
			}
		}
	}
}

// Single-bit flips across every vector: never a panic; every error is a package error; and a flip that is accepted
// must decode deterministically. (Whether each flip is accepted is checked against the runtime in TestMutants.)
func TestBitFlipsNeverPanic(t *testing.T) {
	vf := loadVectors(t)
	total, accepted := 0, 0
	for _, v := range vf.Vectors {
		b := mustHexT(t, v.Hex)
		stride := 1
		if len(b) > 150 { // about 150 evenly spaced bytes per vector; TestMutantsMatchRuntime flips every bit of the small ones
			stride = len(b)/150 + 1
		}
		for p := 0; p < len(b); p += stride {
			for bit := 0; bit < 8; bit++ {
				m := bytes.Clone(b)
				m[p] ^= 1 << bit
				total++
				cs, err := Decode(m)
				if err != nil {
					if !isSentinel(err) {
						t.Fatalf("%s flip %d.%d: error %v is not a package error", v.Name, p, bit, err)
					}
					continue
				}
				accepted++
				cs2, err := Decode(m)
				if err != nil || len(cs2.Operations) != len(cs.Operations) || cs2.State.Kind != cs.State.Kind {
					t.Fatalf("%s flip %d.%d: not deterministic", v.Name, p, bit)
				}
				_, _ = DecodeAccount(m) // must not panic either
			}
		}
	}
	t.Logf("%d flips, %d accepted (flips inside opaque bytes such as atoms and verifier keys)", total, accepted)
}

func TestRandomInputsNeverPanic(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		n := rng.Intn(200)
		b := make([]byte, n)
		rng.Read(b)
		if i%2 == 0 {
			b = append([]byte(Tag), b...)
		}
		if _, err := Decode(b); err == nil {
			// the only valid inputs this short are well-formed states; there is no way to tell here, so re-decode
			if _, err := Decode(b); err != nil {
				t.Fatal("not deterministic")
			}
		} else if !isSentinel(err) {
			t.Fatalf("error %v is not a package error", err)
		}
	}
}

// ---- scale and flagged-int encodings ----

func TestScaleCanonical(t *testing.T) {
	cases := []struct {
		in  string
		val uint64
		ok  bool
	}{
		{"00", 0, true},
		{"fc", 63, true},
		{"0101", 64, true},
		{"0100", 0, false}, // 0 in the two-byte form
		{"fdff", 16383, true},
		{"02000100", 16384, true},
		{"02000000", 0, false}, // below 2^14 in the four-byte form
		{"feffffff", 1<<30 - 1, true},
		{"0300000040", 1 << 30, true},
		{"03ffffff3f", 0, false},   // below 2^30 in the n-byte form
		{"070000000100", 0, false}, // five bytes, the last zero
		{"07ffffffffff", 0xffffffffff, true},
		{"13ffffffffffffffff", ^uint64(0), true},
		{"17ffffffffffffffff01", 0, false}, // 9 bytes: out of range for u64
		{"01", 0, false},
		{"02aabb", 0, false},
	}
	for _, c := range cases {
		b, _ := hex.DecodeString(c.in)
		r := &reader{b: b}
		v, err := r.scaleU64("test")
		if c.ok != (err == nil) || (c.ok && (v != c.val || r.left() != 0)) {
			t.Errorf("%s: %d %v, want %d ok=%v", c.in, v, err, c.val, c.ok)
		}
	}
	for _, n := range []uint64{0, 1, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, 1 << 40, ^uint64(0)} {
		r := &reader{b: scaleLenBytes(n)}
		if v, err := r.scaleU64("rt"); err != nil || v != n || r.left() != 0 {
			t.Errorf("scaleLenBytes(%d) does not round-trip: %d %v", n, v, err)
		}
	}
	// u32 refuses what does not fit
	r := &reader{b: scaleLenBytes(1 << 32)}
	if _, err := r.scaleU32("u32"); !errors.Is(err, ErrMalformed) {
		t.Errorf("2^32 as u32: %v", err)
	}
}

func TestFlaggedInt(t *testing.T) {
	cases := []struct {
		in   string
		x, y bool
		v    uint32
		ok   bool
	}{
		{"1f", false, false, 31, true},
		{"c5", true, true, 5, true},
		{"2001", false, false, 32, true},
		{"2000", false, false, 0, false},
		{"3f7f", false, false, 4095, true},
		{"208001", false, false, 4096, true},
		{"208000", false, false, 0, false},
		{"20808001", false, false, 0, false}, // reserved continuation
		{"20", false, false, 0, false},
	}
	for _, c := range cases {
		b, _ := hex.DecodeString(c.in)
		x, y, v, err := readFlaggedInt(&reader{b: b})
		if c.ok != (err == nil) || (c.ok && (x != c.x || y != c.y || v != c.v)) {
			t.Errorf("%s: %v %v %d %v", c.in, x, y, v, err)
		}
	}
}

func TestAlignedValueEncodings(t *testing.T) {
	// value, then alignment
	cases := []struct {
		in string
		ok bool
	}{
		{"05" + "01", true},          // atom [5], alignment [b1]
		{"0a" + "01", true},          // atom [10], [b1]
		{"40" + "41", true},          // the empty atom (zero), [f]
		{"80" + "c0", true},          // no atoms, the empty alignment
		{"4220ff" + "41", true},      // a 2-byte atom, [f]
		{"4100" + "01", false},       // a 1-byte long-form atom ending in zero
		{"4105" + "01", false},       // a byte below 32 in the long form
		{"420100" + "02", false},     // atom ending in a zero byte
		{"00" + "01", false},         // short-form atom 0
		{"8105" + "01", false},       // one atom in the multi form
		{"c0" + "01", false},         // reserved value flags 11
		{"05" + "c101", false},       // one segment in the multi form
		{"4220ff" + "01", false},     // two bytes do not fit [b1]
		{"4220ff" + "c24101", false}, // one atom does not fill [f, b1]
		{"05" + "8101", false},       // discriminant 5 names no branch of opt([b1])
		{"824001" + "8101", true},    // atoms [0, 1] under opt([b1]): branch 0, then [b1]
		{"05", false},                // no alignment
	}
	for _, c := range cases {
		b, _ := hex.DecodeString(c.in)
		r := &reader{b: b}
		av, err := readAlignedValue(r, 0)
		ok := err == nil && r.left() == 0
		if ok != c.ok {
			t.Errorf("%s: %v %v (left %d)", c.in, av, err, r.left())
		}
	}
}

func TestOptionAlignment(t *testing.T) {
	// value [1, 0x2710, 0, 2, 0x0403], alignment [opt([b4]|[c,f]), opt([]|[b1]|[b2])] -- the synthetic vector's cell
	a := Alignment{
		{IsOption: true, Options: []Alignment{{{Atom: AlignmentAtom{Kind: AtomBytes, Length: 4}}}, {{Atom: AlignmentAtom{Kind: AtomCompress}}, {Atom: AlignmentAtom{Kind: AtomField}}}}},
		{IsOption: true, Options: []Alignment{{}, {{Atom: AlignmentAtom{Kind: AtomBytes, Length: 1}}}, {{Atom: AlignmentAtom{Kind: AtomBytes, Length: 2}}}}},
	}
	v := []ValueAtom{{1}, {0x10, 0x27}, {}, {2}, {3, 4}}
	if !a.Fits(v) {
		t.Fatal("does not fit")
	}
	for i, bad := range [][]ValueAtom{
		{{1}, {0x10, 0x27}, {}, {2}},               // missing the last atom
		{{2}, {0x10, 0x27}, {}, {2}, {3, 4}},       // no branch 2
		{{1, 0, 1}, {0x10, 0x27}, {}, {2}, {3, 4}}, // discriminant longer than 2 bytes
		{{1}, {0x10, 0x27}, {}, {2}, {3, 4}, {}},   // an extra atom
	} {
		if a.Fits(bad) {
			t.Errorf("case %d fits", i)
		}
	}
	if fmt.Sprint(a) != "[opt([b4]|[c,f]),opt([]|[b1]|[b2])]" {
		t.Errorf("String: %s", a)
	}
}

func TestRecursionLimitInAlignment(t *testing.T) {
	// An alignment of n nested single-branch options around one atom: each level is an Alignment::deserialize.
	nested := func(n int) []byte {
		var b []byte
		for i := 0; i < n; i++ {
			b = append(b, 0x81) // option with 1 branch
		}
		return append(b, 0x01) // b1
	}
	// at depth d, Alignment adds one level per option: refused once the depth passes the limit
	for _, n := range []int{10, 200, 300} {
		r := &reader{b: nested(n)}
		_, err := readAlignment(r, 0)
		if (n < recursionLimit) != (err == nil) {
			t.Errorf("nesting %d: %v", n, err)
		}
	}
}
