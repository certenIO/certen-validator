package mnstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// The vectors are produced by the midnight repo's scripts/state-vectors.mjs: every state is serialized by Midnight's
// runtime and every expected value read back from the deserialized bytes by the same runtime.

type vectorFile struct {
	Source  map[string]string `json:"source"`
	Vectors []vector          `json:"vectors"`
}

type vector struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`
	Note   string `json:"note"`
	Hex    string `json:"hex"`
	Expect struct {
		Tree       jsonTree `json:"tree"`
		Operations []struct {
			Name        string  `json:"name"`
			VerifierKey *string `json:"verifierKey"`
		} `json:"operations"`
		Maintenance struct {
			Committee []struct {
				Tag   string `json:"tag"`
				Value string `json:"value"`
			} `json:"committee"`
			Threshold uint32 `json:"threshold"`
			Counter   string `json:"counter"`
		} `json:"maintenance"`
		Balance []struct {
			TokenType struct {
				Tag string `json:"tag"`
				Raw string `json:"raw"`
			} `json:"tokenType"`
			Amount string `json:"amount"`
		} `json:"balance"`
		Account *struct {
			Version       int    `json:"version"`
			ChainID       string `json:"chainId"`
			ADIHash       string `json:"adiHash"`
			GoverningBook string `json:"governingBook"`
			Epoch         string `json:"epoch"`
			Validators    []struct {
				X string `json:"x"`
				Y string `json:"y"`
			} `json:"validators"`
			Powers        []string `json:"powers"`
			Threshold     string   `json:"threshold"`
			Consumed      []string `json:"consumed"`
			NonMembers    []string `json:"nonMembers"`
			ShieldedCoins []struct {
				Color   string `json:"color"`
				Nonce   string `json:"nonce"`
				Value   string `json:"value"`
				MTIndex string `json:"mtIndex"`
			} `json:"shieldedCoins"`
		} `json:"account"`
	} `json:"expect"`
}

type jsonAligned struct {
	V []string          `json:"v"`
	A []json.RawMessage `json:"a"`
}

type jsonTree struct {
	T       string            `json:"t"`
	V       []string          `json:"v"`
	A       []json.RawMessage `json:"a"`
	Items   []jsonTree        `json:"items"`
	Entries []struct {
		K   jsonAligned `json:"k"`
		Val jsonTree    `json:"val"`
	} `json:"entries"`
	Height    uint8        `json:"height"`
	Root      *jsonAligned `json:"root"`
	Leaves    []struct{ Index, Hash string }
	Collapsed []struct{ Start, End string }
}

func loadVectors(t testing.TB) *vectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/state_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	return &vf
}

func mustHexT(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// alignment JSON (the runtime's Alignment object) -> the String() form
func jsonAlignment(t testing.TB, segs []json.RawMessage) string {
	t.Helper()
	parts := make([]string, len(segs))
	for i, s := range segs {
		var seg struct {
			Tag   string          `json:"tag"`
			Value json.RawMessage `json:"value"`
		}
		if err := json.Unmarshal(s, &seg); err != nil {
			t.Fatal(err)
		}
		switch seg.Tag {
		case "atom":
			var atom struct {
				Tag    string `json:"tag"`
				Length uint32 `json:"length"`
			}
			if err := json.Unmarshal(seg.Value, &atom); err != nil {
				t.Fatal(err)
			}
			switch atom.Tag {
			case "field":
				parts[i] = "f"
			case "compress":
				parts[i] = "c"
			case "bytes":
				parts[i] = fmt.Sprintf("b%d", atom.Length)
			default:
				t.Fatalf("unknown atom %s", atom.Tag)
			}
		case "option":
			var branches [][]json.RawMessage
			if err := json.Unmarshal(seg.Value, &branches); err != nil {
				t.Fatal(err)
			}
			bs := make([]string, len(branches))
			for j, b := range branches {
				bs[j] = jsonAlignment(t, b)
			}
			parts[i] = "opt(" + strings.Join(bs, "|") + ")"
		default:
			t.Fatalf("unknown segment %s", seg.Tag)
		}
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func atomsHex(v []ValueAtom) string {
	s := make([]string, len(v))
	for i, a := range v {
		s[i] = hex.EncodeToString(a)
	}
	return strings.Join(s, ".")
}

func alignedKey(t testing.TB, a jsonAligned) string {
	return strings.Join(a.V, ".") + "|" + jsonAlignment(t, a.A)
}

// frLE renders a field element as the runtime renders a field atom: little-endian, trailing zeros removed.
func frLE(e fr.Element) string {
	be := e.Bytes()
	le := make([]byte, 32)
	for i := range be {
		le[31-i] = be[i]
	}
	return hex.EncodeToString(bytes.TrimRight(le, "\x00"))
}

func compareTree(t *testing.T, path string, got *StateValue, want jsonTree) {
	t.Helper()
	wantKind := want.T
	if wantKind == "bmt" {
		wantKind = "boundedMerkleTree"
	}
	if got.Kind.String() != wantKind {
		t.Fatalf("%s: kind %s, runtime %s", path, got.Kind, want.T)
	}
	switch got.Kind {
	case KindCell:
		if g, w := atomsHex(got.Cell.Value), strings.Join(want.V, "."); g != w {
			t.Fatalf("%s: value %s, runtime %s", path, g, w)
		}
		if g, w := got.Cell.Alignment.String(), jsonAlignment(t, want.A); g != w {
			t.Fatalf("%s: alignment %s, runtime %s", path, g, w)
		}
	case KindArray:
		if len(got.Array) != len(want.Items) {
			t.Fatalf("%s: %d items, runtime %d", path, len(got.Array), len(want.Items))
		}
		for i := range got.Array {
			compareTree(t, fmt.Sprintf("%s[%d]", path, i), got.Array[i], want.Items[i])
		}
	case KindMap:
		if len(got.Map) != len(want.Entries) {
			t.Fatalf("%s: %d entries, runtime %d", path, len(got.Map), len(want.Entries))
		}
		byKey := map[string]*StateValue{}
		for _, e := range got.Map {
			byKey[atomsHex(e.Key.Value)+"|"+e.Key.Alignment.String()] = e.Value
			if v, ok := got.Get(e.Key.Encoded); !ok || v != e.Value {
				t.Fatalf("%s: Get disagrees with the entries", path)
			}
		}
		for _, e := range want.Entries {
			k := alignedKey(t, e.K)
			v, ok := byKey[k]
			if !ok {
				t.Fatalf("%s: runtime key %s not decoded", path, k)
			}
			compareTree(t, path+"{"+k+"}", v, e.Val)
		}
	case KindBoundedMerkleTree:
		tr := got.Tree
		if tr.Height != want.Height {
			t.Fatalf("%s: height %d, runtime %d", path, tr.Height, want.Height)
		}
		if want.Root == nil {
			t.Fatalf("%s: runtime has no root", path)
		}
		if g, w := frLE(tr.Root), strings.Join(want.Root.V, "."); g != w {
			t.Fatalf("%s: root %s, runtime %s", path, g, w)
		}
		var leaves, collapsed []string
		tr.Entries(func(e MerkleEntry) bool {
			if e.Collapsed {
				collapsed = append(collapsed, fmt.Sprintf("%d..=%d", e.Index, e.End))
			} else {
				leaves = append(leaves, fmt.Sprintf("%d:%x", e.Index, e.Hash))
			}
			return true
		})
		var wl, wc []string
		for _, l := range want.Leaves {
			wl = append(wl, l.Index+":"+l.Hash)
		}
		for _, c := range want.Collapsed {
			wc = append(wc, c.Start+"..="+c.End)
		}
		if strings.Join(leaves, ",") != strings.Join(wl, ",") || strings.Join(collapsed, ",") != strings.Join(wc, ",") {
			t.Fatalf("%s: entries %v %v, runtime %v %v", path, leaves, collapsed, wl, wc)
		}
	}
}

func TestVectorsDecodeAsTheRuntime(t *testing.T) {
	vf := loadVectors(t)
	t.Logf("vectors from %v", vf.Source)
	kinds := map[string]int{}
	for _, v := range vf.Vectors {
		kinds[v.Kind]++
		t.Run(v.Name, func(t *testing.T) {
			b := mustHexT(t, v.Hex)
			cs, err := Decode(b)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			compareTree(t, "state", cs.State, v.Expect.Tree)

			// operations and verifier keys
			if len(cs.Operations) != len(v.Expect.Operations) {
				t.Fatalf("%d operations, runtime %d", len(cs.Operations), len(v.Expect.Operations))
			}
			for i, w := range v.Expect.Operations {
				g := cs.Operations[i]
				if g.Name != w.Name {
					t.Fatalf("operation %d: %q, runtime %q", i, g.Name, w.Name)
				}
				if op, ok := cs.Operation(w.Name); !ok || op.Name != w.Name {
					t.Fatalf("Operation(%q) not found", w.Name)
				}
				switch {
				case w.VerifierKey == nil && g.VerifierKey != nil:
					t.Fatalf("operation %s: a verifier key the runtime does not see", w.Name)
				case w.VerifierKey != nil && !bytes.Equal(g.TaggedVerifierKey(), mustHexT(t, *w.VerifierKey)):
					t.Fatalf("operation %s: verifier key differs from the runtime's", w.Name)
				}
				if g.IR != nil {
					t.Fatalf("operation %s: unexpected IR", w.Name)
				}
			}

			// maintenance authority
			m := cs.Maintenance
			if m.Threshold != v.Expect.Maintenance.Threshold || strconv.FormatUint(uint64(m.Counter), 10) != v.Expect.Maintenance.Counter {
				t.Fatalf("maintenance threshold/counter %d/%d, runtime %d/%s", m.Threshold, m.Counter, v.Expect.Maintenance.Threshold, v.Expect.Maintenance.Counter)
			}
			if len(m.Committee) != len(v.Expect.Maintenance.Committee) {
				t.Fatalf("%d committee keys, runtime %d", len(m.Committee), len(v.Expect.Maintenance.Committee))
			}
			for i, w := range v.Expect.Maintenance.Committee {
				if string(m.Committee[i].Kind) != w.Tag || hex.EncodeToString(m.Committee[i].Key) != w.Value {
					t.Fatalf("committee key %d: %s %x, runtime %s %s", i, m.Committee[i].Kind, m.Committee[i].Key, w.Tag, w.Value)
				}
			}

			// balance
			if len(cs.Balance) != len(v.Expect.Balance) {
				t.Fatalf("%d balances, runtime %d", len(cs.Balance), len(v.Expect.Balance))
			}
			got := map[string]string{}
			for _, bal := range cs.Balance {
				k := string(bal.Token.Kind)
				if bal.Token.Kind != TokenDust {
					k += ":" + hex.EncodeToString(bal.Token.Raw[:])
				}
				got[k] = bal.Amount.String()
			}
			for _, w := range v.Expect.Balance {
				k := w.TokenType.Tag
				if w.TokenType.Tag != "dust" {
					k += ":" + w.TokenType.Raw
				}
				if got[k] != w.Amount {
					t.Fatalf("balance %s: %s, runtime %s", k, got[k], w.Amount)
				}
			}

			if v.Expect.Account != nil {
				checkAccount(t, b, v)
			}
		})
	}
	for _, k := range []string{"account", "clearance", "synthetic"} {
		if kinds[k] == 0 {
			t.Errorf("no %s vectors", k)
		}
	}
	onchain := 0
	for _, v := range vf.Vectors {
		if strings.HasPrefix(v.Name, "onchain-") {
			onchain++
		}
	}
	if onchain == 0 {
		t.Errorf("no real on-chain vectors")
	}
}

func checkAccount(t *testing.T, b []byte, v vector) {
	t.Helper()
	w := v.Expect.Account
	a, err := DecodeAccount(b)
	if err != nil {
		t.Fatalf("DecodeAccount: %v", err)
	}
	if a.Version != w.Version {
		t.Fatalf("version %d, runtime %d", a.Version, w.Version)
	}
	coins := a.ShieldedCoins()
	if len(coins) != len(w.ShieldedCoins) {
		t.Fatalf("%d shielded coins, runtime %d", len(coins), len(w.ShieldedCoins))
	}
	for i, wc := range w.ShieldedCoins {
		c := coins[i]
		if hex.EncodeToString(c.Color[:]) != wc.Color || hex.EncodeToString(c.Nonce[:]) != wc.Nonce || c.Value.String() != wc.Value || strconv.FormatUint(c.MTIndex, 10) != wc.MTIndex {
			t.Fatalf("shielded coin %d: %x %x %s %d, runtime %+v", i, c.Color, c.Nonce, c.Value, c.MTIndex, wc)
		}
		if got, ok := a.ShieldedCoin(c.Color); !ok || got.Value.Cmp(c.Value) != 0 {
			t.Fatalf("ShieldedCoin(%x) disagrees with ShieldedCoins", c.Color)
		}
	}
	if strconv.FormatUint(a.ChainID, 10) != w.ChainID {
		t.Fatalf("chainId %d, runtime %s", a.ChainID, w.ChainID)
	}
	if hex.EncodeToString(a.ADIHash[:]) != w.ADIHash || hex.EncodeToString(a.GoverningBook[:]) != w.GoverningBook {
		t.Fatalf("adiHash/governingBook %x/%x, runtime %s/%s", a.ADIHash, a.GoverningBook, w.ADIHash, w.GoverningBook)
	}
	if strconv.FormatUint(uint64(a.Epoch), 10) != w.Epoch || strconv.FormatUint(uint64(a.Threshold), 10) != w.Threshold {
		t.Fatalf("epoch/threshold %d/%d, runtime %s/%s", a.Epoch, a.Threshold, w.Epoch, w.Threshold)
	}
	if len(w.Validators) != AccountSlots || len(w.Powers) != AccountSlots {
		t.Fatalf("runtime has %d validators, %d powers", len(w.Validators), len(w.Powers))
	}
	for i := 0; i < AccountSlots; i++ {
		var x, y big.Int
		a.Validators[i].X.BigInt(&x)
		a.Validators[i].Y.BigInt(&y)
		if x.String() != w.Validators[i].X || y.String() != w.Validators[i].Y {
			t.Fatalf("validator %d (%s, %s), runtime (%s, %s)", i, x.String(), y.String(), w.Validators[i].X, w.Validators[i].Y)
		}
		if strconv.FormatUint(uint64(a.Powers[i]), 10) != w.Powers[i] {
			t.Fatalf("power %d: %d, runtime %s", i, a.Powers[i], w.Powers[i])
		}
	}
	leaves := a.ConsumedLeaves()
	if len(leaves) != len(w.Consumed) {
		t.Fatalf("%d consumed, runtime %d", len(leaves), len(w.Consumed))
	}
	for i, c := range w.Consumed {
		if hex.EncodeToString(leaves[i][:]) != c {
			t.Fatalf("consumed %d: %x, runtime %s", i, leaves[i], c)
		}
		var leaf [32]byte
		copy(leaf[:], mustHexT(t, c))
		if !a.Consumed(leaf) {
			t.Fatalf("Consumed(%s) false for a consumed leaf", c)
		}
	}
	if len(w.NonMembers) == 0 {
		t.Fatalf("no non-members to check")
	}
	for _, c := range w.NonMembers {
		var leaf [32]byte
		copy(leaf[:], mustHexT(t, c))
		if a.Consumed(leaf) {
			t.Fatalf("Consumed(%s) true; the runtime says not consumed", c)
		}
	}
}
