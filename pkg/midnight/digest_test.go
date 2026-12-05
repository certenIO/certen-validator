// Copyright 2026 Certen Protocol

package midnight

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strconv"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// testdata/account-vectors.json is made by the COMPILED contract's own pure circuits (midnight repo,
// scripts/account-vectors.mjs): every check here is this package reproducing the contract's answer exactly.
type accountVectors struct {
	Source    string
	Transfers []struct {
		ChainID, Account, ADIHash, OperationID, AuthorityBook, AuthorityPage, Color, Amount string
		RecipientIsContract                                                                 bool
		Recipient, NotBefore, NotAfter, Leaf, Message                                       string
	}
	Shielded []struct {
		ChainID, Account, ADIHash, OperationID, AuthorityBook, AuthorityPage, Color, Amount string
		RecipientCoinKey, RecipientEncryptionKey, NotBefore, NotAfter, Leaf, Message        string
	}
	Rotations []struct {
		ChainID, Epoch string
		Validators     []struct{ X, Y string }
		Powers         []string
		Threshold      string
		Digest         string
		Message        string
	}
}

func loadAccountVectors(t *testing.T) *accountVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/account-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v accountVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func b32(t *testing.T, h string) (out [32]byte) {
	t.Helper()
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != 32 {
		t.Fatalf("bad 32-byte hex %q", h)
	}
	copy(out[:], raw)
	return
}

func dec(t *testing.T, s string, bits int) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, bits)
	if err != nil {
		t.Fatalf("bad uint%d %q", bits, s)
	}
	return v
}

func feHex(t *testing.T, h string) fr.Element {
	t.Helper()
	v, ok := new(big.Int).SetString(h, 16)
	if !ok {
		t.Fatalf("bad field %q", h)
	}
	var e fr.Element
	e.SetBigInt(v)
	return e
}

func TestVectorsComeFromThePinnedRuntime(t *testing.T) {
	if v := loadAccountVectors(t); v.Source != mnjubjub.MidnightRuntime {
		t.Fatalf("vectors come from %q, the signer is pinned to %q", v.Source, mnjubjub.MidnightRuntime)
	}
}

func TestTransferLeafMatchesTheContract(t *testing.T) {
	v := loadAccountVectors(t)
	if len(v.Transfers) < 100 {
		t.Fatalf("too few vectors: %d", len(v.Transfers))
	}
	contracts := 0
	for i, c := range v.Transfers {
		amount, ok := new(big.Int).SetString(c.Amount, 10)
		if !ok {
			t.Fatal("bad amount")
		}
		tr := Transfer{
			ChainID: dec(t, c.ChainID, 64), Account: b32(t, c.Account), ADIHash: b32(t, c.ADIHash), OperationID: b32(t, c.OperationID),
			AuthorityBook: b32(t, c.AuthorityBook), AuthorityPage: dec(t, c.AuthorityPage, 64), Color: b32(t, c.Color), Amount: amount,
			Recipient: Recipient{Contract: c.RecipientIsContract, Address: b32(t, c.Recipient)},
			NotBefore: dec(t, c.NotBefore, 64), NotAfter: dec(t, c.NotAfter, 64),
		}
		leaf, err := tr.Leaf()
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if hex.EncodeToString(leaf[:]) != c.Leaf {
			t.Fatalf("vector %d: leaf %x, contract %s", i, leaf, c.Leaf)
		}
		want := feHex(t, c.Message)
		if m := Message(leaf); len(m) != 1 || !m[0].Equal(&want) {
			t.Fatalf("vector %d: message differs", i)
		}
		if c.RecipientIsContract {
			contracts++
		}
	}
	if contracts == 0 || contracts == len(v.Transfers) {
		t.Fatal("vectors must cover both recipient kinds")
	}
}

func TestRotationDigestMatchesTheContract(t *testing.T) {
	v := loadAccountVectors(t)
	if len(v.Rotations) < 50 {
		t.Fatalf("too few vectors: %d", len(v.Rotations))
	}
	for i, c := range v.Rotations {
		r := Rotation{ChainID: dec(t, c.ChainID, 64), Epoch: uint32(dec(t, c.Epoch, 32)), Threshold: uint32(dec(t, c.Threshold, 32))}
		for j := 0; j < Slots; j++ {
			r.Keys[j].X = feHex(t, c.Validators[j].X)
			r.Keys[j].Y = feHex(t, c.Validators[j].Y)
			r.Powers[j] = uint16(dec(t, c.Powers[j], 16))
		}
		d := r.Digest()
		if hex.EncodeToString(d[:]) != c.Digest {
			t.Fatalf("vector %d: digest %x, contract %s", i, d, c.Digest)
		}
		want := feHex(t, c.Message)
		if m := Message(d); !m[0].Equal(&want) {
			t.Fatalf("vector %d: message differs", i)
		}
	}
}

func TestLeafRefusesAmountsTheContractCannotHold(t *testing.T) {
	for _, a := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), new(big.Int).Lsh(big.NewInt(1), 128)} {
		if _, err := (&Transfer{Amount: a}).Leaf(); err == nil {
			t.Fatalf("amount %v accepted", a)
		}
	}
	if _, err := (&Transfer{Amount: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))}).Leaf(); err != nil {
		t.Fatal(err)
	}
}
