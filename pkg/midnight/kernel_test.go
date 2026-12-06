// Copyright 2026 Certen Protocol

package midnight

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// testdata/kernel-vectors.json is made by the COMPILED kernel's own pure circuits (midnight repo,
// scripts/kernel-vectors.mjs): every check here is this package reproducing the contract's answer exactly.
type kernelVectors struct {
	Source  string
	Records []struct {
		Network string
		Record  struct {
			Keys      []struct{ X, Y string }
			Powers    []string
			Threshold string
		}
		ID string
	}
	Payments []struct {
		Tag, Color, Amount               string
		RecipientIsContract              bool
		Recipient, CoinKey, EncKey, Body string
	}
	Controls []struct {
		Ops        []struct{ Op, ID string }
		Salt, Body string
	}
	Used []struct {
		Kind, TxHash, Key string
	}
	Epochs []struct {
		Epoch, Salt, TxHash, Next string
	}
	Leaves []struct {
		DerivationVersion, ChainID, Kernel, SourceHash, Kind, PayloadHash, TxHash, Epoch string
		NotBefore, NotAfter, AfterTx, Body, Leaf, Message                                string
	}
}

func loadKernelVectors(t *testing.T) *kernelVectors {
	t.Helper()
	b, err := os.ReadFile("testdata/kernel-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v kernelVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Records) == 0 || len(v.Payments) == 0 || len(v.Controls) == 0 || len(v.Leaves) == 0 {
		t.Fatal("kernel vectors are empty")
	}
	return &v
}

func amountOf(t *testing.T, s string) *big.Int {
	t.Helper()
	a, ok := new(big.Int).SetString(s, 10)
	if !ok {
		t.Fatalf("bad amount %q", s)
	}
	return a
}

func TestKernelRecordIDsMatchTheContract(t *testing.T) {
	v := loadKernelVectors(t)
	for i, c := range v.Records {
		var r VerifierRecord
		for j, k := range c.Record.Keys {
			r.Keys[j] = mnjubjub.Point{X: feHex(t, k.X), Y: feHex(t, k.Y)}
			r.Powers[j] = uint16(dec(t, c.Record.Powers[j], 16))
		}
		r.Threshold = uint32(dec(t, c.Record.Threshold, 32))
		if got := r.ID(dec(t, c.Network, 64)); hex.EncodeToString(got[:]) != c.ID {
			t.Fatalf("record %d: id %x, contract %s", i, got, c.ID)
		}
	}
	empty := EmptyRecord()
	if empty.Keys[3].X.IsZero() != true || !empty.Keys[3].Y.IsOne() {
		t.Fatal("the empty record's keys are not the identity")
	}
}

func TestKernelPaymentBodiesMatchTheContract(t *testing.T) {
	v := loadKernelVectors(t)
	for i, c := range v.Payments {
		p := Payment{Tag: uint8(dec(t, c.Tag, 8)), Color: b32(t, c.Color), Amount: amountOf(t, c.Amount),
			Recipient: Recipient{Contract: c.RecipientIsContract, Address: b32(t, c.Recipient)}, CoinKey: b32(t, c.CoinKey), EncKey: b32(t, c.EncKey)}
		if got := p.body(); hex.EncodeToString(got[:]) != c.Body {
			t.Fatalf("payment %d: body %x, contract %s", i, got, c.Body)
		}
	}
}

func TestKernelControlBodiesMatchTheContract(t *testing.T) {
	v := loadKernelVectors(t)
	for i, c := range v.Controls {
		var cb ControlBody
		for j, o := range c.Ops {
			cb.Ops[j] = OpID{Op: uint8(dec(t, o.Op, 8)), ID: b32(t, o.ID)}
		}
		cb.Salt = b32(t, c.Salt)
		if got := cb.Body(); hex.EncodeToString(got[:]) != c.Body {
			t.Fatalf("control %d: body %x, contract %s", i, got, c.Body)
		}
	}
}

func TestKernelUsedKeysAndEpochStepsMatchTheContract(t *testing.T) {
	v := loadKernelVectors(t)
	for i, c := range v.Used {
		if got := UsedKey(uint8(dec(t, c.Kind, 8)), b32(t, c.TxHash)); hex.EncodeToString(got[:]) != c.Key {
			t.Fatalf("used %d: key %x, contract %s", i, got, c.Key)
		}
	}
	for i, c := range v.Epochs {
		if got := EpochStep(b32(t, c.Epoch), b32(t, c.Salt), b32(t, c.TxHash)); hex.EncodeToString(got[:]) != c.Next {
			t.Fatalf("epoch %d: %x, contract %s", i, got, c.Next)
		}
	}
}

func TestKernelLeavesAndMessagesMatchTheContract(t *testing.T) {
	v := loadKernelVectors(t)
	for i, c := range v.Leaves {
		l := KernelLeaf{DerivationVersion: uint32(dec(t, c.DerivationVersion, 32)), ChainID: dec(t, c.ChainID, 64),
			Kernel: b32(t, c.Kernel), SourceHash: b32(t, c.SourceHash), Kind: uint8(dec(t, c.Kind, 8)), PayloadHash: b32(t, c.PayloadHash),
			TxHash: b32(t, c.TxHash), Epoch: b32(t, c.Epoch), NotBefore: dec(t, c.NotBefore, 64), NotAfter: dec(t, c.NotAfter, 64),
			AfterTx: b32(t, c.AfterTx), Body: b32(t, c.Body)}
		leaf := l.Leaf()
		if hex.EncodeToString(leaf[:]) != c.Leaf {
			t.Fatalf("leaf %d: %x, contract %s", i, leaf, c.Leaf)
		}
		m := Message(leaf)[0]
		if m.Text(16) != c.Message {
			t.Fatalf("leaf %d: message %s, contract %s", i, m.Text(16), c.Message)
		}
	}
}

func TestKernelPaymentCheckRefusesWhatTheContractRefuses(t *testing.T) {
	one := big.NewInt(1)
	k := [32]byte{1}
	for name, p := range map[string]Payment{
		"zero amount":                 {Tag: PaymentUnshielded, Amount: new(big.Int)},
		"amount past 128 bits":        {Tag: PaymentUnshielded, Amount: new(big.Int).Lsh(one, 128)},
		"unknown tag":                 {Tag: 3, Amount: one},
		"unshielded with a coin key":  {Tag: PaymentUnshielded, Amount: one, CoinKey: k},
		"shielded without keys":       {Tag: PaymentShielded, Amount: one, CoinKey: k},
		"shielded naming a recipient": {Tag: PaymentShielded, Amount: one, CoinKey: k, EncKey: k, Recipient: Recipient{Address: k}},
	} {
		if _, err := p.Body(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	ok := Payment{Tag: PaymentShielded, Amount: one, CoinKey: k, EncKey: k}
	if _, err := ok.Body(); err != nil {
		t.Fatal(err)
	}
}
