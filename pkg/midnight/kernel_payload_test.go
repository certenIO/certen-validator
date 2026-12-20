// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

const testNetwork = 6436001

func testKeys(t *testing.T, n int) []*Key {
	t.Helper()
	out := make([]*Key, n)
	for i := range out {
		k, err := DeriveKey(fmt.Sprintf("validator-%d", i), bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = k
	}
	return out
}

// testRecord is a record of keys with power 1 each and the threshold given.
func testRecord(keys []*Key, threshold uint32) VerifierRecord {
	r := EmptyRecord()
	for i, k := range keys {
		r.Keys[i] = k.PublicKey()
		r.Powers[i] = 1
	}
	r.Threshold = threshold
	return r
}

func testAddress() [32]byte {
	var a [32]byte
	for i := range a {
		a[i] = byte(0xa0 + i)
	}
	return a
}

func kernel20(a [32]byte) [20]byte { return [20]byte(a[12:]) }

func TestKernelPayloadsRoundTrip(t *testing.T) {
	addr := testAddress()
	rec := testRecord(testKeys(t, 4), 3)
	payloads := []*KernelPayload{
		{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentUnshielded, Color: [32]byte{7}, Amount: big.NewInt(40),
			Recipient: Recipient{Address: [32]byte{0x77}}}},
		{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentUnshielded, Amount: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)),
			Recipient: Recipient{Address: [32]byte{0x78}}}},
		{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentShielded, Color: [32]byte{9}, Amount: big.NewInt(5),
			CoinKey: [32]byte{1}, EncKey: [32]byte{2}}},
		{Address: addr, Kind: KindControl, Control: &ControlBody{Salt: [32]byte{0x5a}}},
		{Address: addr, Kind: KindControl, Control: &ControlBody{Salt: [32]byte{0x5b}, Ops: [KernelOps]OpID{{Op: OpAdd, ID: rec.ID(testNetwork)},
			{Op: OpRemove, ID: [32]byte{3}}}}, Added: rec},
		{Address: addr, Kind: KindControl, Control: &ControlBody{Ops: [KernelOps]OpID{{Op: OpRemove, ID: [32]byte{1}}, {Op: OpRemove, ID: [32]byte{2}},
			{Op: OpRemove, ID: [32]byte{3}}, {Op: OpRemove, ID: [32]byte{4}}}}},
	}
	for i, p := range payloads {
		if p.Kind == KindControl && p.Control.Ops[0].Op != OpAdd {
			p.Added = EmptyRecord()
		}
		b := p.Encode()
		got, err := DecodeKernelPayload(b, p.Kind, kernel20(addr), testNetwork)
		if err != nil {
			t.Fatalf("payload %d: %v", i, err)
		}
		if !bytes.Equal(got.Encode(), b) || got.Body() != p.Body() {
			t.Fatalf("payload %d does not round-trip", i)
		}
		if p.Kind == KindExecute {
			want, _ := p.Payment.Body()
			if got.Body() != want {
				t.Fatalf("payload %d: body is not the payment's", i)
			}
		}
	}
}

func TestKernelPayloadsTheKernelWouldRefuseYieldNoLeaf(t *testing.T) {
	addr := testAddress()
	keys := testKeys(t, 4)
	rec := testRecord(keys, 3)
	pay := func(mut func(*KernelPayload)) []byte {
		p := &KernelPayload{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentUnshielded, Amount: big.NewInt(1)}}
		mut(p)
		return p.Encode()
	}
	ctl := func(ops []OpID, added VerifierRecord) []byte {
		p := &KernelPayload{Address: addr, Kind: KindControl, Control: &ControlBody{}, Added: added}
		copy(p.Control.Ops[:], ops)
		return p.Encode()
	}
	weak := testRecord(keys, 2) // 2 of 4 is below two thirds
	set := func(b []byte, word int, v byte) []byte { c := append([]byte(nil), b...); c[32*word+31] = v; return c }
	good := pay(func(*KernelPayload) {})
	cases := map[string]struct {
		b    []byte
		kind uint8
	}{
		"truncated":                   {good[:len(good)-1], KindExecute},
		"an extra word":               {append(append([]byte(nil), good...), make([]byte, 32)...), KindExecute},
		"bad magic":                   {set(good, 0, 1), KindExecute},
		"version 2":                   {set(good, 1, 2), KindExecute},
		"another kernel":              {set(good, 2, 0), KindExecute},
		"kind not the leg's":          {good, KindControl},
		"zero amount":                 {pay(func(p *KernelPayload) { p.Payment.Amount = new(big.Int) }), KindExecute},
		"recipient kind 2":            {set(good, 7, 2), KindExecute},
		"a contract recipient":        {set(good, 7, 1), KindExecute},
		"unknown tag":                 {set(good, 4, 3), KindExecute},
		"shielded with no keys":       {pay(func(p *KernelPayload) { p.Payment.Tag = PaymentShielded }), KindExecute},
		"a second op adds":            {ctl([]OpID{{Op: OpRemove, ID: [32]byte{1}}, {Op: OpAdd, ID: rec.ID(testNetwork)}}, EmptyRecord()), KindControl},
		"a repeated id":               {ctl([]OpID{{Op: OpRemove, ID: [32]byte{1}}, {Op: OpRemove, ID: [32]byte{1}}}, EmptyRecord()), KindControl},
		"a zero id":                   {ctl([]OpID{{Op: OpRemove}}, EmptyRecord()), KindControl},
		"an add whose id is not its":  {ctl([]OpID{{Op: OpAdd, ID: [32]byte{9}}}, rec), KindControl},
		"an add of a weak record":     {ctl([]OpID{{Op: OpAdd, ID: weak.ID(testNetwork)}}, weak), KindControl},
		"an add on another network":   {ctl([]OpID{{Op: OpAdd, ID: rec.ID(testNetwork + 1)}}, rec), KindControl},
		"op count past four":          {set(ctl(nil, EmptyRecord()), 5, 5), KindControl},
		"an op that is not add or rm": {set(ctl([]OpID{{Op: OpRemove, ID: [32]byte{1}}}, EmptyRecord()), 6, 3), KindControl},
	}
	for name, c := range cases {
		if _, err := DecodeKernelPayload(c.b, c.kind, kernel20(addr), testNetwork); !errors.Is(err, ErrKernelPayload) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Every length that stops short of the ops or of the added record, for every op count: refused, never a panic (found by fuzzing, MA 2026-12-12).
	for _, whole := range [][]byte{ctl([]OpID{{Op: OpAdd, ID: rec.ID(testNetwork)}, {Op: OpRemove, ID: [32]byte{1}}}, rec), ctl([]OpID{{Op: OpRemove, ID: [32]byte{1}}, {Op: OpRemove, ID: [32]byte{2}}}, EmptyRecord())} {
		if _, err := DecodeKernelPayload(whole, KindControl, kernel20(addr), testNetwork); err != nil {
			t.Fatal(err)
		}
		for words := 0; 32*words < len(whole); words++ {
			for ops := byte(0); ops <= KernelOps; ops++ {
				b := append([]byte(nil), whole[:32*words]...)
				if words > 5 {
					b = set(b, 5, ops)
				}
				if words == 6 && ops == 0 { // a CONTROL that changes nothing is whole at six words
					continue
				}
				if _, err := DecodeKernelPayload(b, KindControl, kernel20(addr), testNetwork); !errors.Is(err, ErrKernelPayload) && !(words == 8 && ops == 1) {
					t.Fatalf("%d words, %d ops: %v", words, ops, err)
				}
			}
		}
	}
	// A record whose power slot has no key: (0, 0) is not on the curve, so it never decodes.
	noKey := rec
	noKey.Keys[0] = mnjubjub.Point{}
	if err := noKey.Check(); err == nil {
		t.Fatal("a slot with power and no key passed")
	}
}

func TestSignedPowerCountsOnlyVerifyingSlots(t *testing.T) {
	keys := testKeys(t, 4)
	rec := testRecord(keys, 3)
	leaf := [32]byte{1, 2, 3}
	var sigs [Slots]*mnjubjub.Signature
	for i := 0; i < 3; i++ {
		s, err := keys[i].Sign(rand.Reader, leaf)
		if err != nil {
			t.Fatal(err)
		}
		sigs[i] = &s
	}
	if got := rec.SignedPower(leaf, sigs); got != 3 {
		t.Fatalf("signed power %d", got)
	}
	sigs[3] = sigs[0] // slot 0's signature in slot 3 does not verify for slot 3's key
	if got := rec.SignedPower(leaf, sigs); got != 3 {
		t.Fatalf("signed power %d with a misplaced signature", got)
	}
	if got := rec.SignedPower([32]byte{9}, sigs); got != 0 {
		t.Fatalf("signed power %d on another leaf", got)
	}
}
