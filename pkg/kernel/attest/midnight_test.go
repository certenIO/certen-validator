package attest

import (
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
)

// mnLeg is a certified Midnight leg of the test set (validator-1..4 in slots 0..3, threshold 3).
func mnLeg(set *v1set.Set) intents.LegResult {
	n, _ := set.ServesMidnight(big.NewInt(6436001))
	return intents.LegResult{Index: 0, Leg: derivation.Leg{ChainID: big.NewInt(6436001), Kind: 1}, Leaf: [32]byte{0x1e, 0xaf},
		Chain: v1set.Chain{ChainID: big.NewInt(6436001)}, State: intents.StateCertifying,
		Midnight: &intents.MidnightLeg{Network: n, Slot: 0}}
}

func mnSigners(t *testing.T) (*v1set.Set, []*Signer) {
	t.Helper()
	set, keys, mk := v1settest.MidnightSet([]uint64{1, 1, 1, 1}, 4, 3)
	var out []*Signer
	for i := range keys {
		s, err := NewSigner(set, keys[i], set.Validators[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WithMidnight(mk[i]); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return set, out
}

func TestMidnightPartialsReachTheRecordsThreshold(t *testing.T) {
	set, signers := mnSigners(t)
	l := mnLeg(set)
	tx := [32]byte{7}
	agg := NewAggregator(set)
	agg.Expect(tx, l)
	k := LegKey{tx, 0}
	for i := 0; i < 2; i++ {
		p, err := signers[i].SignLeg(tx, l)
		if err != nil || p.SignerIndex != i || p.MNSig == nil {
			t.Fatalf("signer %d: %v", i, err)
		}
		if err := agg.Add(*p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := agg.MidnightSignatures(k); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("two of four: %v", err)
	}
	if _, err := agg.Evidence(k); !errors.Is(err, ErrMidnightLeg) {
		t.Fatalf("evidence of a Midnight leg: %v", err)
	}
	p, _ := signers[3].SignLeg(tx, l)
	// The wire carries it, and the aggregator takes it back.
	raw, _ := json.Marshal(FromPartial(p))
	var r Response
	_ = json.Unmarshal(raw, &r)
	back, err := r.ToPartial()
	if err != nil || r.Signature != "" || r.SignerIndex != 3 {
		t.Fatalf("wire: %v", err)
	}
	if err := agg.Add(*back); err != nil {
		t.Fatal(err)
	}
	sigs, err := agg.MidnightSignatures(k)
	if err != nil {
		t.Fatal(err)
	}
	n := l.Midnight.Network
	if sigs[2] != nil || n.Record.SignedPower(l.Leaf, sigs) != 3 {
		t.Fatal("the signatures held are not slots 0, 1, 3")
	}
	if got := agg.Signers(k); len(got) != 3 || got[2] != 3 {
		t.Fatalf("signers %v", got)
	}
}

func TestMidnightPartialsThatDoNotVerifyAreRefused(t *testing.T) {
	set, signers := mnSigners(t)
	l := mnLeg(set)
	tx := [32]byte{8}
	agg := NewAggregator(set)
	agg.Expect(tx, l)
	p, _ := signers[0].SignLeg(tx, l)
	moved := *p
	moved.SignerIndex = 1 // slot 0's signature named as slot 1's
	if err := agg.Add(moved); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("moved: %v", err)
	}
	empty := *p
	empty.SignerIndex = 5 // a slot with no power
	if err := agg.Add(empty); !errors.Is(err, ErrBadSigner) {
		t.Fatalf("empty slot: %v", err)
	}
	bls := *p
	bls.MNSig = nil
	if err := agg.Add(bls); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("no JubJub signature: %v", err)
	}
	// A JubJub partial for an EVM leg is refused.
	evm := intents.LegResult{Index: 1, Leg: derivation.Leg{ChainID: big.NewInt(11155111)}, Leaf: l.Leaf, State: intents.StateCertifying,
		Chain: set.Chains["11155111"]}
	agg.Expect(tx, evm)
	cross := *p
	cross.LegIndex = 1
	if err := agg.Add(cross); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("JubJub on an EVM leg: %v", err)
	}
}

func TestAMidnightKeyMustBeItsSlotsKey(t *testing.T) {
	set, keys, mk := v1settest.MidnightSet([]uint64{1, 1, 1, 1}, 4, 3)
	s, _ := NewSigner(set, keys[0], set.Validators[0].ID)
	if err := s.WithMidnight(mk[1]); err == nil {
		t.Fatal("validator-1 took validator-2's Midnight key")
	}
	// A validator outside the record signs no Midnight leg.
	set5, keys5, mk5 := v1settest.MidnightSet([]uint64{1, 1, 1, 1, 1}, 4, 3)
	s5, _ := NewSigner(set5, keys5[4], set5.Validators[4].ID)
	if err := s5.WithMidnight(mk5[0]); err != nil {
		t.Fatal(err) // not in any record: nothing to check
	}
	if _, err := s5.SignLeg([32]byte{1}, mnLeg(set5)); !errors.Is(err, ErrNotInRecord) {
		t.Fatalf("outside the record: %v", err)
	}
}
