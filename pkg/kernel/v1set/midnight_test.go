package v1set_test

import (
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
	"github.com/certen/independant-validator/pkg/midnight"
)

func TestASetServesAMidnightNetworkWithItsRecord(t *testing.T) {
	s, _, mk := v1settest.MidnightSet([]uint64{1, 1, 1, 1}, 4, 3)
	n, ok := s.ServesMidnight(big.NewInt(6436001))
	if !ok {
		t.Fatal("Preview is not served")
	}
	if _, evm := s.Serves(big.NewInt(6436001)); evm {
		t.Fatal("Preview is served as an EVM chain")
	}
	if n.Slot("validator-3") != 2 || n.Slot("validator-9") != -1 || n.Record.Threshold != 3 {
		t.Fatal("slots or threshold wrong")
	}
	if pk := mk[2].PublicKey(); !n.Record.Keys[2].Equal(&pk) || n.RecordID != n.Record.ID(6436001) {
		t.Fatal("record keys or id wrong")
	}
	var mnk *v1set.Kernel
	for i := range s.Kernels {
		if s.Kernels[i].ChainID.Int64() == 6436001 {
			mnk = &s.Kernels[i]
		}
	}
	if mnk == nil || mnk.Address[0] != 0xa0 || mnk.Kernel != [20]byte(mnk.Address[12:]) {
		t.Fatal("the Midnight kernel's address or word is wrong")
	}
}

func TestBadMidnightNetworksAreRefused(t *testing.T) {
	cases := map[string]func(f *v1set.File){
		"not a Midnight chain": func(f *v1set.File) { f.Midnight[0].ChainID = "11155112" },
		"listed twice":         func(f *v1set.File) { f.Midnight = append(f.Midnight, f.Midnight[0]) },
		"also an EVM chain": func(f *v1set.File) {
			f.Chains = append(f.Chains, v1set.FileChain{ChainID: "6436001", Verifier: v1settest.Verifier})
		},
		"threshold below 2/3":      func(f *v1set.File) { f.Midnight[0].Threshold = 2 },
		"threshold past the power": func(f *v1set.File) { f.Midnight[0].Threshold = 5 },
		"a repeated id":            func(f *v1set.File) { f.Midnight[0].Validators[1].ID = "validator-1" },
		"a repeated key":           func(f *v1set.File) { f.Midnight[0].Validators[1].PublicKey = f.Midnight[0].Validators[0].PublicKey },
		"power 0":                  func(f *v1set.File) { f.Midnight[0].Validators[0].Power = 0 },
		"the identity as a key":    func(f *v1set.File) { f.Midnight[0].Validators[0].PublicKey = strings.Repeat("0", 127) + "1" },
		"nine validators": func(f *v1set.File) {
			f.Midnight[0].Validators = append(f.Midnight[0].Validators, f.Midnight[0].Validators...)
		},
		"a 20-byte Midnight kernel": func(f *v1set.File) { f.Kernels[1].Kernel = v1settest.Kernel },
	}
	for name, mut := range cases {
		f, _ := v1settest.File([]uint64{1, 1, 1, 1})
		v1settest.WithMidnight(&f, 4, 3)
		mut(&f)
		raw, _ := json.Marshal(f)
		if _, err := v1set.Parse(raw); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// A set with only a Midnight network is a set.
	f, _ := v1settest.File([]uint64{1})
	f.Chains, f.Kernels = nil, nil
	v1settest.WithMidnight(&f, 1, 1)
	raw, _ := json.Marshal(f)
	if _, err := v1set.Parse(raw); err != nil {
		t.Fatal(err)
	}
	_ = midnight.Slots
}
