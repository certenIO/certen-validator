// Copyright 2026 Certen Protocol

package midnightlane

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/midnight"
)

// Phase B: the lane's judgement of a shielded member against real account states read from the local Midnight network
// (pkg/proof/testdata: midnight-component5-shielded.json, a version 2 account funded with 200 of a shielded test token
// and paid out 60 then 140; midnight-component5.json, a version 1 account).

type laneVector struct {
	ChainID       string `json:"chainId"`
	Account       string `json:"account"`
	ADIHash       string `json:"adiHash"`
	GoverningBook string `json:"governingBook"`
	Token         string `json:"token"`
	Executes      []struct {
		OperationID            string `json:"operationId"`
		AuthorityPage          string `json:"authorityPage"`
		Amount                 string `json:"amount"`
		Recipient              string `json:"recipient"`
		RecipientEncryptionKey string `json:"recipientEncryptionKey"`
		NotBefore              string `json:"notBefore"`
		NotAfter               string `json:"notAfter"`
		StateAfter             string `json:"stateAfter"`
	} `json:"executes"`
}

func loadLaneVector(t *testing.T, name string) *laneVector {
	t.Helper()
	raw, err := os.ReadFile("../proof/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var v laneVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func h32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := midnight.ParseHex32(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func u64(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// rosterOf is the roster whose set is the account's own, so a judgement reaches the holding check.
func rosterOf(t *testing.T, state []byte) *Roster {
	t.Helper()
	_, acct, err := CheckGenuine(state)
	if err != nil {
		t.Fatal(err)
	}
	set := SetOf(acct)
	var parts []string
	for i, p := range set.Powers {
		if p > 0 {
			parts = append(parts, fmt.Sprintf("v%d:%s:%d", i, midnight.PointHex(set.Keys[i]), p))
		}
	}
	r, err := ParseRoster(strings.Join(parts, ","))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// shieldedMember is a fresh (unconsumed) shielded member on the vector's account, paying amount of its token.
func shieldedMember(t *testing.T, v *laneVector, amount int64) (*consensus.MidnightMember, *view) {
	t.Helper()
	e := v.Executes[0]
	chain, _ := strconv.ParseInt(v.ChainID, 10, 64)
	token := midnight.NativeToken
	if v.Token != "" {
		token = h32(t, v.Token)
	}
	m := &consensus.MidnightMember{IntentID: "i-sh", ChainID: chain, LegID: "leg-1", Account: h32(t, v.Account), ADIHash: h32(t, v.ADIHash),
		Token: token, Amount: big.NewInt(amount), NotBefore: u64(t, e.NotBefore), NotAfter: u64(t, e.NotAfter),
		Shielded: &midnight.ShieldedRecipient{CoinKey: [32]byte{0x77}, EncryptionKey: [32]byte{0x78}}}
	m.OperationID[0] = 0x0f
	tr := m.Transfer(h32(t, v.GoverningBook), 9)
	leaf, err := tr.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	return m, &view{transfer: tr, leaf: leaf, head: midnight.Block{Height: 100, TimeMillis: int64(m.NotBefore+60) * 1000}}
}

func stateOf(t *testing.T, v *laneVector, i int) []byte {
	t.Helper()
	b, err := hex.DecodeString(v.Executes[i].StateAfter)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHoldingIsTheShieldedCoinOfTheMembersToken(t *testing.T) {
	v := loadLaneVector(t, "midnight-component5-shielded.json")
	m, _ := shieldedMember(t, v, 1)
	for i, want := range []int64{140, 0} { // 200 deposited, 60 then 140 paid
		cs, acct, err := CheckGenuine(stateOf(t, v, i))
		if err != nil {
			t.Fatal(err)
		}
		if acct.Version != 2 {
			t.Fatalf("version %d", acct.Version)
		}
		if got := Holding(cs, acct, m); got.Int64() != want {
			t.Fatalf("after execute %d the account holds %s, want %d", i, got, want)
		}
		// Unshielded, the same token is not held at all: a shielded coin is not an unshielded balance.
		u := *m
		u.Shielded = nil
		if got := Holding(cs, acct, &u); got.Sign() != 0 {
			t.Fatalf("an unshielded member reads %s of a shielded token", got)
		}
	}
}

func TestJudgeStateOfAShieldedMember(t *testing.T) {
	v := loadLaneVector(t, "midnight-component5-shielded.json")
	state := stateOf(t, v, 0) // holds 140
	roster := rosterOf(t, state)

	m, w := shieldedMember(t, v, 140)
	w.judgeState(state, m, roster)
	if w.failure != "" || w.wait != "" || w.consumed || w.account == nil {
		t.Fatalf("a payable member: %+v", w)
	}
	m, w = shieldedMember(t, v, 141)
	w.judgeState(state, m, roster)
	if w.failure != "" || !strings.Contains(w.wait, "holds 140") {
		t.Fatalf("an underfunded member must wait: %+v", w)
	}

	// The member the account already paid: its leaf is consumed in the state after that execute.
	e := v.Executes[0]
	m, _ = shieldedMember(t, v, 60)
	m.OperationID, m.NotBefore, m.NotAfter = h32(t, e.OperationID), u64(t, e.NotBefore), u64(t, e.NotAfter)
	m.Shielded = &midnight.ShieldedRecipient{CoinKey: h32(t, e.Recipient), EncryptionKey: h32(t, e.RecipientEncryptionKey)}
	tr := m.Transfer(h32(t, v.GoverningBook), u64(t, e.AuthorityPage))
	leaf, _ := tr.Leaf()
	w = &view{transfer: tr, leaf: leaf, head: midnight.Block{Height: 100, TimeMillis: int64(m.NotBefore+60) * 1000}}
	w.judgeState(state, m, roster)
	if !w.consumed || w.failure != "" {
		t.Fatalf("the paid member: %+v", w)
	}
}

func TestJudgeStateRefusesAShieldedMemberOnAVersion1Account(t *testing.T) {
	v1 := loadLaneVector(t, "midnight-component5.json")
	state := stateOf(t, v1, 0)
	m, w := shieldedMember(t, v1, 1)
	m.Token = [32]byte{0x5e}
	w.judgeState(state, m, rosterOf(t, state))
	if !strings.Contains(w.failure, "version 1, which cannot pay a shielded transfer") {
		t.Fatalf("a shielded member on a version 1 account: %+v", w)
	}
}
