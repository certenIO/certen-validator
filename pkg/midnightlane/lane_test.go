// Copyright 2026 Certen Protocol

package midnightlane

import (
	"fmt"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/midnight"
)

var testSecret = []byte(strings.Repeat("roster-test-secret", 2))

func testRoster(t *testing.T, powers ...int) (*Roster, []*midnight.Key) {
	t.Helper()
	var parts []string
	var keys []*midnight.Key
	for i, p := range powers {
		k, err := midnight.DeriveKey(fmt.Sprintf("v%d", i), testSecret)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, k)
		parts = append(parts, fmt.Sprintf("v%d:%s:%d", i, midnight.PointHex(k.PublicKey()), p))
	}
	r, err := ParseRoster(strings.Join(parts, ","))
	if err != nil {
		t.Fatal(err)
	}
	return r, keys
}

func TestRosterThresholdIsTheContractsTwoThirds(t *testing.T) {
	for _, c := range []struct {
		powers []int
		want   uint32
	}{{[]int{1}, 1}, {[]int{1, 1, 1}, 2}, {[]int{1, 1, 1, 1}, 3}, {[]int{1, 1, 1, 1, 1}, 4}, {[]int{5, 1, 1}, 5}, {[]int{1, 1, 1, 1, 1, 1, 1, 1}, 6}} {
		r, _ := testRoster(t, c.powers...)
		total := 0
		for _, p := range c.powers {
			total += p
		}
		if r.Threshold != c.want || 3*int(r.Threshold) < 2*total || int(r.Threshold) > total {
			t.Errorf("powers %v: threshold %d, want %d", c.powers, r.Threshold, c.want)
		}
	}
	s := func() *Roster { r, _ := testRoster(t, 1, 1, 1); return r }().Set()
	if s.Powers[3] != 0 || !s.Keys[7].X.IsZero() || !s.Keys[7].Y.IsOne() {
		t.Fatal("empty slots must be the identity with power 0")
	}
}

func TestRosterRefusesMalformedEntries(t *testing.T) {
	r, keys := testRoster(t, 1, 1)
	pk := midnight.PointHex(keys[0].PublicKey())
	for _, bad := range []string{"", "v0:" + pk, "v0:" + pk + ":0", "v0:" + pk + ":65536", "v0:" + pk + ":1,v0:" + pk + ":1",
		"v0:" + pk + ":1,v1:" + pk + ":1", "v0:" + strings.Repeat("00", 64) + ":1"} {
		if _, err := ParseRoster(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	var nine []string
	for i := 0; i < 9; i++ {
		k, _ := midnight.DeriveKey(fmt.Sprintf("n%d", i), testSecret)
		nine = append(nine, fmt.Sprintf("n%d:%s:1", i, midnight.PointHex(k.PublicKey())))
	}
	if _, err := ParseRoster(strings.Join(nine, ",")); err == nil {
		t.Error("nine validators accepted for eight slots")
	}
	if err := r.CheckOwnKey("v1", keys[0]); err == nil {
		t.Error("a validator was let sign under another's slot")
	}
	if err := r.CheckOwnKey("v0", keys[0]); err != nil {
		t.Error(err)
	}
}

func testMember() *consensus.MidnightMember {
	m := &consensus.MidnightMember{IntentID: "i-1", ADIURL: "acc://a.acme", ChainID: 6436099, LegID: "leg-1",
		Recipient: midnight.Recipient{Contract: true, Address: [32]byte{7}}, Amount: big.NewInt(42), NotBefore: 1000, NotAfter: 5000}
	m.Account[0], m.OperationID[0], m.ADIHash[0] = 1, 2, 3
	return m
}

func TestStoreRestoresEveryField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane.json")
	e := &entry{member: testMember(), attestation: "snap", commitHeight: 9, queuedAt: time.Unix(10, 0).UTC(), txHash: "ab",
		submittedAt: time.Unix(11, 0).UTC(), decided: "settled", reason: "r", decidedAt: time.Unix(12, 0).UTC(), settledTx: "cd",
		attested: true, peerCycle: true}
	if err := save(path, map[string]*entry{key("i-1", 6436099): e}, jsonCodec{}); err != nil {
		t.Fatal(err)
	}
	got, err := load(path, jsonCodec{})
	if err != nil {
		t.Fatal(err)
	}
	g := got[key("i-1", 6436099)]
	if g == nil || g.member.Amount.Int64() != 42 || !g.member.Recipient.Contract || g.member.Account != e.member.Account ||
		g.attestation != "snap" || g.txHash != "ab" || g.decided != "settled" || g.settledTx != "cd" || !g.attested ||
		!g.peerCycle || g.commitHeight != 9 || g.member.NotAfter != 5000 {
		t.Fatalf("restored %+v", g)
	}
}

func TestStoreRestoresAShieldedMember(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lane.json")
	m := testMember()
	m.Recipient = midnight.Recipient{}
	m.Shielded = &midnight.ShieldedRecipient{CoinKey: [32]byte{0x77}, EncryptionKey: [32]byte{0x78}}
	m.Token = [32]byte{0x5e}
	if err := save(path, map[string]*entry{key(m.IntentID, 6436099): {member: m, queuedAt: time.Unix(10, 0).UTC()}}, jsonCodec{}); err != nil {
		t.Fatal(err)
	}
	got, err := load(path, jsonCodec{})
	if err != nil {
		t.Fatal(err)
	}
	g := got[key(m.IntentID, 6436099)].member
	if g.Shielded == nil || *g.Shielded != *m.Shielded || g.Recipient != (midnight.Recipient{}) || g.Token != m.Token {
		t.Fatalf("restored %+v", g)
	}
	before, _ := m.Transfer([32]byte{1}, 1).Leaf()
	after, _ := g.Transfer([32]byte{1}, 1).Leaf()
	if before != after {
		t.Fatal("the restored member's leaf differs")
	}
}

func TestLeadershipRotatesFromCommitTimeTheSameEverywhere(t *testing.T) {
	r, _ := testRoster(t, 1, 1, 1, 1)
	l := &Lane{cfg: Config{Roster: r, Turn: time.Minute}}
	m := testMember()
	leaf := [32]byte{0, 0, 0, 0, 0, 0, 0, 5}
	at := func(s int64) int { return l.turnHolder(m, leaf, time.Unix(int64(m.NotBefore)+s, 0)) }
	if at(0) != 1 || at(59) != 1 || at(60) != 2 || at(180) != 0 || at(-30) != 1 {
		t.Fatalf("turns %d %d %d %d %d", at(0), at(59), at(60), at(180), at(-30))
	}
}
