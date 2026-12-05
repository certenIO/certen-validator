// Copyright 2026 Certen Protocol

package consensus

import (
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/midnight"
)

// Phase B: a leg paying a shielded address.

var (
	shCoinKey = [32]byte{0x77, 0x77}
	shEncKey  = [32]byte{0x78, 0x78}
	shToken   = [32]byte{0x5e, 0x5e}
)

// shieldedLeg makes the intent's Midnight leg a shielded transfer of amount, with its commitment.
func shieldedLeg(t *testing.T, amount int64) func(leg, ep map[string]any) {
	return func(_, ep map[string]any) {
		c, err := midnight.ShieldedExecutionCommitment(uint64(mnLocal), midnight.ShieldedRecipient{CoinKey: shCoinKey, EncryptionKey: shEncKey}, shToken, big.NewInt(amount))
		if err != nil {
			t.Fatal(err)
		}
		ep["targetKind"], ep["target"], ep["targetEncryptionKey"] = "shielded", hex.EncodeToString(shCoinKey[:]), hex.EncodeToString(shEncKey[:])
		ep["token"], ep["value"], ep["executionCommitment"] = hex.EncodeToString(shToken[:]), big.NewInt(amount).String(), "0x"+hex.EncodeToString(c[:])
	}
}

func TestMidnightMemberReadsAShieldedLeg(t *testing.T) {
	m, err := MidnightMemberFor(midnightIntent(t, shieldedLeg(t, 40)), mnLocal, mnCommit)
	if err != nil {
		t.Fatal(err)
	}
	if m.Shielded == nil || m.Shielded.CoinKey != shCoinKey || m.Shielded.EncryptionKey != shEncKey || m.Token != shToken ||
		m.Amount.Int64() != 40 || m.Recipient != (midnight.Recipient{}) {
		t.Fatalf("member: %+v", m)
	}
	tr := m.Transfer([32]byte{1}, 1)
	if tr.EntryPoint() != midnight.EntryPointExecuteShielded || tr.Kind() != midnight.TargetKindShielded {
		t.Fatalf("transfer: %s %s", tr.EntryPoint(), tr.Kind())
	}
	leaf, err := tr.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	st, _ := tr.Shield()
	if want, _ := st.Leaf(); leaf != want {
		t.Fatal("the member's leaf is not the shielded leaf")
	}
	// The member's copy is its own: changing the transfer's recipient does not change the member.
	tr.Shielded.CoinKey[0] ^= 1
	if m.Shielded.CoinKey != shCoinKey {
		t.Fatal("the transfer shares the member's recipient")
	}
}

func TestMidnightMemberRefusesAShieldedLegItCannotPay(t *testing.T) {
	cases := map[string]func(leg, ep map[string]any){
		"commitment of the user kind": func(_, ep map[string]any) {
			c, _ := midnight.ExecutionCommitment(uint64(mnLocal), midnight.Recipient{Address: shCoinKey}, shToken, big.NewInt(40))
			ep["executionCommitment"] = "0x" + hex.EncodeToString(c[:])
		},
		"another encryption key":       func(_, ep map[string]any) { ep["targetEncryptionKey"] = strings.Repeat("79", 32) },
		"no encryption key":            func(_, ep map[string]any) { delete(ep, "targetEncryptionKey") },
		"zero encryption key":          func(_, ep map[string]any) { ep["targetEncryptionKey"] = strings.Repeat("00", 32) },
		"no token (no shielded NIGHT)": func(_, ep map[string]any) { ep["token"] = "" },
		"zero token":                   func(_, ep map[string]any) { ep["token"] = strings.Repeat("00", 32) },
		"another amount":               func(_, ep map[string]any) { ep["value"] = "41" },
	}
	for name, edit := range cases {
		e := edit
		if _, err := MidnightMemberFor(midnightIntent(t, func(leg, ep map[string]any) { shieldedLeg(t, 40)(leg, ep); e(leg, ep) }), mnLocal, mnCommit); !errors.Is(err, ErrMidnightMember) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Above 2^64-1 no shielded coin exists: refused even with a matching commitment.
	big65 := new(big.Int).Lsh(big.NewInt(1), 64)
	over := func(_, ep map[string]any) {
		c, _ := midnight.ShieldedExecutionCommitment(uint64(mnLocal), midnight.ShieldedRecipient{CoinKey: shCoinKey, EncryptionKey: shEncKey}, shToken, big65)
		ep["targetKind"], ep["target"], ep["targetEncryptionKey"] = "shielded", hex.EncodeToString(shCoinKey[:]), hex.EncodeToString(shEncKey[:])
		ep["token"], ep["value"], ep["executionCommitment"] = hex.EncodeToString(shToken[:]), big65.String(), "0x"+hex.EncodeToString(c[:])
	}
	if _, err := MidnightMemberFor(midnightIntent(t, over), mnLocal, mnCommit); err == nil || !strings.Contains(err.Error(), "2^64-1") {
		t.Errorf("2^64: %v", err)
	}
	// An unshielded leg naming an encryption key is refused: the key would be signed by nobody.
	if _, err := MidnightMemberFor(midnightIntent(t, func(_, ep map[string]any) { ep["targetEncryptionKey"] = strings.Repeat("78", 32) }), mnLocal, mnCommit); !errors.Is(err, ErrMidnightMember) {
		t.Errorf("user leg with an encryption key: %v", err)
	}
}
