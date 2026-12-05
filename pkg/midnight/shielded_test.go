// Copyright 2026 Certen Protocol

package midnight

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

// Phase B: a shielded transfer's leaf, commitment and the shielded address it is paid to.

func TestShieldedLeafMatchesTheContract(t *testing.T) {
	v := loadAccountVectors(t)
	if len(v.Shielded) < 100 {
		t.Fatalf("too few shielded vectors: %d", len(v.Shielded))
	}
	for i, c := range v.Shielded {
		amount, ok := new(big.Int).SetString(c.Amount, 10)
		if !ok {
			t.Fatal("bad amount")
		}
		tr := ShieldedTransfer{
			ChainID: dec(t, c.ChainID, 64), Account: b32(t, c.Account), ADIHash: b32(t, c.ADIHash), OperationID: b32(t, c.OperationID),
			AuthorityBook: b32(t, c.AuthorityBook), AuthorityPage: dec(t, c.AuthorityPage, 64), Color: b32(t, c.Color), Amount: amount,
			Recipient: ShieldedRecipient{CoinKey: b32(t, c.RecipientCoinKey), EncryptionKey: b32(t, c.RecipientEncryptionKey)},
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
	}
}

// The two leaf kinds can never stand for each other: the same fields under the two domains give different leaves.
func TestShieldedAndUnshieldedLeavesDiffer(t *testing.T) {
	key := [32]byte{7}
	enc := [32]byte{9}
	common := func() (uint64, [32]byte, *big.Int) { return 6436001, [32]byte{1}, big.NewInt(5) }
	chain, acct, amt := common()
	u := Transfer{ChainID: chain, Account: acct, Amount: amt, Recipient: Recipient{Address: key}, NotAfter: 10}
	s := ShieldedTransfer{ChainID: chain, Account: acct, Amount: amt, Recipient: ShieldedRecipient{CoinKey: key, EncryptionKey: enc}, NotAfter: 10}
	lu, err := u.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	ls, err := s.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if lu == ls {
		t.Fatal("a shielded leaf equals an unshielded one")
	}
	s2 := s
	s2.Recipient.EncryptionKey = [32]byte{10}
	if l2, _ := s2.Leaf(); l2 == ls {
		t.Fatal("the encryption key is not bound")
	}
}

func TestShieldedLeafRefusesWhatTheContractRefuses(t *testing.T) {
	ok := ShieldedTransfer{Amount: big.NewInt(1), Recipient: ShieldedRecipient{CoinKey: [32]byte{1}, EncryptionKey: [32]byte{2}}}
	if _, err := ok.Leaf(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*ShieldedTransfer){
		"zero amount":         func(s *ShieldedTransfer) { s.Amount = big.NewInt(0) },
		"2^128":               func(s *ShieldedTransfer) { s.Amount = new(big.Int).Lsh(big.NewInt(1), 128) },
		"no amount":           func(s *ShieldedTransfer) { s.Amount = nil },
		"zero coin key":       func(s *ShieldedTransfer) { s.Recipient.CoinKey = [32]byte{} },
		"zero encryption key": func(s *ShieldedTransfer) { s.Recipient.EncryptionKey = [32]byte{} },
	} {
		s := ok
		mut(&s)
		if _, err := s.Leaf(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// The commitment, recomputed from its documented layout, and distinct from a user leg's for the same coin key.
func TestShieldedCommitmentLayout(t *testing.T) {
	to := ShieldedRecipient{CoinKey: [32]byte{0x11}, EncryptionKey: [32]byte{0x22}}
	token := [32]byte{0x33}
	amount := big.NewInt(1_250_000)
	got, err := ShieldedExecutionCommitment(6436001, to, token, amount)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write([]byte("certen:mn:commit:v1"))
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], 6436001)
	h.Write(c[:])
	h.Write([]byte{3})
	h.Write(to.CoinKey[:])
	h.Write(token[:])
	var a [16]byte
	amount.FillBytes(a[:])
	h.Write(a[:])
	h.Write(to.EncryptionKey[:])
	if want := h.Sum(nil); hex.EncodeToString(got[:]) != hex.EncodeToString(want) {
		t.Fatalf("commitment %x, layout gives %x", got, want)
	}
	user, err := ExecutionCommitment(6436001, Recipient{Address: to.CoinKey}, token, amount)
	if err != nil {
		t.Fatal(err)
	}
	if user == got {
		t.Fatal("a shielded commitment equals a user one")
	}
	if _, err := ShieldedExecutionCommitment(6436001, ShieldedRecipient{CoinKey: to.CoinKey}, token, amount); err == nil {
		t.Fatal("a commitment without an encryption key")
	}
}

// Addresses encoded by Midnight's own wallet-sdk-address-format (ShieldedAddress.codec, coin key 0x11.., encryption key 0x22..).
func TestParseShieldedAddress(t *testing.T) {
	want := ShieldedRecipient{}
	for i := range want.CoinKey {
		want.CoinKey[i], want.EncryptionKey[i] = 0x11, 0x22
	}
	for network, addr := range map[string]string{
		"preview":    "mn_shield-addr_preview1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsmyslu0",
		"preprod":    "mn_shield-addr_preprod1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsyfch3a",
		"":           "mn_shield-addr1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsf889c9",
		"undeployed": "mn_shield-addr_undeployed1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsadtwd4",
	} {
		got, net, err := ParseShieldedAddress(addr)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		if got != want || net != network {
			t.Fatalf("%s: got %x/%x on %q", network, got.CoinKey, got.EncryptionKey, net)
		}
		// A changed character breaks the checksum.
		bad := []byte(addr)
		bad[len(bad)-10] ^= 1
		if _, _, err := ParseShieldedAddress(string(bad)); err == nil {
			t.Fatalf("%s: a corrupted address parsed", network)
		}
	}
	// An unshielded address is not a shielded one, and the reverse.
	if _, _, err := ParseShieldedAddress("mn_addr_preview16g23rqe8tt5adda59wxew3kqdu9stynyxr407utpfahzjytar8jqul4k4q"); err == nil {
		t.Fatal("an unshielded address parsed as shielded")
	}
	if _, _, err := ParseUnshieldedAddress(strings.TrimSpace("mn_shield-addr_preview1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygjyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygsmyslu0")); err == nil {
		t.Fatal("a shielded address parsed as unshielded")
	}
}

func TestParseShieldedTokenAndRecipient(t *testing.T) {
	if _, err := ParseShieldedToken(""); err == nil {
		t.Fatal("an empty shielded token accepted")
	}
	if _, err := ParseShieldedToken(strings.Repeat("00", 32)); err == nil {
		t.Fatal("the all-zero type accepted as a shielded token")
	}
	if tok, err := ParseShieldedToken(strings.Repeat("ab", 32)); err != nil || tok[0] != 0xab {
		t.Fatal(err)
	}
	if _, err := ParseShieldedRecipient(strings.Repeat("11", 32), ""); err == nil {
		t.Fatal("a recipient without an encryption key accepted")
	}
	if _, err := ParseShieldedRecipient(strings.Repeat("00", 32), strings.Repeat("22", 32)); err == nil {
		t.Fatal("a zero coin key accepted")
	}
}
