package consensus

import (
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/midnight"
)

// The queue log names the recipient the member pays: a shielded member's coin key (its Recipient is zero), or the
// unshielded user or contract address.
func TestMidnightMemberRecipientLabel(t *testing.T) {
	var coin, enc, addr [32]byte
	coin[0], coin[7], enc[0], addr[0], addr[7] = 0xcd, 0x6a, 0x7a, 0x11, 0x88
	shielded := &MidnightMember{Shielded: &midnight.ShieldedRecipient{CoinKey: coin, EncryptionKey: enc}}
	if got := shielded.recipientLabel(); got != "shielded coin key cd0000000000006a" {
		t.Fatalf("shielded label %q", got)
	}
	user := &MidnightMember{Recipient: midnight.Recipient{Address: addr}}
	if got := user.recipientLabel(); got != "user 1100000000000088" {
		t.Fatalf("user label %q", got)
	}
	contract := &MidnightMember{Recipient: midnight.Recipient{Contract: true, Address: addr}}
	if got := contract.recipientLabel(); !strings.HasPrefix(got, "contract 11") {
		t.Fatalf("contract label %q", got)
	}
}
