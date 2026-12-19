// Copyright 2026 Certen Protocol

package govvote

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"

	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// SPEC-C D-2: what a transaction requires beyond its principal's set is derived from the transaction, never read from
// the evidence.

func txnOf(t *testing.T, body protocol.TransactionBody, headerAuthorities ...string) *protocol.Transaction {
	t.Helper()
	txn := &protocol.Transaction{Body: body}
	txn.Header.Principal = mustURL(t, acctData)
	for _, a := range headerAuthorities {
		txn.Header.Authorities = append(txn.Header.Authorities, mustURL(t, a))
	}
	return txn
}

// ignoreDisabled is protocol's TransactionType.RequireAuthorization(): true for updateAccountAuth only
// (protocol/access_control.go).
func TestDeriveRequired_EachRule(t *testing.T) {
	const d1, d2 = "acc://d1.acme/book", "acc://d2.acme/book"
	for _, c := range []struct {
		name   string
		txn    *protocol.Transaction
		extra  []string
		ignore bool
	}{
		{"writeData requires nothing more", txnOf(t, writeData("x")), nil, false},
		{"header authorities", txnOf(t, writeData("x"), d2, d1, d1), []string{d1, d2}, false},
		{"createDataAccount names authorities", txnOf(t, &protocol.CreateDataAccount{Url: mustURL(t, acctData),
			Authorities: []*urlT{mustURL(t, d1)}}), []string{d1}, false},
		{"updateKeyPage add with a delegate", txnOf(t, &protocol.UpdateKeyPage{Operation: []protocol.KeyPageOperation{
			&protocol.AddKeyOperation{Entry: protocol.KeySpecParams{KeyHash: make([]byte, 32), Delegate: mustURL(t, d1)}}}}),
			[]string{d1}, false},
		{"updateKeyPage update: the NEW entry's delegate", txnOf(t, &protocol.UpdateKeyPage{Operation: []protocol.KeyPageOperation{
			&protocol.UpdateKeyOperation{OldEntry: protocol.KeySpecParams{KeyHash: make([]byte, 32), Delegate: mustURL(t, d2)},
				NewEntry: protocol.KeySpecParams{KeyHash: make([]byte, 32), Delegate: mustURL(t, d1)}}}}),
			[]string{d1}, false},
		{"updateKeyPage threshold requires nothing more", txnOf(t, &protocol.UpdateKeyPage{Operation: []protocol.KeyPageOperation{
			&protocol.SetThresholdKeyPageOperation{Threshold: 2}}}), nil, false},
		{"updateAccountAuth add", txnOf(t, addAuthority(t, d1)), []string{d1}, true},
		{"updateAccountAuth remove requires nothing more", txnOf(t, removeAuthority(t, d1)), nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := DeriveRequired(c.txn)
			if err != nil {
				t.Fatal(err)
			}
			if !stringsEqual(got.Extra, c.extra) || got.IgnoreDisabled != c.ignore {
				t.Fatalf("derived %+v, want extra %v ignoreDisabled %v", got, c.extra, c.ignore)
			}
		})
	}
}

// Evidence that UNDERSTATES what the transaction requires is refused by the derivation itself - not left to a later
// check that might not catch it. Before the fix the stated values were used as given.
func TestEvidence_D2_UnderstatedRequirementsAreRefused(t *testing.T) {
	for _, name := range evidenceFixtures {
		for _, c := range []struct {
			what   string
			tamper func(t *testing.T, ev *Evidence)
		}{
			{"the governed transaction names a header authority the evidence omits", func(t *testing.T, ev *Evidence) {
				txn, err := decodeTransaction(ev.Transaction)
				if err != nil {
					t.Fatal(err)
				}
				txn.Header.Authorities = append(txn.Header.Authorities, mustURL(t, "acc://extra.acme/book"))
				b, err := txn.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				ev.Transaction = hex.EncodeToString(b)
			}},
			{"an extra authority stated that the transaction does not require", func(t *testing.T, ev *Evidence) {
				ev.Extra = append(ev.Extra, "acc://extra.acme/book")
			}},
			{"ignoreDisabled flipped", func(t *testing.T, ev *Evidence) { ev.IgnoreDisabled = !ev.IgnoreDisabled }},
		} {
			f := loadFixture(t, name)
			c.tamper(t, f.Evidence)
			_, err := verifyAtStatedBlock(f.Evidence)
			if err == nil || !strings.Contains(err.Error(), "the transaction requires") &&
				!strings.Contains(err.Error(), "transaction requires") {
				t.Fatalf("%s: %s: got %v, want the derivation's refusal", name, c.what, err)
			}
		}
	}
}

// verifyAtStatedBlock verifies evidence at the execution block it states: the tests that use it tamper with other
// members, and a verifier with a proof of execution would supply that same block.
func verifyAtStatedBlock(ev *Evidence) (*AccountVote, error) {
	var block int64
	if ev != nil && ev.AuthoritySet != nil {
		block = ev.AuthoritySet.Block
	}
	return VerifyEvidence(context.Background(), ev, block)
}

// Review M-1: the execution block and the principal are not the evidence's to choose.
func TestEvidence_ExecutionBlockAndPrincipalAreNotTheEvidences(t *testing.T) {
	for _, name := range evidenceFixtures {
		f := loadFixture(t, name)
		block := f.Evidence.AuthoritySet.Block
		if _, err := VerifyEvidence(context.Background(), f.Evidence, block); err != nil {
			t.Fatalf("%s: at its own block: %v", name, err)
		}
		if _, err := VerifyEvidence(context.Background(), f.Evidence, block+6); err == nil ||
			!strings.Contains(err.Error(), "other than the execution block") {
			t.Fatalf("%s: verified with the caller's execution block differing from the evidence's: %v", name, err)
		}
		f = loadFixture(t, name)
		f.Evidence.AuthoritySet.Block = block + 6 // the evidence lies about the block; the caller knows the truth
		if _, err := VerifyEvidence(context.Background(), f.Evidence, block); err == nil {
			t.Fatalf("%s: evidence stating another execution block verified", name)
		}
		f = loadFixture(t, name)
		f.Evidence.Account = "acc://someone-else.acme/data"
		if _, err := VerifyEvidence(context.Background(), f.Evidence, block); err == nil ||
			!strings.Contains(err.Error(), "the transaction's principal") {
			t.Fatalf("%s: evidence naming another principal: %v", name, err)
		}
	}
}
