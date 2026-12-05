// Copyright 2026 Certen Protocol

package main

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/certen/independant-validator/accumulate-lite-client-2/liteclient/proof/govvote"
	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// The principal's authority set is the one the transaction was judged against - the set BEFORE it executed (SPEC-C
// D-1) - not the one the network holds today. accountAuthAt replays it with govvote.ReplayAccountAuth; each test
// builds a main chain and names the governed transaction's entry.

const (
	aDataAcct = "acc://p.acme/data"
	aBookP    = "acc://p.acme/book"
	aBookX    = "acc://x.acme/book"
)

func authOf(t *testing.T, books ...string) *protocol.AccountAuth {
	t.Helper()
	a := new(protocol.AccountAuth)
	for _, b := range books {
		a.AddAuthority(mustURL(t, b))
	}
	return a
}

func mainChain(t *testing.T, bodies ...protocol.TransactionBody) []*protocol.Transaction {
	t.Helper()
	txns := []*protocol.Transaction{{Header: protocol.TransactionHeader{Principal: mustURL(t, aDataAcct)},
		Body: &protocol.CreateDataAccount{Url: mustURL(t, aDataAcct)}}}
	for _, b := range bodies {
		txns = append(txns, &protocol.Transaction{Header: protocol.TransactionHeader{Principal: mustURL(t, aDataAcct)}, Body: b})
	}
	return txns
}

// replayFor replays the chain for the transaction at entry `tx`: entry i is recorded at block 10*i, and the
// transaction executes in block 10*tx, as receipts would bind them.
func replayFor(t *testing.T, initial *protocol.AccountAuth, txns []*protocol.Transaction, tx int) (*protocol.AccountAuth,
	*protocol.AccountAuth, error) {
	t.Helper()
	blocks := map[int]int64{}
	for i, txn := range txns {
		if govvote.NeedsBlock(i, txn) {
			blocks[i] = int64(10 * i)
		}
	}
	return govvote.ReplayAccountAuth(mustURL(t, aDataAcct), initial, txns, blocks, int64(10*tx), tx)
}

func addAuth(t *testing.T, book string) *protocol.UpdateAccountAuth {
	return &protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{
		&protocol.AddAccountAuthorityOperation{Authority: mustURL(t, book)}}}
}

// An authority added AFTER execution did not govern the transaction. Reading
// the live set would require its vote; the replay does not.
func TestAccountAuth_AuthorityAddedAfterExecutionIsNotRequired(t *testing.T) {
	txns := mainChain(t, &protocol.WriteData{}, addAuth(t, aBookX))
	atExec, live, err := replayFor(t, authOf(t, aBookP), txns, 1)
	if err != nil {
		t.Fatal(err)
	}
	if !authEqual(atExec, authOf(t, aBookP)) {
		t.Fatalf("set at execution = %s, want [%s]", describeAuth(atExec), aBookP)
	}
	if authEqual(atExec, live) {
		t.Fatalf("the live set %s must differ from the set at execution, or this test proves nothing", describeAuth(live))
	}
}

// An authority disabled before execution does not vote; one disabled after it
// did. The live set has it disabled in both cases.
func TestAccountAuth_DisableIsJudgedAtExecution(t *testing.T) {
	disable := &protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{
		&protocol.DisableAccountAuthOperation{Authority: mustURL(t, aBookX)}}}
	txns := mainChain(t, &protocol.WriteData{}, disable, &protocol.WriteData{})

	after, _, err := replayFor(t, authOf(t, aBookP, aBookX), txns, 3)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := after.GetAuthority(mustURL(t, aBookX)); !e.Disabled {
		t.Fatalf("executed after the disable: %s must be disabled", aBookX)
	}

	before, live, err := replayFor(t, authOf(t, aBookP, aBookX), txns, 1)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := before.GetAuthority(mustURL(t, aBookX)); e.Disabled {
		t.Fatalf("executed before the disable: %s must still be enabled", aBookX)
	}
	if e, _ := live.GetAuthority(mustURL(t, aBookX)); !e.Disabled {
		t.Fatalf("the live set must have %s disabled", aBookX)
	}
}

// SPEC-C D-1: a transaction that is itself the disable is judged against the set before it - with the authority
// still enabled. Before the fix the set after it was used.
func TestAccountAuth_D1_TheUpdateItselfIsJudgedAgainstTheSetBeforeIt(t *testing.T) {
	disable := &protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{
		&protocol.DisableAccountAuthOperation{Authority: mustURL(t, aBookX)}}}
	txns := mainChain(t, disable)
	set, _, err := replayFor(t, authOf(t, aBookP, aBookX), txns, 1)
	if err != nil {
		t.Fatal(err)
	}
	if e, _ := set.GetAuthority(mustURL(t, aBookX)); e.Disabled {
		t.Fatalf("the disable was judged against its own effect: %s", describeAuth(set))
	}
}

// SPEC-C D-1: an identity's UpdateAccountAuth in the execution block cannot be ordered against the transaction.
func TestAccountAuth_D1_AncestorUpdateInTheExecutionBlock(t *testing.T) {
	txns := mainChain(t, addAuth(t, aBookX))
	blocks := map[int]int64{0: 10, 1: 100}
	_, _, err := govvote.ReplayAccountAuth(mustURL(t, aDataAcct), authOf(t, aBookP), txns, blocks, 100, -1)
	var same govvote.SameBlockAuthUpdate
	if !errors.As(err, &same) {
		t.Fatalf("got %v, want SameBlockAuthUpdate", err)
	}
}

// An UpdateAccountAuth the executor could not have applied means the replay is
// not the chain's history; it must refuse rather than guess.
func TestAccountAuth_ImpossibleOperationRefuses(t *testing.T) {
	txns := mainChain(t, &protocol.WriteData{}, &protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{
		&protocol.RemoveAccountAuthorityOperation{Authority: mustURL(t, aBookX)}}})
	if _, _, err := replayFor(t, authOf(t, aBookP), txns, 1); err == nil {
		t.Fatal("removing an authority the account never had must refuse the replay")
	}
}

// An UpdateAccountAuth on this chain naming another principal is not this
// account's history.
func TestAccountAuth_ForeignPrincipalRefuses(t *testing.T) {
	txns := mainChain(t, &protocol.WriteData{})
	txns = append(txns, &protocol.Transaction{Header: protocol.TransactionHeader{Principal: mustURL(t, "acc://other.acme/data")},
		Body: addAuth(t, aBookX)})
	if _, _, err := replayFor(t, authOf(t, aBookP), txns, 1); err == nil {
		t.Fatal("an updateAccountAuth naming another principal must refuse the replay")
	}
}

// SPEC-C D-2: the offline verifier derives what a transaction requires (govvote.DeriveRequired) from the typed
// transaction; the CLI derives it from the JSON form G0 carries (extraAuthoritiesFromTransaction). The two must agree
// on every rule, or evidence the CLI builds would be refused offline.
func TestExtraAuthorities_CLIAndOfflineDerivationsAgree(t *testing.T) {
	const d1, d2 = "acc://d1.acme/book", "acc://D2.acme/book"
	key := make([]byte, 32)
	bodies := []protocol.TransactionBody{
		&protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: [][]byte{[]byte("x")}}},
		&protocol.CreateDataAccount{Url: mustURL(t, aDataAcct), Authorities: []*url.URL{mustURL(t, d1), mustURL(t, d2)}},
		&protocol.CreateIdentity{Url: mustURL(t, "acc://n.acme"), KeyBookUrl: mustURL(t, "acc://n.acme/book"),
			Authorities: []*url.URL{mustURL(t, d1)}},
		&protocol.CreateKeyBook{Url: mustURL(t, "acc://p.acme/book2"), PublicKeyHash: key, Authorities: []*url.URL{mustURL(t, d2)}},
		&protocol.CreateTokenAccount{Url: mustURL(t, "acc://p.acme/tokens"), TokenUrl: mustURL(t, "acc://ACME"),
			Authorities: []*url.URL{mustURL(t, d1)}},
		&protocol.UpdateKeyPage{Operation: []protocol.KeyPageOperation{
			&protocol.AddKeyOperation{Entry: protocol.KeySpecParams{KeyHash: key, Delegate: mustURL(t, d1)}},
			&protocol.UpdateKeyOperation{OldEntry: protocol.KeySpecParams{KeyHash: key, Delegate: mustURL(t, aBookX)},
				NewEntry: protocol.KeySpecParams{KeyHash: key, Delegate: mustURL(t, d2)}},
			&protocol.RemoveKeyOperation{Entry: protocol.KeySpecParams{KeyHash: key}},
			&protocol.SetThresholdKeyPageOperation{Threshold: 1}}},
		&protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{
			&protocol.AddAccountAuthorityOperation{Authority: mustURL(t, d1)},
			&protocol.DisableAccountAuthOperation{Authority: mustURL(t, aBookP)}}},
	}
	for _, body := range bodies {
		for _, header := range [][]string{nil, {d2, aBookX}} {
			txn := &protocol.Transaction{Body: body}
			txn.Header.Principal = mustURL(t, aDataAcct)
			for _, h := range header {
				txn.Header.Authorities = append(txn.Header.Authorities, mustURL(t, h))
			}
			typed, err := govvote.DeriveRequired(txn)
			if err != nil {
				t.Fatalf("%v: offline: %v", body.Type(), err)
			}
			b, err := json.Marshal(txn)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]interface{}
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatal(err)
			}
			cli, err := extraAuthoritiesFromTransaction(m)
			if err != nil {
				t.Fatalf("%v: CLI: %v", body.Type(), err)
			}
			if len(cli.URLs) != len(typed.Extra) || cli.IgnoreDisabled != typed.IgnoreDisabled {
				t.Fatalf("%v header %v: CLI %v %v, offline %v %v", body.Type(), header, cli.URLs, cli.IgnoreDisabled,
					typed.Extra, typed.IgnoreDisabled)
			}
			for i := range cli.URLs {
				if cli.URLs[i] != typed.Extra[i] {
					t.Fatalf("%v header %v: CLI %v, offline %v", body.Type(), header, cli.URLs, typed.Extra)
				}
			}
		}
	}
}
