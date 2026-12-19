// Copyright 2026 Certen Protocol
//
// AN ACCOUNT'S AUTHORITY SET AT A BLOCK, REPLAYED FROM ITS OWN MAIN CHAIN.
//
// An account's own authority set is written in exactly two ways, both on its
// main chain: by the transaction that created it, and by UpdateAccountAuth.
// So it can be replayed like a key page: from the creation entry through every
// UpdateAccountAuth, taking the set the transaction was judged against - the
// set BEFORE it executed (SPEC-C D-1; govvote.ReplayAccountAuth) - and
// continuing to the head, where the replay must equal the set the network
// holds. A replay that disagrees with the present cannot be trusted about the
// past. On the principal's chain the transaction is an entry, so the entries
// before it apply; on an identity above it, an UpdateAccountAuth in the
// execution block cannot be ordered against it, and the set is not established.
//
// Creation, from accumulate-core chain/*.go:
//
//	createDataAccount, createTokenAccount, createToken
//	                          the authorities the body names (setInitialAuthorities)
//	createKeyBook             the book itself, then those the body names
//	createIdentity            the new key book, then those the body names
//	syntheticCreateIdentity   the created accounts travel inline, with their sets
//
// An account created naming no authority starts empty and is governed by its
// nearest ancestor with a set (V2Baikonur); before Baikonur the parent's set
// was COPIED in at creation (StateManager.SetAuth -> InheritAuth). Which rule
// created an account is not recorded on it, so both are replayed, and the one
// whose replay reaches the live set is the one that happened. If both do and
// they disagree at the block, the set at the block is not established.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/certen/independant-validator/accumulate-lite-client-2/liteclient/proof/govvote"

	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// accountAuthAt returns an account's own authority set as a transaction executed at block was judged against. txHash
// names the transaction when it is an entry of this account's chain (the principal), and is empty otherwise. Every
// history it reads is recorded, with the receipts that bind the blocks it decided by, as the authority set's
// evidence (RB4-F66 E2b).
func (g1 *G1Layer) accountAuthAt(ctx context.Context, u *url.URL, block int64, rec *accountHistories,
	txHash string) (*protocol.AccountAuth, error) {
	scope := u.String()
	count, err := g1.authorityBuilder.getMainChainCount(ctx, scope)
	if err != nil {
		return nil, err
	}
	last, err := g1.lastMainIndexAtOrBefore(ctx, scope, block)
	if err != nil {
		return nil, err
	}
	if last < 0 {
		return nil, ValidationError{Msg: fmt.Sprintf("%s did not exist at block %d", scope, block)}
	}
	txns, err := g1.readMainChain(ctx, scope, count)
	if err != nil {
		return nil, err
	}
	live, err := g1.liveAccountAuth(ctx, u)
	if err != nil {
		return nil, err
	}
	if err := g1.recordAccountHistory(ctx, rec, u, txns, live, block, last); err != nil {
		return nil, err
	}
	blocks, err := rec.blocksOf(u)
	if err != nil {
		return nil, err
	}
	before := -1
	if txHash != "" {
		for i, txn := range txns {
			if strings.EqualFold(hex.EncodeToString(txn.GetHash()), txHash) {
				before = i
				break
			}
		}
		switch {
		case before < 0:
			return nil, ValidationError{Msg: fmt.Sprintf("the transaction %s is not an entry of %s's main chain, so "+
				"the set before it cannot be told", SafeTruncate(txHash, 16), scope)}
		case before == 0:
			return nil, ValidationError{Msg: fmt.Sprintf("the transaction %s created %s, which had no set before it",
				SafeTruncate(txHash, 16), scope)}
		case before > last:
			return nil, ValidationError{Msg: fmt.Sprintf("the transaction %s is entry %d of %s, after the last entry "+
				"%d at or before its execution block %d", SafeTruncate(txHash, 16), before, scope, last, block)}
		}
	}

	type outcome struct {
		atBlock *protocol.AccountAuth
		err     error
	}
	var reached []outcome
	for _, inherit := range []bool{false, true} {
		initial, err := g1.createdAuth(ctx, u, txns[0], inherit, rec)
		if err != nil {
			reached = append(reached, outcome{err: err})
			continue
		}
		atBlock, head, err := govvote.ReplayAccountAuth(u, initial, txns, blocks, block, before)
		var same govvote.SameBlockAuthUpdate
		if errors.As(err, &same) {
			return nil, ValidationError{Msg: same.Error()} // the same whichever rule created the account
		}
		if err != nil {
			reached = append(reached, outcome{err: err})
			continue
		}
		if !authEqual(head, live) {
			reached = append(reached, outcome{err: fmt.Errorf("replayed to the head it is %s, not %s",
				describeAuth(head), describeAuth(live))})
			continue
		}
		reached = append(reached, outcome{atBlock: atBlock})
	}

	var ok []*protocol.AccountAuth
	var why []string
	for _, r := range reached {
		if r.err != nil {
			why = append(why, r.err.Error())
		} else {
			ok = append(ok, r.atBlock)
		}
	}
	switch {
	case len(ok) == 0:
		return nil, ValidationError{Msg: fmt.Sprintf("the authority set of %s could not be replayed to the set "+
			"the network holds: %s", scope, strings.Join(why, "; "))}
	case len(ok) == 2 && !authEqual(ok[0], ok[1]):
		return nil, ValidationError{Msg: fmt.Sprintf("the authority set of %s at block %d depends on which "+
			"creation rule applied, and both reach the present", scope, block)}
	}
	return ok[0], nil
}

// readMainChain reads every entry of an account's main chain with its
// transaction, each bound to its entry.
func (g1 *G1Layer) readMainChain(ctx context.Context, scope string, count int) ([]*protocol.Transaction, error) {
	out := make([]*protocol.Transaction, 0, count)
	pu := ProofUtilities{}
	records, err := readChainRange(ctx, g1.artifactManager, g1.client, "g1_account_main_"+sanitizeLabel(scope),
		scope, "main", 0, count, 50, true)
	if err != nil {
		return nil, fmt.Errorf("read %s's main chain: %w", scope, err)
	}
	for _, rec := range records {
		entry, _ := pu.CaseInsensitiveGet(rec, "entry").(string)
		txn, err := decodeEntryTransaction(rec, strings.ToLower(entry))
		if err != nil {
			return nil, err
		}
		out = append(out, txn)
	}
	return out, nil
}

// createdAuth is the authority set the creating transaction gave the account (govvote.CreatedAuth); inherit applies
// the pre-Baikonur copy of the parent's set.
func (g1 *G1Layer) createdAuth(ctx context.Context, u *url.URL, txn *protocol.Transaction, inherit bool,
	rec *accountHistories) (*protocol.AccountAuth, error) {
	auth, err := govvote.CreatedAuth(u, txn)
	if err != nil {
		return nil, err
	}
	if _, synthetic := txn.Body.(*protocol.SyntheticCreateIdentity); synthetic {
		// Created on another partition with its set already decided.
		return auth, nil
	}
	if len(auth.Authorities) > 0 || !inherit {
		return auth, nil
	}

	// Before Baikonur an account naming no authority had its parent's set
	// copied in at creation. The parent's set at the block that created it.
	if u.IsRootIdentity() {
		return auth, nil
	}
	createdAt, err := g1.firstMainBlock(ctx, u.String())
	if err != nil {
		return nil, err
	}
	if err := rec.requireCreatedAt(u, createdAt); err != nil {
		return nil, err
	}
	parent, err := g1.accountAuthAt(ctx, u.Identity(), createdAt, rec, "")
	if err != nil {
		return nil, fmt.Errorf("the set %v would have copied from %v at creation: %w", u, u.Identity(), err)
	}
	return parent.Copy(), nil
}

// firstMainBlock is the block an account's first main chain entry was recorded.
func (g1 *G1Layer) firstMainBlock(ctx context.Context, scope string) (int64, error) {
	pu := ProofUtilities{}
	resp, err := g1.artifactManager.SaveRPCArtifact(ctx, "g1_main_index_first_"+sanitizeLabel(scope), g1.client, scope,
		map[string]interface{}{"queryType": "chain", "name": "main-index",
			"range": map[string]interface{}{"start": 0, "count": 1, "expand": true}})
	if err != nil {
		return 0, err
	}
	result, err := pu.ExpectResult(resp)
	if err != nil {
		return 0, err
	}
	records, _ := pu.CaseInsensitiveGet(result, "records").([]interface{})
	if len(records) != 1 {
		return 0, fmt.Errorf("%s has no main-index entry", scope)
	}
	rec, _ := records[0].(map[string]interface{})
	value, _ := pu.CaseInsensitiveGet(rec, "value").(map[string]interface{})
	inner, _ := pu.CaseInsensitiveGet(value, "value").(map[string]interface{})
	b, ok := pu.CaseInsensitiveGet(inner, "blockIndex").(float64)
	if !ok {
		return 0, fmt.Errorf("%s's first main-index entry names no block", scope)
	}
	return int64(b), nil
}

func authEqual(a, b *protocol.AccountAuth) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(b)
}

func describeAuth(a *protocol.AccountAuth) string { return govvote.DescribeAuth(a) }
