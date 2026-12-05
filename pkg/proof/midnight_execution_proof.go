// Copyright 2026 Certen Protocol

package proof

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
)

// =============================================================================
// Component 5 on Midnight: build and verify offline
// =============================================================================
//
// A Midnight settlement is one transaction whose execute (executeShielded for a shielded transfer) on the member's CERTEN
// account contract consumed the member's leaf and sent the transfer. The component carries the transfer, the transaction's facts as this validator's own
// indexer and node reported them, every contract call with the state it left, and the unshielded outputs. Offline,
// VerifyMidnightExecutionProof checks that:
//   - the leaf recomputed from the transfer (midnight.Transfer.Leaf) is the stated leaf, for the stated account and chain;
//   - the transaction succeeded and called execute on that account, leaving the stated contract state;
//   - that state, decoded in Go (mnstate, a port of Midnight's own deserializer), is the account of this chain, ADI and
//     governing book, with the leaf consumed;
//   - a transfer to an unshielded user created the user's output (recipient, token, amount). A shielded payment shows no
//     owner or value on chain: what proves it is the shielded leaf consumed in a genuine version 2 account's state,
//     which only the pinned executeShielded circuit consumes, paying exactly its token and amount to its coin key in
//     the same transaction;
//   - the facts hash to the stated result_hash, the hash the Phase 8 quorum signed.
// What it does not check offline is that the block is final: see MidnightFinalityStatement.

// midnightSuccess is the indexer's status of a transaction that fully succeeded.
const midnightSuccess = "SUCCESS"

// NewMidnightExecutionProof builds component 5 for a Midnight settlement: the member's transfer, the observation of
// the settlement transaction, and the account's serialized state after its execute (the state the settlement gate
// found the leaf consumed in). The component is verified before it is returned.
func NewMidnightExecutionProof(t *midnight.Transfer, obs *midnight.Observation, accountState []byte,
	verifiedBy string, verifiedAt time.Time) (*MidnightExecutionProof, error) {
	if t == nil || obs == nil {
		return nil, errors.New("midnight execution proof: a transfer and an observation are required")
	}
	if len(accountState) == 0 {
		return nil, errors.New("midnight execution proof: no account state")
	}
	leaf, err := t.Leaf()
	if err != nil {
		return nil, fmt.Errorf("midnight execution proof: %w", err)
	}
	recipient, encKey := t.Recipient.Address, ""
	if t.Shielded != nil {
		recipient, encKey = t.Shielded.CoinKey, hex.EncodeToString(t.Shielded.EncryptionKey[:])
	}
	p := &MidnightExecutionProof{
		ChainID:     t.ChainID,
		TxHash:      obs.TxHash,
		BlockHeight: obs.Height,
		BlockHash:   obs.BlockHash,
		BlockTime:   obs.BlockTimeMillis,
		Status:      obs.Status,
		EntryPoint:  t.EntryPoint(),
		Account:     hex.EncodeToString(t.Account[:]),
		Leaf:        hex.EncodeToString(leaf[:]),
		Transfer: MidnightTransfer{
			ChainID:                t.ChainID,
			Account:                hex.EncodeToString(t.Account[:]),
			ADIHash:                hex.EncodeToString(t.ADIHash[:]),
			OperationID:            hex.EncodeToString(t.OperationID[:]),
			AuthorityBook:          hex.EncodeToString(t.AuthorityBook[:]),
			AuthorityPage:          t.AuthorityPage,
			Color:                  hex.EncodeToString(t.Color[:]),
			Amount:                 t.Amount.String(),
			RecipientKind:          t.Kind(),
			Recipient:              hex.EncodeToString(recipient[:]),
			RecipientEncryptionKey: encKey,
			NotBefore:              t.NotBefore,
			NotAfter:               t.NotAfter,
		},
		Calls:           make([]MidnightCall, 0, len(obs.Calls)),
		Outputs:         make([]MidnightOutput, 0, len(obs.Outputs)),
		ContractState:   hex.EncodeToString(accountState),
		FinalizedHeight: obs.FinalizedHeight,
		Finality:        MidnightFinalityStatement,
		VerifiedBy:      verifiedBy,
		VerifiedAt:      verifiedAt.UTC(),
	}
	for _, c := range obs.Calls {
		p.Calls = append(p.Calls, MidnightCall{Address: hex.EncodeToString(c.Address[:]), EntryPoint: c.EntryPoint,
			State: hex.EncodeToString(c.State)})
	}
	// Always a list, empty when the transaction created no unshielded output (a shielded payment): the format's field is a
	// list, which a verifier reading JSON checks.
	p.Outputs = make([]MidnightOutput, 0, len(obs.Outputs))
	for _, o := range obs.Outputs {
		if o.Value == nil {
			return nil, errors.New("midnight execution proof: an output has no value")
		}
		p.Outputs = append(p.Outputs, MidnightOutput{Owner: hex.EncodeToString(o.Owner[:]), Token: hex.EncodeToString(o.Token[:]),
			Value: o.Value.String()})
	}
	rh := obs.ResultHash()
	p.ResultHash = hex.EncodeToString(rh[:])
	if err := VerifyMidnightExecutionProof(p); err != nil {
		return nil, err
	}
	return p, nil
}

// VerifyMidnightExecutionProof verifies a Midnight component 5 from its own fields alone (no network).
func VerifyMidnightExecutionProof(c *MidnightExecutionProof) error {
	if c == nil {
		return errors.New("no Midnight execution proof")
	}
	fail := func(format string, a ...any) error {
		return fmt.Errorf("midnight execution proof: "+format, a...)
	}

	// The member's transfer, and its leaf recomputed.
	t, err := c.Transfer.parse()
	if err != nil {
		return fail("transfer: %v", err)
	}
	if t.ChainID != c.ChainID {
		return fail("the transfer is for chain %d, the proof for chain %d", t.ChainID, c.ChainID)
	}
	if t.Recipient.Contract {
		// Midnight credits a contract only through that contract's own circuit in the same transaction; an account's
		// execute to one is refused by the ledger, so no settlement of one exists to prove (validators refuse them).
		return fail("the transfer pays a contract, which an account's execute cannot settle on Midnight")
	}
	account, err := hex32(c.Account)
	if err != nil {
		return fail("account: %v", err)
	}
	if t.Account != account {
		return fail("the transfer's account %x is not the proof's account %x", t.Account, account)
	}
	statedLeaf, err := hex32(c.Leaf)
	if err != nil {
		return fail("leaf: %v", err)
	}
	leaf, err := t.Leaf()
	if err != nil {
		return fail("transfer: %v", err)
	}
	if leaf != statedLeaf {
		return fail("the leaf recomputed from the transfer is %x, the proof states %x", leaf, statedLeaf)
	}

	// The transaction: its identifiers, its success, its finality as observed, the trust statement.
	if _, err := hex32(c.TxHash); err != nil {
		return fail("tx_hash: %v", err)
	}
	if _, err := hex32(c.BlockHash); err != nil {
		return fail("block_hash: %v", err)
	}
	if c.Status != midnightSuccess {
		return fail("the transaction's status is %q, not %s: it settled nothing", c.Status, midnightSuccess)
	}
	if c.EntryPoint != t.EntryPoint() {
		return fail("entry point %q is not the account's %s", c.EntryPoint, t.EntryPoint())
	}
	if c.FinalizedHeight < c.BlockHeight {
		return fail("the node's finalized head %d was below the settlement's block %d", c.FinalizedHeight, c.BlockHeight)
	}
	if c.Finality != MidnightFinalityStatement {
		return fail("the finality statement is not the one this format states")
	}

	// The account's state after the execute, which must be one of the transaction's calls on the account.
	state, err := hex.DecodeString(c.ContractState)
	if err != nil || len(state) == 0 || hex.EncodeToString(state) != c.ContractState {
		return fail("contract_state is not lowercase hex of a serialized state")
	}
	calls := make([]midnight.Call, 0, len(c.Calls))
	executed := false
	for i, mc := range c.Calls {
		addr, err := hex32(mc.Address)
		if err != nil {
			return fail("call %d address: %v", i, err)
		}
		st, err := hex.DecodeString(mc.State)
		if err != nil || hex.EncodeToString(st) != mc.State {
			return fail("call %d state is not lowercase hex", i)
		}
		if addr == account && mc.EntryPoint == t.EntryPoint() && bytes.Equal(st, state) {
			executed = true
		}
		calls = append(calls, midnight.Call{Address: addr, EntryPoint: mc.EntryPoint, State: st})
	}
	if !executed {
		return fail("the transaction made no %s on account %x that left the stated contract state", t.EntryPoint(), account)
	}
	// The contract is a genuine, immutable CERTEN account: its operations are exactly the account's, their verifier
	// keys the pinned ones, and no maintenance committee can replace them. Only then do its consumed leaves mean that
	// a validator quorum signed the transfer.
	_, acct, err := midnight.CheckGenuine(state)
	if err != nil {
		return fail("contract_state: %v", err)
	}
	if acct.ChainID != t.ChainID {
		return fail("the account's state is for chain %d, the transfer for chain %d", acct.ChainID, t.ChainID)
	}
	if acct.ADIHash != t.ADIHash {
		return fail("the account's ADI hash %x is not the transfer's %x", acct.ADIHash, t.ADIHash)
	}
	if acct.GoverningBook != t.AuthorityBook {
		return fail("the account's governing book %x is not the transfer's authority book %x", acct.GoverningBook, t.AuthorityBook)
	}
	if t.Shielded != nil && acct.Version != 2 {
		return fail("a shielded transfer settles only on a version 2 account; this one is version %d", acct.Version)
	}
	if !acct.Consumed(leaf) {
		return fail("the leaf %x is not consumed in the account's state", leaf)
	}

	// The outputs, and the recipient's among them for a user recipient (a contract recipient's tokens are the
	// contract's balance, not an unshielded output).
	outputs := make([]midnight.Output, 0, len(c.Outputs))
	paid := false
	for i, o := range c.Outputs {
		owner, err := hex32(o.Owner)
		if err != nil {
			return fail("output %d owner: %v", i, err)
		}
		token, err := hex32(o.Token)
		if err != nil {
			return fail("output %d token: %v", i, err)
		}
		v, err := decimal(o.Value, false)
		if err != nil {
			return fail("output %d value: %v", i, err)
		}
		if t.Shielded == nil && !t.Recipient.Contract && owner == t.Recipient.Address && token == t.Color && v.Cmp(t.Amount) == 0 {
			paid = true
		}
		outputs = append(outputs, midnight.Output{Owner: owner, Token: token, Value: v})
	}
	if t.Shielded == nil && !t.Recipient.Contract && !paid {
		return fail("the transaction created no output of %s of token %x to the recipient %x", t.Amount, t.Color, t.Recipient.Address)
	}

	// The facts hash to the result the quorum signed.
	statedResult, err := hex32(c.ResultHash)
	if err != nil {
		return fail("result_hash: %v", err)
	}
	obs := &midnight.Observation{TxHash: c.TxHash, Height: c.BlockHeight, BlockHash: c.BlockHash, BlockTimeMillis: c.BlockTime,
		Status: c.Status, Calls: calls, Outputs: outputs}
	if got := obs.ResultHash(); got != statedResult {
		return fail("the facts hash to result %x, the proof states %x", got, statedResult)
	}
	return nil
}

// parse reads the transfer's fields, each in its one canonical form.
func (m *MidnightTransfer) parse() (*midnight.Transfer, error) {
	t := &midnight.Transfer{ChainID: m.ChainID, AuthorityPage: m.AuthorityPage, NotBefore: m.NotBefore, NotAfter: m.NotAfter}
	var recipient [32]byte
	for _, f := range []struct {
		name string
		s    string
		dst  *[32]byte
	}{
		{"account", m.Account, &t.Account}, {"adi_hash", m.ADIHash, &t.ADIHash}, {"operation_id", m.OperationID, &t.OperationID},
		{"authority_book", m.AuthorityBook, &t.AuthorityBook}, {"color", m.Color, &t.Color}, {"recipient", m.Recipient, &recipient},
	} {
		v, err := hex32(f.s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.name, err)
		}
		*f.dst = v
	}
	amount, err := decimal(m.Amount, true)
	if err != nil {
		return nil, fmt.Errorf("amount: %w", err)
	}
	t.Amount = amount
	if m.RecipientKind != midnight.TargetKindShielded && m.RecipientEncryptionKey != "" {
		return nil, fmt.Errorf("recipient_encryption_key is set for a %q recipient", m.RecipientKind)
	}
	switch m.RecipientKind {
	case midnight.TargetKindUser:
		t.Recipient.Address = recipient
	case midnight.TargetKindContract:
		t.Recipient = midnight.Recipient{Contract: true, Address: recipient}
	case midnight.TargetKindShielded:
		enc, err := hex32(m.RecipientEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("recipient_encryption_key: %w", err)
		}
		t.Shielded = &midnight.ShieldedRecipient{CoinKey: recipient, EncryptionKey: enc}
	default:
		return nil, fmt.Errorf("recipient_kind %q is not %q, %q or %q", m.RecipientKind, midnight.TargetKindUser,
			midnight.TargetKindContract, midnight.TargetKindShielded)
	}
	return t, nil
}

// hex32 reads 32 bytes written as exactly 64 lowercase hex digits, without 0x: the one form the component writes.
func hex32(s string) ([32]byte, error) {
	var out [32]byte
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 || hex.EncodeToString(b) != s {
		return out, fmt.Errorf("%q is not 64 lowercase hex digits", s)
	}
	copy(out[:], b)
	return out, nil
}

// decimal reads a canonical non-negative decimal integer (positive when positive is set).
func decimal(s string, positive bool) (*big.Int, error) {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok || v.Sign() < 0 || v.String() != s {
		return nil, fmt.Errorf("%q is not a canonical non-negative decimal", s)
	}
	if positive && v.Sign() == 0 {
		return nil, fmt.Errorf("%q is zero", s)
	}
	return v, nil
}
