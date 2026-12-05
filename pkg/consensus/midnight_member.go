// Copyright 2026 Certen Protocol

package consensus

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/supportedchains"
	"github.com/certen/independant-validator/pkg/verification"
)

// =============================================================================
// Midnight members
// =============================================================================
//
// An intent's legs on a Midnight network are one MidnightMember, settled by the Midnight lane (pkg/midnightlane), never
// by the EVM batch path: Midnight accounts are Compact contracts that check the validators' JubJub Schnorr quorum over
// the member's leaf themselves (midnight/contracts/certen_account.compact). Everything here is read from the intent the
// user signed, identically on every validator; the member's authority (the key book and page CERTEN's quorum certified)
// is added when its certificate exists, exactly as for an EVM member.

// ErrMidnightMember is a Midnight leg the account contract cannot execute as the user signed it.
var ErrMidnightMember = errors.New("midnight member")

// MidnightMember is what an intent asks of one Midnight network: one transfer from its account, unshielded or (Shielded
// set, Phase B) a shielded coin paid to a shielded address.
type MidnightMember struct {
	IntentID    string
	ADIURL      string
	ChainID     int64
	LegID       string
	Account     [32]byte // the ADI's account contract
	ADIHash     [32]byte // keccak256 of the ADI's canonical URL, as the account holds it
	OperationID [32]byte
	Recipient   midnight.Recipient // unshielded transfers; zero for a shielded one
	// Shielded is a shielded transfer's recipient (a version 2 account's executeShielded); nil for an unshielded one.
	Shielded *midnight.ShieldedRecipient
	Token    [32]byte
	Amount   *big.Int
	// NotBefore is the intent's Accumulate commit time and NotAfter its leg's deadline, unix seconds: the account
	// executes the transfer only in [NotBefore, NotAfter) of Midnight's block time.
	NotBefore uint64
	NotAfter  uint64
}

// Transfer is the member's transfer under the authority its certificate names.
func (m *MidnightMember) Transfer(authorityBook [32]byte, authorityPage uint64) *midnight.Transfer {
	return &midnight.Transfer{
		ChainID: uint64(m.ChainID), Account: m.Account, ADIHash: m.ADIHash, OperationID: m.OperationID,
		AuthorityBook: authorityBook, AuthorityPage: authorityPage, Color: m.Token, Amount: new(big.Int).Set(m.Amount),
		Recipient: m.Recipient, NotBefore: m.NotBefore, NotAfter: m.NotAfter, Shielded: m.ShieldedRecipient(),
	}
}

// recipientLabel names the member's recipient for a log line: the shielded coin key, or the unshielded user or
// contract address (a shielded member leaves Recipient zero).
func (m *MidnightMember) recipientLabel() string {
	if m.Shielded != nil {
		return fmt.Sprintf("shielded coin key %x", m.Shielded.CoinKey[:8])
	}
	if m.Recipient.Contract {
		return fmt.Sprintf("contract %x", m.Recipient.Address[:8])
	}
	return fmt.Sprintf("user %x", m.Recipient.Address[:8])
}

// ShieldedRecipient is a copy of the member's shielded recipient (nil for an unshielded transfer).
func (m *MidnightMember) ShieldedRecipient() *midnight.ShieldedRecipient {
	if m.Shielded == nil {
		return nil
	}
	r := *m.Shielded
	return &r
}

// MidnightMemberFor reads the intent's member on a Midnight network. commitTime is the intent's Accumulate commit time
// (its consensus block time).
//
// Refused by name, permanently (the intent's own defect): a network with more than one leg (the account executes one
// transfer per call, and two legs would be two leaves no quorum signed as one), a leg with calldata or committed EVM
// events or storage (a Midnight account makes transfers only), a malformed account, recipient, token or amount, an
// execution commitment that is not the transfer's, a leg without a deadline, or a window that is empty.
func MidnightMemberFor(ci *CertenIntent, chainID int64, commitTime time.Time) (*MidnightMember, error) {
	if ci == nil {
		return nil, fmt.Errorf("%w: no intent", ErrMidnightMember)
	}
	if !supportedchains.IsMidnight(chainID) {
		return nil, fmt.Errorf("%w: chain %d is not a Midnight network", ErrMidnightMember, chainID)
	}
	opHex, err := ci.OperationID()
	if err != nil {
		return nil, fmt.Errorf("%w: operationID: %v", ErrMidnightMember, err)
	}
	op, err := midnight.ParseHex32(opHex)
	if err != nil {
		return nil, fmt.Errorf("%w: operationID: %v", ErrMidnightMember, err)
	}
	if op == ([32]byte{}) {
		return nil, fmt.Errorf("%w: operationID is zero", ErrMidnightMember)
	}
	adiURL, err := memberADIURL(ci)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMidnightMember, err)
	}
	env, err := ci.ParseCrossChain()
	if err != nil {
		return nil, fmt.Errorf("%w: parse cross-chain: %v", ErrMidnightMember, err)
	}
	var leg *CCLeg
	for i := range env.Legs {
		if env.Legs[i].ChainID != chainID {
			continue
		}
		if leg != nil {
			return nil, fmt.Errorf("%w: the intent has more than one leg on Midnight network %d; a Midnight account "+
				"executes one transfer per call, so each transfer must be its own intent", ErrMidnightMember, chainID)
		}
		leg = &env.Legs[i]
	}
	if leg == nil {
		return nil, fmt.Errorf("%w: no leg on chain %d", ErrMidnightMember, chainID)
	}
	ep := leg.ExecutionPayload
	if ep == nil {
		return nil, fmt.Errorf("%w: leg %q has no executionPayload", ErrMidnightMember, leg.LegID)
	}
	if ep.ChainID != 0 && ep.ChainID != chainID {
		return nil, fmt.Errorf("%w: leg %q is on chain %d but its execution payload names chain %d", ErrMidnightMember,
			leg.LegID, chainID, ep.ChainID)
	}
	if cd := strings.TrimPrefix(strings.TrimSpace(ep.CallData), "0x"); cd != "" || strings.TrimSpace(ep.DataHash) != "" {
		return nil, fmt.Errorf("%w: leg %q carries calldata; a Midnight account makes transfers only",
			ErrMidnightMember, leg.LegID)
	}
	if len(ep.ExpectedEvents) > 0 || len(ep.ExpectedState) > 0 {
		return nil, fmt.Errorf("%w: leg %q commits EVM events or storage, which no Midnight transaction has",
			ErrMidnightMember, leg.LegID)
	}
	account, err := midnight.ParseHex32(leg.From)
	if err != nil {
		return nil, fmt.Errorf("%w: leg %q source account: %v", ErrMidnightMember, leg.LegID, err)
	}
	var (
		to       midnight.Recipient
		shielded *midnight.ShieldedRecipient
		token    [32]byte
		want     [32]byte
	)
	amount, ok := new(big.Int).SetString(strings.TrimSpace(ep.Value), 10)
	if !ok || amount.Sign() <= 0 || amount.BitLen() > 128 {
		return nil, fmt.Errorf("%w: leg %q value %q is not a decimal amount in [1, 2^128)", ErrMidnightMember,
			leg.LegID, ep.Value)
	}
	if strings.TrimSpace(ep.TargetKind) == midnight.TargetKindShielded {
		// A shielded coin of a shielded token, paid to the shielded address (coin key, encryption key) the user signed.
		r, err := midnight.ParseShieldedRecipient(ep.Target, ep.TargetEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
		if token, err = midnight.ParseShieldedToken(ep.Token); err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
		if amount.BitLen() > 64 {
			// Midnight's runtime makes no shielded coin above 2^64-1, so no account can hold or pay more in one.
			return nil, fmt.Errorf("%w: leg %q value %s exceeds the largest shielded coin, 2^64-1", ErrMidnightMember,
				leg.LegID, amount)
		}
		shielded = &r
		if want, err = midnight.ShieldedExecutionCommitment(uint64(chainID), r, token, amount); err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
	} else {
		if strings.TrimSpace(ep.TargetEncryptionKey) != "" {
			return nil, fmt.Errorf("%w: leg %q names an encryption key for a %q recipient; only a shielded one has one",
				ErrMidnightMember, leg.LegID, ep.TargetKind)
		}
		if to, err = midnight.ParseRecipient(ep.Target, ep.TargetKind); err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
		if to.Contract {
			// Midnight's ledger credits a contract's unshielded balance only when that contract's own circuit receives
			// the tokens in the same transaction (claimed_unshielded_spends must be real ones; proven on the local
			// network 2026-12-03, midnight repo logs/account-e2e-*). The account's execute alone can therefore never
			// settle a contract recipient, so no member is signed for one; a transfer composed with the recipient's
			// receiving call is not built.
			return nil, fmt.Errorf("%w: leg %q pays a contract (%s): a Midnight contract receives unshielded tokens only "+
				"through its own circuit in the same transaction, which an account transfer does not make; pay a user "+
				"address", ErrMidnightMember, leg.LegID, midnight.TargetKindContract)
		}
		if token, err = midnight.ParseToken(ep.Token); err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
		if want, err = midnight.ExecutionCommitment(uint64(chainID), to, token, amount); err != nil {
			return nil, fmt.Errorf("%w: leg %q: %v", ErrMidnightMember, leg.LegID, err)
		}
	}
	got, err := midnight.ParseHex32(ep.ExecutionCommitment)
	if err != nil {
		return nil, fmt.Errorf("%w: leg %q executionCommitment: %v", ErrMidnightMember, leg.LegID, err)
	}
	if got != want {
		return nil, fmt.Errorf("%w: leg %q executionCommitment 0x%x is not the commitment 0x%x to the transfer it asks for",
			ErrMidnightMember, leg.LegID, got, want)
	}
	if leg.DeadlineTimestamp <= 0 {
		return nil, fmt.Errorf("%w: leg %q states no deadline; a Midnight transfer is executable only inside its window",
			ErrMidnightMember, leg.LegID)
	}
	nb := commitTime.Unix()
	if commitTime.IsZero() || nb <= 0 {
		return nil, fmt.Errorf("%w: intent %s's commit time is not known", ErrMidnightMember, ci.IntentID)
	}
	if leg.DeadlineTimestamp <= nb {
		return nil, fmt.Errorf("%w: leg %q's deadline %d is not after the intent's commit time %d", ErrMidnightMember,
			leg.LegID, leg.DeadlineTimestamp, nb)
	}
	var adiHash [32]byte
	copy(adiHash[:], crypto.Keccak256([]byte(adiURL)))
	return &MidnightMember{
		IntentID: ci.IntentID, ADIURL: adiURL, ChainID: chainID, LegID: leg.LegID, Account: account, ADIHash: adiHash,
		OperationID: op, Recipient: to, Shielded: shielded, Token: token, Amount: amount, NotBefore: uint64(nb),
		NotAfter: uint64(leg.DeadlineTimestamp),
	}, nil
}

// String names the member in logs.
func (m *MidnightMember) String() string {
	return fmt.Sprintf("intent %s on Midnight %d (account %s)", m.IntentID, m.ChainID, hex.EncodeToString(m.Account[:]))
}

// MidnightLane is the Midnight lane as consensus drives it (pkg/midnightlane implements it). Its rules mirror
// BatchEnqueuer's: CheckMember says, without queueing anything, whether Enqueue would accept the member, and consensus
// runs it before this validator signs; Enqueue queues it on THIS validator, with the round's snapshot for Phase 7-9,
// returning ErrMemberAlreadyQueued or ErrMemberAlreadyDecided for a member an earlier run queued or settled; Remove
// takes back a member queued by a round that went on to refuse the intent.
type MidnightLane interface {
	CheckMember(m *MidnightMember) error
	Enqueue(m *MidnightMember, attestation interface{}, commitHeight uint64) error
	Remove(intentID string, chainID int64)
}

// SetMidnightLane wires the Midnight lane. Without one, every Midnight member is refused as unavailable (retried).
func (bv *BFTValidator) SetMidnightLane(l MidnightLane) {
	bv.mu.Lock()
	defer bv.mu.Unlock()
	bv.midnightLane = l
	if l != nil {
		bv.logger.Printf("✅ Midnight lane wired")
	}
}

// planMidnight is planBatch for an intent with a leg on a Midnight network. Phase A settles such an intent only when
// every leg is on that one network: a cross-chain intent mixing Midnight with another chain would need its declared
// order honoured across two lanes, which this build does not do, so it is refused by name rather than settled out of
// order.
func (bv *BFTValidator) planMidnight(ci *CertenIntent, chains []int64) (*batchPlan, error) {
	if len(chains) != 1 {
		return nil, refuse(fmt.Errorf("intent %s: %w: its legs span chains %v including a Midnight network; a Midnight "+
			"leg settles only in an intent whose every leg is on that one network", ci.IntentID, ErrUnimplementedSemantics, chains))
	}
	if err := CheckDeclaredSemantics(ci, ci.BlockTime); err != nil {
		return nil, refuse(fmt.Errorf("intent %s: %w", ci.IntentID, err))
	}
	bv.mu.RLock()
	lane := bv.midnightLane
	bv.mu.RUnlock()
	if lane == nil {
		return nil, refuse(fmt.Errorf("%w: this validator has no Midnight lane configured", ErrBatchUnavailable))
	}
	if ci.BlockTime.IsZero() {
		return nil, refuse(fmt.Errorf("%w: intent %s's consensus block time is not known yet", ErrBatchUnavailable, ci.IntentID))
	}
	m, err := MidnightMemberFor(ci, chains[0], ci.BlockTime)
	if err != nil {
		return nil, refuse(fmt.Errorf("intent %s: %w", ci.IntentID, err))
	}
	if err := lane.CheckMember(m); err != nil {
		return nil, refuse(fmt.Errorf("intent %s on Midnight %d: %w", ci.IntentID, m.ChainID, err))
	}
	return &batchPlan{adiURL: m.ADIURL, midnight: m}, nil
}

// enqueueMidnight queues the intent's Midnight member on this validator (enqueueForBatch's Midnight branch).
func (bv *BFTValidator) enqueueMidnight(m *MidnightMember, att *PendingAttestation, commitHeight uint64) error {
	bv.mu.RLock()
	lane := bv.midnightLane
	bv.mu.RUnlock()
	if lane == nil {
		return refuse(fmt.Errorf("%w: this validator has no Midnight lane configured", ErrBatchUnavailable))
	}
	err := lane.Enqueue(m, att, commitHeight)
	switch {
	case err == nil:
		bv.logger.Printf("🌘 [MIDNIGHT-QUEUE] %s queued: %s of token %x to %s", m, m.Amount, m.Token[:4], m.recipientLabel())
		return nil
	case errors.Is(err, ErrMemberAlreadyQueued):
		bv.logger.Printf("🌘 [MIDNIGHT-QUEUE] %s already queued — not queued twice", m)
		return nil
	case errors.Is(err, ErrMemberAlreadyDecided):
		bv.logger.Printf("🌘 [MIDNIGHT-QUEUE] %s is already decided — not queued again: %v", m, err)
		return nil
	default:
		return refuse(fmt.Errorf("%s: %w", m, err))
	}
}

// RunMidnightMemberAttestation closes the proof cycle for a Midnight member, as RunBatchMemberAttestation does for an EVM
// one: txHash is the finalized transaction whose execute consumed the member's leaf (success), or empty for a member
// that never settled (its deadline passed with its leaf unconsumed in finalized state). The settlement is recorded under
// "midnight-<chainID>"; the proof class is on_demand: a Midnight member is intent-keyed, settled by itself, never in a
// batch tree.
func (bv *BFTValidator) RunMidnightMemberAttestation(ctx context.Context, attestation interface{}, txHash string,
	chainID int64, success bool, reason string) {
	att, ok := attestation.(*PendingAttestation)
	if !ok || att == nil {
		bv.logger.Printf("⚠️ [MIDNIGHT-ATTEST] snapshot was not a *PendingAttestation; member cannot attest")
		return
	}
	att.SettlementLane = "on_demand"
	res := &verification.AnchorExecutionResult{
		AnchorTxID: txHash, Network: fmt.Sprintf("midnight-%d", chainID), GovernanceTxHash: txHash,
		AllTransactionsConfirmed: success,
	}
	if success {
		att.TargetChainOutcome = TargetChainConfirmedOutcome
	} else {
		att.TargetChainOutcome = TargetChainFailed
		att.FailureReason = reason
		bv.logger.Printf("⚠️ [MIDNIGHT-ATTEST] intent %s did not settle on Midnight %d (%s); attesting failure", att.IntentID, chainID, reason)
	}
	bv.RunProofCycle(ctx, att, res)
}
