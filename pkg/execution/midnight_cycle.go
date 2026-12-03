// Copyright 2026 Certen Protocol

package execution

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/certen/independant-validator/pkg/supportedchains"
	"strconv"
	"strings"
	"time"

	attestation "github.com/certen/independant-validator/pkg/attestation/strategy"
	chain "github.com/certen/independant-validator/pkg/chain/strategy"
	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/midnight"
)

// =============================================================================
// Midnight in the proof cycle
// =============================================================================
//
// A Midnight member's settlement is one transaction calling execute on the ADI's account contract, which consumes the
// member's leaf and sends the transfer, atomically, only under the validators' quorum. Its proof is the finalized
// state the call left (the leaf in the account's consumed set) and the transaction's unshielded outputs, read from this
// validator's own indexer and node (MidnightStrategy). What the EVM gate proves with receipts and Merkle-Patricia
// inclusion, the Midnight gate proves from that observation, held to the member the user signed.

// MidnightSettlement is what the Midnight gate proved: the member's transfer under its certified authority, and its
// leaf, consumed by the settlement transaction.
type MidnightSettlement struct {
	Transfer midnight.Transfer
	Leaf     [32]byte
	TxHash   string
	Height   uint64
	// State is the account's serialized ContractState after the settlement's execute: the evidence of consumption.
	State []byte
}

// MidnightBlock is a finalized Midnight block as a non-settlement rests on it.
type MidnightBlock struct {
	Height  uint64
	Hash    string // 64 lowercase hex, no prefix
	TimeSec int64
}

// MidnightSettlements is the Midnight lane as the proof cycle uses it. It holds the member the user signed (fetched
// from Accumulate by the orchestrator) to the member this validator queued from its own committed round, adds the
// authority its certificate names, and verifies from this validator's own reads.
type MidnightSettlements interface {
	// VerifySettlement proves obs is the member's settlement: a SUCCESS transaction whose call of execute on the
	// member's account left the member's leaf consumed, with the transfer's output where the recipient is a user.
	VerifySettlement(ctx context.Context, signed *consensus.CertenIntent, chainID int64, obs *midnight.Observation) (*MidnightSettlement, error)
	// MemberFacts is this validator's own non-settlement facts of the member with that operation: its account
	// (MidnightAccount), its leaf under its certified authority, and its deadline (notAfter). ok is false for a member
	// this validator does not hold.
	MemberFacts(chainID int64, operationID [32]byte) (facts NonSettlementFacts, ok bool, err error)
	// LeafAt reads, at a finalized block, whether the account's leaf is consumed: at the node's finalized head when
	// height is 0, else at that height, which must be finalized here (ErrNotYetFinalized otherwise).
	LeafAt(ctx context.Context, chainID int64, account, leaf [32]byte, height uint64) (MidnightBlock, bool, error)
	// NoteAttested records that a peer is running the member's proof cycle (this validator verified it), so this
	// validator does not run a second one.
	NoteAttested(chainID int64, operationID [32]byte)
}

// errNoMidnight: this validator has no Midnight lane, so it cannot verify a Midnight settlement.
var errNoMidnight = errors.New("this validator has no Midnight lane configured")

// signedIntent fetches the USER-SIGNED intent a cycle or attestation names, bound to its id, as signedMemberLegs does.
func (o *UnifiedOrchestrator) signedIntent(ctx context.Context, intentID, accTxHash, accAccountURL string) (*consensus.CertenIntent, error) {
	if o.config.AccumulateQueryClient == nil {
		return nil, fmt.Errorf("no Accumulate query client: the signed intent cannot be read")
	}
	if intentID == "" || accTxHash == "" || accAccountURL == "" {
		return nil, fmt.Errorf("no intent id or Accumulate intent pointer")
	}
	blobs, err := o.config.AccumulateQueryClient.GetIntentBlobs(ctx, accTxHash, accAccountURL)
	if err != nil {
		return nil, readErr(fmt.Errorf("fetch signed intent: %w", err))
	}
	if len(blobs) < 4 {
		return nil, fmt.Errorf("signed intent incomplete (%d blobs)", len(blobs))
	}
	if got := intentIDFromBlob(blobs[0]); got != intentID {
		return nil, fmt.Errorf("fetched intent_id %q != %q", got, intentID)
	}
	return &consensus.CertenIntent{IntentID: intentID, IntentData: blobs[0], CrossChainData: blobs[1],
		GovernanceData: blobs[2], ReplayData: blobs[3], TransactionHash: accTxHash, AccountURL: accAccountURL}, nil
}

// onMidnight says whether a strategy settles on a Midnight network, by its chain id: the reserved Midnight ids
// (supportedchains.Midnight) never name an EVM chain, and the id is what admission and the registry key on. A strategy
// without one (nil) is not Midnight.
func onMidnight(s chain.ChainExecutionStrategy) bool {
	if s == nil {
		return false
	}
	id, err := strconv.ParseInt(s.ChainID(), 10, 64)
	return err == nil && supportedchains.IsMidnight(id)
}

func midnightChainOf(s chain.ChainExecutionStrategy) (int64, error) {
	id, err := strconv.ParseInt(s.ChainID(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("observed chain %q is not a numeric chain id", s.ChainID())
	}
	return id, nil
}

// verifyMidnightGate is verifyContractCallGate on a Midnight network. It returns no EVM inclusion proofs (there are
// none to compare); what it proved is on the cycle (MidnightSettlement).
func (o *UnifiedOrchestrator) verifyMidnightGate(ctx context.Context, cycle *activeCycle, chainStrategy chain.ChainExecutionStrategy) (verifiedCallProofs, error) {
	if o.config.Midnight == nil {
		return nil, fmt.Errorf("settlement gate: %w", errNoMidnight)
	}
	req := cycle.Request
	chainID, err := midnightChainOf(chainStrategy)
	if err != nil {
		return nil, fmt.Errorf("settlement gate: %w", err)
	}
	signed, err := o.signedIntent(ctx, req.IntentID, req.AccumulateTxHash, req.AccumulateAccountURL)
	if err != nil {
		return nil, fmt.Errorf("settlement gate: %w", err)
	}
	var lastErr error
	for _, obs := range cycle.Result.ObservationResults {
		if obs == nil || obs.Midnight == nil {
			continue
		}
		s, verr := o.config.Midnight.VerifySettlement(ctx, signed, chainID, obs.Midnight)
		if verr != nil {
			lastErr = verr
			continue
		}
		fmt.Printf("✅ [MIDNIGHT-GATE] Member settlement proven: Midnight %d tx=%s block=%d leaf=%x consumed\n",
			chainID, obs.TxHash, obs.BlockNumber, s.Leaf[:8])
		cycle.SettlementTx, cycle.MidnightSettlement = obs.TxHash, s
		return verifiedCallProofs{}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("the cycle observed no Midnight transaction")
	}
	if IsChainReadError(lastErr) {
		return nil, fmt.Errorf("the member's settlement on Midnight %d could not be verified (a chain read failed): %w", chainID, lastErr)
	}
	return nil, fmt.Errorf("%w (chain=%d): %w", errNotMembersSettlement, chainID, lastErr)
}

// peerVerifyMidnight is peerVerifyCommittedEffect on a Midnight network: the peer's own observation of the named
// transaction, held to the member the user signed. A Midnight execute that did not succeed consumed nothing and sent
// nothing, so it is never attested as the member's settlement.
func (o *UnifiedOrchestrator) peerVerifyMidnight(ctx context.Context, msg *attestation.AttestationMessage,
	chainStrategy chain.ChainExecutionStrategy, execTx string, reverted bool) error {
	if o.config.Midnight == nil {
		return errNoMidnight
	}
	if reverted {
		return fmt.Errorf("a failed Midnight transaction (%s) is not a settlement of the member", execTx)
	}
	chainID, err := midnightChainOf(chainStrategy)
	if err != nil {
		return err
	}
	ms, ok := chainStrategy.(*chain.MidnightStrategy)
	if !ok {
		return fmt.Errorf("the strategy for Midnight %d is not a Midnight strategy", chainID)
	}
	obs, err := ms.Observer().Observe(ctx, strings.TrimPrefix(execTx, "0x"))
	if err != nil {
		return readErr(fmt.Errorf("observe %s: %w", execTx, err))
	}
	signed, err := o.signedIntent(ctx, msg.IntentID, msg.AccumulateTxHash, msg.AccumulateAccountURL)
	if err != nil {
		return err
	}
	s, err := o.config.Midnight.VerifySettlement(ctx, signed, chainID, obs)
	if err != nil {
		return fmt.Errorf("member settlement not proven on %s: %w", execTx, err)
	}
	o.config.Midnight.NoteAttested(chainID, s.Transfer.OperationID)
	fmt.Printf("✅ [MIDNIGHT-GATE] Peer independently verified the member's settlement for intent %s (Midnight %d tx=%s leaf=%x)\n",
		msg.IntentID, chainID, execTx, s.Leaf[:8])
	return nil
}

// observeMidnightNonSettlementAt is observeNonSettlementAt on a Midnight network: at a finalized block whose time is
// past the member's notAfter and the finality margin, the member's leaf is not consumed. The account refuses every
// execute at or past notAfter (blockTimeLt), so no later block can settle it.
func observeMidnightNonSettlementAt(ctx context.Context, mn MidnightSettlements, f NonSettlementFacts, cause string,
	pinned uint64) (*NonSettlementClaim, *chain.ObservationResult, error) {
	if mn == nil {
		return nil, nil, errNoMidnight
	}
	account, err := midnight.ParseHex32(f.MidnightAccount)
	if err != nil {
		return nil, nil, fmt.Errorf("member %s: Midnight account: %w", f.IntentID, err)
	}
	blk, consumed, err := mn.LeafAt(ctx, f.ChainID, account, f.Leaf, pinned)
	if errors.Is(err, ErrNotYetFinalized) {
		return nil, nil, fmt.Errorf("%w (%v)", errNotYetAttestable, err)
	}
	if err != nil {
		return nil, nil, readErr(err)
	}
	horizon := f.Deadline.Add(nonSettlementFinality).Unix()
	if blk.TimeSec <= horizon {
		return nil, nil, fmt.Errorf("%w (Midnight %d finalized to %s, deadline %s)", errNotYetAttestable, f.ChainID,
			time.Unix(blk.TimeSec, 0).UTC().Format(time.RFC3339), f.Deadline.Format(time.RFC3339))
	}
	if consumed {
		return nil, nil, errMemberSettled
	}
	claim := &NonSettlementClaim{
		ChainID: f.ChainID, Account: f.MidnightAccount, OperationID: "0x" + hex.EncodeToString(f.OperationID[:]),
		Leaf: "0x" + hex.EncodeToString(f.Leaf[:]), Deadline: f.Deadline.Unix(), Block: blk.Height,
		BlockHash: blk.Hash, BlockTime: blk.TimeSec, Cause: cause,
	}
	obs := &chain.ObservationResult{
		BlockNumber: claim.Block, BlockHash: claim.BlockHash, BlockTimestamp: time.Unix(claim.BlockTime, 0).UTC(),
		IsFinalized: true, ResultHash: nonSettlementResultHash(claim),
	}
	return claim, obs, nil
}

// verifyMidnightNonSettlementFacts is verifyNonSettlementFacts on a Midnight network, from this validator's own facts
// and its own reads at the claim's (pinned) block.
func verifyMidnightNonSettlementFacts(ctx context.Context, mn MidnightSettlements, f NonSettlementFacts,
	msg *attestation.AttestationMessage) error {
	c := msg.NonSettlement
	if c == nil {
		return fmt.Errorf("no non-settlement claim")
	}
	if mn == nil {
		return errNoMidnight
	}
	leaf := "0x" + hex.EncodeToString(f.Leaf[:])
	op := "0x" + hex.EncodeToString(f.OperationID[:])
	if !strings.EqualFold(c.Account, f.MidnightAccount) || !strings.EqualFold(c.Leaf, leaf) || c.Deadline != f.Deadline.Unix() ||
		c.ChainID != f.ChainID || !strings.EqualFold(c.OperationID, op) {
		return fmt.Errorf("the claim's member (account %s, leaf %s, deadline %d) is not this validator's member (account %s, leaf %s, deadline %d)",
			c.Account, c.Leaf, c.Deadline, f.MidnightAccount, leaf, f.Deadline.Unix())
	}
	if c.Block == 0 {
		return fmt.Errorf("the claim names no block")
	}
	account, err := midnight.ParseHex32(f.MidnightAccount)
	if err != nil {
		return err
	}
	blk, consumed, err := mn.LeafAt(ctx, c.ChainID, account, f.Leaf, c.Block)
	if err != nil {
		if errors.Is(err, ErrNotYetFinalized) {
			return err
		}
		return readErr(err)
	}
	if !strings.EqualFold(blk.Hash, c.BlockHash) || blk.TimeSec != c.BlockTime {
		return fmt.Errorf("block %d is %s at %d here, the claim says %s at %d", c.Block, blk.Hash, blk.TimeSec, c.BlockHash, c.BlockTime)
	}
	if c.BlockTime <= f.Deadline.Add(nonSettlementFinality).Unix() {
		return fmt.Errorf("block %d (time %d) is not past the member's deadline %d with its finality margin", c.Block, c.BlockTime, f.Deadline.Unix())
	}
	if consumed {
		return fmt.Errorf("the member's leaf is consumed at block %d: it settled", c.Block)
	}
	if want := nonSettlementResultHash(c); want != msg.ResultHash {
		return fmt.Errorf("result hash %x does not match the claim's %x", msg.ResultHash[:8], want[:8])
	}
	return nil
}

// midnightNeverExecutes is settlementCanNeverExecute on a Midnight network: the node's finalized time is past the
// member's notAfter and the margin, and this validator's indexer has no such transaction.
func (o *UnifiedOrchestrator) midnightNeverExecutes(ctx context.Context, req *UnifiedProofCycleRequest, chainID int64,
	chainStrategy chain.ChainExecutionStrategy, txHash string) (bool, string, NonSettlementFacts, error) {
	var none NonSettlementFacts
	if o.config.Midnight == nil {
		return false, "", none, errNoMidnight
	}
	signed, err := o.signedIntent(ctx, req.IntentID, req.AccumulateTxHash, req.AccumulateAccountURL)
	if err != nil {
		return false, "", none, err
	}
	opHex, err := signed.OperationID()
	if err != nil {
		return false, "", none, fmt.Errorf("the signed intent's operation id: %w", err)
	}
	op, err := midnight.ParseHex32(opHex)
	if err != nil {
		return false, "", none, fmt.Errorf("the signed intent's operation id: %w", err)
	}
	facts, ok, err := o.config.Midnight.MemberFacts(chainID, op)
	if err != nil {
		return false, "", none, err
	}
	if !ok {
		return false, "", none, fmt.Errorf("member %s on Midnight %d is not held here", opHex, chainID)
	}
	account, err := midnight.ParseHex32(facts.MidnightAccount)
	if err != nil {
		return false, "", none, err
	}
	blk, _, err := o.config.Midnight.LeafAt(ctx, chainID, account, facts.Leaf, 0)
	if err != nil {
		return false, "", none, readErr(err)
	}
	if blk.TimeSec <= facts.Deadline.Add(nonSettlementFinality).Unix() {
		return false, fmt.Sprintf("Midnight %d is finalized only to %s, not past the member's deadline %s and the margin", chainID,
			time.Unix(blk.TimeSec, 0).UTC().Format(time.RFC3339), facts.Deadline.Format(time.RFC3339)), none, nil
	}
	ms, ok := chainStrategy.(*chain.MidnightStrategy)
	if !ok {
		return false, "", none, fmt.Errorf("the strategy for Midnight %d is not a Midnight strategy", chainID)
	}
	_, oerr := ms.Observer().Observe(ctx, txHash)
	switch {
	case errors.Is(oerr, midnight.ErrNotFound):
		return true, fmt.Sprintf("Midnight %d's finalized block %d (time %s) is past the member's deadline %s and the margin, "+
			"and this validator's indexer holds no settlement %s", chainID, blk.Height, time.Unix(blk.TimeSec, 0).UTC().Format(time.RFC3339),
			facts.Deadline.Format(time.RFC3339), txHash), facts, nil
	case oerr != nil && !errors.Is(oerr, midnight.ErrNotFinal):
		return false, "", none, readErr(oerr)
	default:
		return false, fmt.Sprintf("the indexer holds %s: it is observed again", txHash), none, nil
	}
}

// handlePeerMidnightNonSettlement is handlePeerNonSettlement on a Midnight network: the claim verified from this
// validator's own queued member and its own reads, signed only when reproduced.
func (o *UnifiedOrchestrator) handlePeerMidnightNonSettlement(ctx context.Context, req *PeerAttestationRequest, opID [32]byte,
	fail, notYet func(string) (*PeerAttestationResponse, error)) (*PeerAttestationResponse, error) {
	msg := req.Message
	c := msg.NonSettlement
	if o.config.Midnight == nil {
		return fail("this validator cannot verify a Midnight non-settlement (no Midnight lane)")
	}
	facts, ok, err := o.config.Midnight.MemberFacts(c.ChainID, opID)
	if err != nil {
		return fail(fmt.Sprintf("non-settlement not reproduced: %v", err))
	}
	if !ok {
		return fail(fmt.Sprintf("member %s on Midnight %d is not held by this validator", c.OperationID, c.ChainID))
	}
	if facts.IntentID != msg.IntentID {
		return fail(fmt.Sprintf("operation %s is intent %s here, not %s", c.OperationID, facts.IntentID, msg.IntentID))
	}
	vctx, cancel := context.WithTimeout(ctx, o.config.ObservationTimeout)
	defer cancel()
	if err := verifyMidnightNonSettlementFacts(vctx, o.config.Midnight, facts, msg); err != nil {
		if errors.Is(err, ErrNotYetFinalized) {
			return notYet(fmt.Sprintf("non-settlement not reproducible yet: %v", err))
		}
		return fail(fmt.Sprintf("non-settlement not reproduced: %v", err))
	}
	attestStrategy, err := o.config.Registry.GetAttestationStrategy(req.Scheme)
	if err != nil {
		return fail(fmt.Sprintf("unsupported scheme: %v", err))
	}
	att, err := attestStrategy.Sign(vctx, msg)
	if err != nil {
		return fail(fmt.Sprintf("sign failed: %v", err))
	}
	o.config.Midnight.NoteAttested(c.ChainID, opID)
	fmt.Printf("[Phase 8] Independently verified + attested the NON-SETTLEMENT of intent %s on Midnight %d at block %d\n",
		msg.IntentID, c.ChainID, c.Block)
	return &PeerAttestationResponse{CycleID: req.CycleID, Success: true, Attestation: att}, nil
}
