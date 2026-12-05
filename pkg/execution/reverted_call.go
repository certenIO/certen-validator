package execution

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/certen/independant-validator/pkg/ethrpc"
	"math/big"
	"reflect"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// =============================================================================
// Proving a settlement REVERTED
// =============================================================================
//
// # WHY A REVERT NEEDS ITS OWN PROOF
//
// The RB contract-call gate (VerifyExecutedCall) proves a SUCCESS: the call is included in the
// block and every committed event appears in its inclusion-proven receipt. A reverted call has no
// events, so the gate refused it — "executed call tx … failed (status=0)" — and the refusal aborted
// the whole proof cycle at Phase 7. Nothing was attested and nothing was written back, so a payment
// that reverted on chain was recorded nowhere. Observed live 2026-09-20 on intent 5a2ebba0: the
// FDBUSD transfer reverted with InsufficientBalance in tx 0x54562d54…, the cycle died at the gate,
// and the ADI's intent stayed in 'anchoring'.
//
// A revert is an outcome, not a verification failure. What must hold for it to be attested is
// what makes it THIS intent's failure rather than any failed transaction someone points at:
//
//   - RB-2: the transaction and its receipt are included in the block, against the header roots,
//     and the inclusion-proven receipt says status 0;
//   - binding: the transaction is a CertenAccountV7_2 execution whose calls are exactly the calls
//     the intent committed to (target, value and calldata), under the intent's operationID.
//
// Both ends run this: the executor before it attests, and every peer independently, from the
// user-signed intent it fetches from Accumulate. The attestation binds the observed status through
// the result hash, so a revert can never be passed off as a success or the reverse.

// CommittedCall is one call an intent committed to execute.
type CommittedCall struct {
	Target common.Address
	// Value is the committed value; nil means the commitment does not state one.
	Value *big.Int
	Data  []byte
}

// accountExecution is a decoded CertenAccountV7_2 or CertenAccountV7_3 execution call.
type accountExecution struct {
	// Generation is the account leaf version whose entry point the calldata calls (RB5-F57): the two generations'
	// proof tuples differ, so their selectors do, and the calldata names exactly one.
	Generation AccountLeafVersion
	// NotBefore and NotAfter are the window a v4 (CertenAccountV7_3) proof names - the window its leaf binds. Zero on v3.
	NotBefore uint64
	NotAfter  uint64

	Batch       bool
	Calls       []CommittedCall
	AnchorID    [32]byte
	OperationID [32]byte
	MerkleProof [][32]byte
	Timestamp   *big.Int
	ExpiresAt   *big.Int
	// AuthorityPage is the key page the proof names: the account binds it into the leaf it checks and derives every
	// leg's level from it (RB3-F39), so only the certified page's leaf is in the root. The three optional sub-proofs
	// an honest settlement sends empty.
	AuthorityBook  [32]byte
	AuthorityPage  uint64
	HasSubProofs   bool
	proofDecodedOK bool
	// The two fields the contract ignores, whose only effect on an attempt is the calldata - and
	// so the gas - they take up.
	AdiURLLen              int
	ValidatorSignaturesLen int
}

// decodeAccountExecution decodes executeGovernanceProofDirect / batchExecuteGovernanceProofDirect.
func decodeAccountExecution(input []byte) (*accountExecution, error) {
	if len(input) < 4 {
		return nil, fmt.Errorf("no calldata")
	}
	m, generation, err := settlementMethod(input)
	if err != nil {
		return nil, err
	}
	args, err := m.Inputs.Unpack(input[4:])
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", m.Name, err)
	}
	if len(args) < 4 {
		return nil, fmt.Errorf("unexpected %s arg count (%d)", m.Name, len(args))
	}
	out := &accountExecution{Generation: generation}
	switch m.Name {
	case "executeGovernanceProofDirect":
		target, okT := args[0].(common.Address)
		value, okV := args[1].(*big.Int)
		data, okD := args[2].([]byte)
		if !okT || !okV || !okD {
			return nil, fmt.Errorf("unexpected %s argument types", m.Name)
		}
		out.Calls = []CommittedCall{{Target: target, Value: value, Data: data}}
	case "batchExecuteGovernanceProofDirect":
		out.Batch = true
		targets, okT := args[0].([]common.Address)
		values, okV := args[1].([]*big.Int)
		datas, okD := args[2].([][]byte)
		if !okT || !okV || !okD || len(targets) != len(values) || len(targets) != len(datas) {
			return nil, fmt.Errorf("unexpected %s argument types", m.Name)
		}
		for i := range targets {
			out.Calls = append(out.Calls, CommittedCall{Target: targets[i], Value: values[i], Data: datas[i]})
		}
	default:
		return nil, fmt.Errorf("%s is not a settlement call", m.Name)
	}
	proof := reflect.ValueOf(args[3])
	if proof.Kind() != reflect.Struct {
		return nil, fmt.Errorf("unexpected proof type %T", args[3])
	}
	af, of := proof.FieldByName("AnchorId"), proof.FieldByName("OperationID")
	if !af.IsValid() || !of.IsValid() {
		return nil, fmt.Errorf("proof tuple lacks anchorId/operationID")
	}
	a, okA := af.Interface().([32]byte)
	op, okO := of.Interface().([32]byte)
	if !okA || !okO {
		return nil, fmt.Errorf("proof tuple anchorId/operationID have unexpected types")
	}
	out.AnchorID, out.OperationID = a, op
	if f := proof.FieldByName("MerkleProof"); f.IsValid() {
		if mp, ok := f.Interface().([][32]byte); ok {
			out.MerkleProof = mp
		}
	}
	if f := proof.FieldByName("Timestamp"); f.IsValid() {
		out.Timestamp, _ = f.Interface().(*big.Int)
	}
	if f := proof.FieldByName("ExpiresAt"); f.IsValid() {
		out.ExpiresAt, _ = f.Interface().(*big.Int)
	}
	if f, g := proof.FieldByName("AuthorityBook"), proof.FieldByName("AuthorityPage"); f.IsValid() && g.IsValid() {
		book, okB := f.Interface().([32]byte)
		page, okP := g.Interface().(uint64)
		if okB && okP {
			out.AuthorityBook, out.AuthorityPage = book, page
			out.proofDecodedOK = true
		}
	}
	// A v4 proof ends in the window its leaf binds (RB5-F57); one that does not decode is not a v4 proof at all.
	if generation == AccountLeafV4 {
		nb, na := proof.FieldByName("NotBefore"), proof.FieldByName("NotAfter")
		if !nb.IsValid() || !na.IsValid() {
			return nil, fmt.Errorf("a CertenAccountV7_3 proof without notBefore/notAfter")
		}
		var okB, okA bool
		out.NotBefore, okB = nb.Interface().(uint64)
		out.NotAfter, okA = na.Interface().(uint64)
		if !okB || !okA {
			return nil, fmt.Errorf("a CertenAccountV7_3 proof whose notBefore/notAfter are not uint64")
		}
	}
	if f := proof.FieldByName("AdiURL"); f.IsValid() {
		if u, ok := f.Interface().(string); ok {
			out.AdiURLLen = len(u)
		}
	}
	if f := proof.FieldByName("ValidatorSignatures"); f.IsValid() {
		if b, ok := f.Interface().([]byte); ok {
			out.ValidatorSignaturesLen = len(b)
		}
	}
	for _, name := range []string{"KeyBookProof", "RoleProof", "ThresholdProof"} {
		if f := proof.FieldByName(name); f.IsValid() {
			if b, ok := f.Interface().([]byte); ok && len(b) > 0 {
				out.HasSubProofs = true
			}
		}
	}
	return out, nil
}

// attemptChain is what checkAuthorizedAttempt reads. *ethclient.Client in production.
type attemptChain interface {
	bind.ContractCaller
	HeaderByNumber(ctx context.Context, number *big.Int) (*types.Header, error)
	FilterLogs(ctx context.Context, q ethereum.FilterQuery) ([]types.Log, error)
}

// chainReadError is a failure to READ the chain while verifying an attempt, as opposed to a verdict
// that the attempt is not the member's failure. A caller must not treat it as a verdict: it says
// nothing about the attempt, and the answer may be different a moment later.
type chainReadError struct{ err error }

func (e *chainReadError) Error() string { return e.err.Error() }
func (e *chainReadError) Unwrap() error { return e.err }

func readErr(err error) error { return &chainReadError{err: err} }

// ChainReadError marks err, from a settlement check outside this package (pkg/midnightlane), as a chain read that did
// not happen rather than a verdict: IsChainReadError reports it.
func ChainReadError(err error) error { return readErr(err) }

// IsChainReadError reports whether err is a failed chain read rather than a verdict.
func IsChainReadError(err error) bool {
	var r *chainReadError
	return errors.As(err, &r)
}

// maxSettlementADIURLLen bounds the advisory adiURL an attempt may carry. Accumulate URLs are short;
// the bound only stops the field being used as calldata padding.
const maxSettlementADIURLLen = 256

// honestSettlementGas is the gas limit the batch orchestrator sends a settlement with. An attempt
// sent with less could have been starved on purpose; one sent with this much and still reverting
// is how an honest settlement fails.
func honestSettlementGas(exec *accountExecution) uint64 {
	if exec.Batch {
		return 400000 + uint64(len(exec.Calls))*250000
	}
	return 500000
}

// proofExecutedTopic is keccak256("ProofExecuted(bytes32,bytes32,bool,bool,bool,uint256)").
var proofExecutedTopic = crypto.Keccak256Hash([]byte("ProofExecuted(bytes32,bytes32,bool,bool,bool,uint256)"))

// proofExecutedChunk is the width of each ProofExecuted query (split further wherever the RPC caps the range -
// filterLogsSplitting).
const proofExecutedChunk = 2000

// anchorAttestedBefore reports whether the anchor's ProofExecuted event precedes the attempt: in an
// earlier block, or earlier in the same block. The anchor's CURRENT state cannot answer this - an
// attempt sent before the quorum proof landed reverts on "anchor proof not executed", and the
// anchor reads attested a moment later.
//
// The search runs back from the attempt to the first block whose time is at or after the anchor's creation (createdAt,
// the anchor's own recorded block.timestamp): no attestation of the anchor can precede its creation, and every block
// from there to the attempt is searched. It used to stop a fixed 60,000 blocks back, which is eight days on Sepolia
// but about four hours on Arbitrum (~0.25 s blocks): an anchor attested earlier than that was reported as "not
// attested before the attempt" although it was (RB7-ARB-F1).
func anchorAttestedBefore(ctx context.Context, chain attemptChain, anchor common.Address, anchorID [32]byte, createdAt uint64, receipt *types.Receipt) (bool, error) {
	if receipt.BlockNumber == nil {
		return false, fmt.Errorf("receipt has no block")
	}
	to := receipt.BlockNumber.Uint64()
	floor, err := firstBlockAtOrAfter(ctx, chain, createdAt, to)
	if err != nil {
		return false, err
	}
	for hi := to; ; {
		lo := floor
		if hi > proofExecutedChunk && hi-proofExecutedChunk+1 > floor {
			lo = hi - proofExecutedChunk + 1
		}
		logs, err := filterLogsSplitting(ctx, chain, ethereum.FilterQuery{
			Addresses: []common.Address{anchor},
			Topics:    [][]common.Hash{{proofExecutedTopic}, {common.Hash(anchorID)}},
		}, lo, hi)
		if err != nil {
			return false, readErr(fmt.Errorf("ProofExecuted %w", ethrpc.RedactError(err)))
		}
		for _, l := range logs {
			if l.BlockNumber < to || (l.BlockNumber == to && l.TxIndex < receipt.TransactionIndex) {
				return true, nil
			}
		}
		if lo <= floor || lo == 0 {
			return false, nil
		}
		hi = lo - 1
	}
}

// firstBlockAtOrAfter is the first block in [0, to] whose time is at or after t (block times never decrease), found
// by galloping back from to and then bisecting; to itself when no earlier block qualifies.
func firstBlockAtOrAfter(ctx context.Context, chain attemptChain, t, to uint64) (uint64, error) {
	timeOf := func(n uint64) (uint64, error) {
		h, err := chain.HeaderByNumber(ctx, new(big.Int).SetUint64(n))
		if err != nil {
			return 0, readErr(fmt.Errorf("header %d: %w", n, ethrpc.RedactError(err)))
		}
		if h == nil {
			return 0, readErr(fmt.Errorf("header %d: none", n))
		}
		return h.Time, nil
	}
	// hi is a block at or after t (or to itself), lo one before t (or 0).
	hi, lo := to, uint64(0)
	for step := uint64(proofExecutedChunk); ; step *= 2 {
		if step >= hi {
			lo = 0
			break
		}
		at, err := timeOf(hi - step)
		if err != nil {
			return 0, err
		}
		if at < t {
			lo = hi - step
			break
		}
		hi -= step
	}
	if lo == 0 {
		at, err := timeOf(0)
		if err != nil {
			return 0, err
		}
		if at >= t {
			return 0, nil
		}
	}
	// time(lo) < t <= time(hi) (or hi == to): bisect for the first block at or after t.
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		at, err := timeOf(mid)
		if err != nil {
			return 0, err
		}
		if at >= t {
			hi = mid
		} else {
			lo = mid
		}
	}
	return hi, nil
}

const accountAttemptABIJSON = `[` +
	`{"type":"function","name":"anchorContract","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},` +
	`{"type":"function","name":"computeLeaf","stateMutability":"view","inputs":[{"type":"bytes32"},{"type":"bytes32"},{"type":"bytes32"},{"type":"uint64"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"computeSingleCommitment","stateMutability":"view","inputs":[{"type":"address"},{"type":"uint256"},{"type":"bytes"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"computeBatchCommitment","stateMutability":"view","inputs":[{"type":"address[]"},{"type":"uint256[]"},{"type":"bytes[]"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"isLeafConsumed","stateMutability":"view","inputs":[{"type":"bytes32"}],"outputs":[{"type":"bool"}]}]`

// accountAttemptV7_3ABIJSON is accountAttemptABIJSON for a CertenAccountV7_3 (RB5-F57): its computeLeaf also takes the
// window the v4 leaf binds.
const accountAttemptV7_3ABIJSON = `[` +
	`{"type":"function","name":"anchorContract","stateMutability":"view","inputs":[],"outputs":[{"type":"address"}]},` +
	`{"type":"function","name":"computeLeaf","stateMutability":"view","inputs":[{"type":"bytes32"},{"type":"bytes32"},{"type":"bytes32"},{"type":"uint64"},{"type":"uint64"},{"type":"uint64"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"computeSingleCommitment","stateMutability":"view","inputs":[{"type":"address"},{"type":"uint256"},{"type":"bytes"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"computeBatchCommitment","stateMutability":"view","inputs":[{"type":"address[]"},{"type":"uint256[]"},{"type":"bytes[]"}],"outputs":[{"type":"bytes32"}]},` +
	`{"type":"function","name":"isLeafConsumed","stateMutability":"view","inputs":[{"type":"bytes32"}],"outputs":[{"type":"bool"}]}]`

// accountAttemptABIFor is the attempt ABI of the account generation an execution's calldata names.
func accountAttemptABIFor(generation AccountLeafVersion) (string, error) {
	switch generation {
	case AccountLeafV3:
		return accountAttemptABIJSON, nil
	case AccountLeafV4:
		return accountAttemptV7_3ABIJSON, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnknownAccountLeafVersion, generation)
	}
}

// requireChainGeneration refuses, by name, an execution of another account generation than the chain is on (RB5-F57):
// its leaf is not a leaf any tree of the chain holds, so it is no member's execution or attempt.
func requireChainGeneration(chainID int64, exec *accountExecution) error {
	want, err := AccountLeafVersionOf(chainID)
	if err != nil {
		return err
	}
	if exec.Generation != want {
		return fmt.Errorf("it calls a %s (leaf %s), and chain %d is on %s (leaf %s)", exec.Generation.AccountContract(),
			exec.Generation, chainID, want.AccountContract(), want)
	}
	return nil
}

const anchorAttemptABIJSON = `[` +
	`{"type":"function","name":"verifyProof","stateMutability":"view","inputs":[{"type":"bytes32"},{"type":"bytes32[]"},{"type":"bytes32"}],"outputs":[{"type":"bool"}]}]`

// checkAuthorizedAttempt reports whether a REVERTED execution was an attempt the account would have
// AUTHORISED - so that what reverted was the execution itself, not an authorisation check.
//
// Without this, "the committed calldata under the intent's operationID, and it reverted" can be
// manufactured by anyone: send it with a bogus anchor, an expired window, or too little gas, and it
// reverts - and a quorum that believed it would attest an intent as failed that nobody genuinely
// tried to execute. So the attempt must pass exactly what CertenAccountV7._verifyAnchorUsable and
// _authorizeLeaf check: sent to the member's account, under an anchor that exists with its proof
// executed, carrying a branch that proves the member's leaf in that anchor's root, inside its
// validity window at the block it mined in, with the leaf still unconsumed, after the anchor's
// attestation. And it must have the shape of an honest settlement - no value, the legs' authority
// level, no optional sub-proofs, the orchestrator's gas limit - because each of those can otherwise
// be chosen to make a copy revert for a reason that says nothing about the intent.
func checkAuthorizedAttempt(
	ctx context.Context,
	chain attemptChain,
	tx *types.Transaction,
	receipt *types.Receipt,
	exec *accountExecution,
	account common.Address,
) error {
	if tx == nil {
		return fmt.Errorf("no transaction")
	}
	to, value, gasLimit := tx.To(), tx.Value(), tx.Gas()
	// The GAS the execution receives, not only the limit. Intrinsic gas comes off the limit before
	// execution starts, and an access list, an authorization list or padded calldata raises it - a
	// copy sent with the honest limit and a few hundred access-list entries reaches the call starved.
	// An honest settlement is a plain transaction with no access list, an empty validatorSignatures
	// and the member's ADI URL; anything else is refused.
	switch tx.Type() {
	case types.LegacyTxType, types.DynamicFeeTxType:
	default:
		return fmt.Errorf("transaction type %d is not how a settlement is sent", tx.Type())
	}
	if len(tx.AccessList()) > 0 {
		return fmt.Errorf("carries an access list, which eats the execution's gas")
	}
	if exec.ValidatorSignaturesLen > 0 || exec.AdiURLLen > maxSettlementADIURLLen {
		return fmt.Errorf("carries padding in fields the account ignores, which eats the execution's gas")
	}
	if to == nil || *to != account {
		return fmt.Errorf("not addressed to the member's account %s", account.Hex())
	}
	if receipt == nil || receipt.Status != 0 {
		return fmt.Errorf("receipt does not record a revert")
	}
	if value != nil && value.Sign() != 0 {
		return fmt.Errorf("sent with value to a non-payable function; that reverts before any authorisation")
	}
	// The shape of an HONEST settlement: a named authority book and page, no optional sub-proofs, and
	// the gas the orchestrator sends. Anything else can be made to revert on purpose - a sub-proof that
	// does not decode, a limit too small for the target - and none of those is the intent failing. The
	// book and page are not the submitter's to choose: they are bound into the leaf, so only the pair
	// CERTEN's quorum certified gives a leaf in the root (checked below); the level each leg needs is
	// the account's own reading of that pair.
	if !exec.proofDecodedOK || exec.AuthorityPage == 0 || exec.AuthorityBook == ([32]byte{}) {
		return fmt.Errorf("names no authority book and page, which no leaf in any root carries")
	}
	if exec.HasSubProofs {
		return fmt.Errorf("carries optional sub-proofs an honest settlement does not send")
	}
	if want := honestSettlementGas(exec); gasLimit < want {
		return fmt.Errorf("sent with gas limit %d, below the %d a settlement is sent with", gasLimit, want)
	}
	abiJSON, err := accountAttemptABIFor(exec.Generation)
	if err != nil {
		return err
	}
	accountABI, err := abi.JSON(strings.NewReader(abiJSON))
	if err != nil {
		return err
	}
	anchorABI, err := abi.JSON(strings.NewReader(anchorAttemptABIJSON))
	if err != nil {
		return err
	}
	acct := bind.NewBoundContract(account, accountABI, chain, nil, nil)
	call := func(c *bind.BoundContract, method string, args ...interface{}) (interface{}, error) {
		var out []interface{}
		if err := c.Call(&bind.CallOpts{Context: ctx}, &out, method, args...); err != nil {
			return nil, readErr(fmt.Errorf("%s: %w", method, ethrpc.RedactError(err)))
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s returned nothing", method)
		}
		return out[0], nil
	}

	leaf, anchorAddr, err := accountLeafAndAnchor(ctx, chain, account, exec)
	if err != nil {
		return err
	}

	if consumedOut, err := call(acct, "isLeafConsumed", leaf); err != nil {
		return err
	} else if consumed, _ := consumedOut.(bool); consumed {
		return fmt.Errorf("the leaf is consumed: the intent executed")
	}

	anchor := bind.NewBoundContract(anchorAddr, anchorABI, chain, nil, nil)
	if okOut, err := call(anchor, "verifyProof", exec.AnchorID, exec.MerkleProof, leaf); err != nil {
		return err
	} else if ok, _ := okOut.(bool); !ok {
		return fmt.Errorf("anchor 0x%x does not hold the member's leaf; the attempt was not authorised", exec.AnchorID[:8])
	}
	st, err := ReadAnchorState(ctx, chain, anchorAddr, exec.AnchorID, nil)
	if err != nil {
		return readErr(fmt.Errorf("anchors: %w", err))
	}
	valid, executed := st.Valid, st.ProofExecuted
	if !valid || !executed {
		return fmt.Errorf("anchor 0x%x is not attested; the attempt was not authorised", exec.AnchorID[:8])
	}
	// Attested BEFORE the attempt, not merely by now.
	if st.Timestamp == nil || st.Timestamp.Sign() <= 0 || !st.Timestamp.IsUint64() {
		return fmt.Errorf("anchor 0x%x records no creation time; when it was attested cannot be bounded", exec.AnchorID[:8])
	}
	if before, err := anchorAttestedBefore(ctx, chain, anchorAddr, exec.AnchorID, st.Timestamp.Uint64(), receipt); err != nil {
		return err
	} else if !before {
		return fmt.Errorf("anchor 0x%x was not attested before the attempt; it reverted on authorisation", exec.AnchorID[:8])
	}

	header, err := chain.HeaderByNumber(ctx, receipt.BlockNumber)
	if err != nil {
		return readErr(fmt.Errorf("header %v: %w", receipt.BlockNumber, ethrpc.RedactError(err)))
	}
	ts := new(big.Int).SetUint64(header.Time)
	if exec.Timestamp == nil || exec.ExpiresAt == nil || ts.Cmp(exec.Timestamp) < 0 || ts.Cmp(exec.ExpiresAt) > 0 {
		return fmt.Errorf("mined outside the proof's validity window; the attempt was not authorised")
	}
	// A v4 leaf's own window (RB5-F57): mined outside it, the account refused the leaf (LeafNotYetValid / LeafExpired) -
	// the member's deadline, not its execution, decided the revert.
	if exec.Generation == AccountLeafV4 && (header.Time < exec.NotBefore || header.Time > exec.NotAfter) {
		return fmt.Errorf("mined at %d, outside its leaf's window [%d, %d]; the attempt was not authorised", header.Time,
			exec.NotBefore, exec.NotAfter)
	}
	return nil
}

// matchCommittedCalls reports whether the transaction executed exactly the committed calls: as many,
// in the committed order, each with the committed target, data and value (a value left uncommitted is
// zero, as the leaf commits it). The account's leaf commits to that ordered sequence; matching each
// committed call to ANY executed one, as this used to, accepted a transaction executing other calls
// besides, or the same call counted twice (RB3-F77).
func matchCommittedCalls(executed, committed []CommittedCall) error {
	if len(committed) == 0 {
		return fmt.Errorf("no committed call to bind the transaction to")
	}
	if len(executed) != len(committed) {
		return fmt.Errorf("the transaction executed %d call(s); the intent committed %d", len(executed), len(committed))
	}
	for i, c := range committed {
		e := executed[i]
		if e.Target != c.Target || !bytes.Equal(e.Data, c.Data) || callValue(e.Value).Cmp(callValue(c.Value)) != 0 {
			return fmt.Errorf("executed call %d is not committed call %d (target %s)", i, i, c.Target.Hex())
		}
	}
	return nil
}

// callValue is a call's value, zero when none is given.
func callValue(v *big.Int) *big.Int {
	if v == nil {
		return new(big.Int)
	}
	return v
}

// accountLeafAndAnchor is the member's leaf for an account execution, as the account itself computes it
// (computeSingleCommitment / computeBatchCommitment over the executed calls, then computeLeaf with the
// operationID and the authority book and page the proof names), and the anchor the account is pinned to.
func accountLeafAndAnchor(ctx context.Context, chain bind.ContractCaller, account common.Address, exec *accountExecution) ([32]byte, common.Address, error) {
	abiJSON, err := accountAttemptABIFor(exec.Generation)
	if err != nil {
		return [32]byte{}, common.Address{}, err
	}
	accountABI, err := abi.JSON(strings.NewReader(abiJSON))
	if err != nil {
		return [32]byte{}, common.Address{}, err
	}
	acct := bind.NewBoundContract(account, accountABI, chain, nil, nil)
	call := func(method string, args ...interface{}) (interface{}, error) {
		var out []interface{}
		if err := acct.Call(&bind.CallOpts{Context: ctx}, &out, method, args...); err != nil {
			return nil, readErr(fmt.Errorf("%s: %w", method, ethrpc.RedactError(err)))
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%s returned nothing", method)
		}
		return out[0], nil
	}
	anchorOut, err := call("anchorContract")
	if err != nil {
		return [32]byte{}, common.Address{}, err
	}
	anchorAddr, _ := anchorOut.(common.Address)
	var commitmentOut interface{}
	if exec.Batch {
		targets := make([]common.Address, len(exec.Calls))
		values := make([]*big.Int, len(exec.Calls))
		datas := make([][]byte, len(exec.Calls))
		for i, c := range exec.Calls {
			targets[i], values[i], datas[i] = c.Target, c.Value, c.Data
		}
		commitmentOut, err = call("computeBatchCommitment", targets, values, datas)
	} else if len(exec.Calls) == 1 {
		c := exec.Calls[0]
		commitmentOut, err = call("computeSingleCommitment", c.Target, c.Value, c.Data)
	} else {
		return [32]byte{}, common.Address{}, fmt.Errorf("no executed call")
	}
	if err != nil {
		return [32]byte{}, common.Address{}, err
	}
	commitment, _ := commitmentOut.([32]byte)
	var leafOut interface{}
	if exec.Generation == AccountLeafV4 {
		// The v4 leaf binds the window the proof names (RB5-F57).
		leafOut, err = call("computeLeaf", commitment, exec.OperationID, exec.AuthorityBook, exec.AuthorityPage, exec.NotBefore,
			exec.NotAfter)
	} else {
		leafOut, err = call("computeLeaf", commitment, exec.OperationID, exec.AuthorityBook, exec.AuthorityPage)
	}
	if err != nil {
		return [32]byte{}, common.Address{}, err
	}
	leaf, _ := leafOut.([32]byte)
	return leaf, anchorAddr, nil
}

// VerifyRevertedCall proves that txHash is the committed execution, that it was an attempt the
// member's account authorised, and that it reverted.
//
// opID is the operationID the execution must have been authorised under (required). account is the
// member's account - the source the intent committed to - which the transaction must be sent to.
func (o *ExternalChainObserver) VerifyRevertedCall(
	ctx context.Context,
	txHash common.Hash,
	committed []CommittedCall,
	opID [32]byte,
	account common.Address,
) (*ExternalChainResult, error) {
	if account == (common.Address{}) {
		return nil, fmt.Errorf("no member account to bind the reverted call to")
	}
	result, err := o.ObserveTransaction(ctx, txHash)
	if err != nil {
		return nil, fmt.Errorf("observe reverted call tx %s: %w", txHash.Hex(), err)
	}
	if result.Status != 0 {
		return nil, fmt.Errorf("tx %s did not revert (status=%d)", txHash.Hex(), result.Status)
	}
	// RB-2: the receipt that says status 0 is the one committed in the block.
	if err := result.VerifyInclusionProofs(); err != nil {
		return nil, err
	}

	tx, _, err := o.ethClient.TransactionByHash(ctx, txHash)
	if err != nil || tx == nil {
		return nil, fmt.Errorf("fetch reverted tx %s: %v", txHash.Hex(), err)
	}
	exec, err := decodeAccountExecution(tx.Data())
	if err != nil {
		return nil, fmt.Errorf("reverted tx %s is not an account execution: %w", txHash.Hex(), err)
	}
	if err := requireChainGeneration(o.chainID, exec); err != nil {
		return nil, fmt.Errorf("reverted tx %s: %w", txHash.Hex(), err)
	}
	if err := matchCommittedCalls(exec.Calls, committed); err != nil {
		return nil, fmt.Errorf("reverted tx %s: %w", txHash.Hex(), err)
	}
	if opID == ([32]byte{}) || exec.OperationID != opID {
		return nil, fmt.Errorf("reverted tx %s carries operationID 0x%x, not the intent's 0x%x",
			txHash.Hex(), exec.OperationID[:8], opID[:8])
	}
	// The agreed receipt (RB5-F53), the one ObserveTransaction above established - never one provider's.
	if o.finality == nil {
		return nil, fmt.Errorf("chain %d: no agreeing providers to read the receipt of %s with: %v", o.chainID, txHash.Hex(), o.finalityErr)
	}
	receipt, err := o.finality.TransactionReceipt(ctx, txHash)
	if err != nil {
		return nil, fmt.Errorf("receipt of %s: %w", txHash.Hex(), ethrpc.RedactError(err))
	}
	if receipt.BlockHash != result.BlockHash {
		return nil, fmt.Errorf("receipt of %s names block %s, the observation %s", txHash.Hex(), receipt.BlockHash.Hex(), result.BlockHash.Hex())
	}
	if err := checkAuthorizedAttempt(ctx, o.ethClient, tx, receipt, exec, account); err != nil {
		return nil, fmt.Errorf("reverted tx %s: %w", txHash.Hex(), err)
	}
	return result, nil
}
