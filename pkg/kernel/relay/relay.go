// Package relay hands a certified kernel leg to its kernel (INTENT_WIRE.md section 3): the execute/control
// calldata from the leg and its published payload, the gas rule (never a fixed number), the relayer election, and
// the attempt it records. The ABI is the kernel's own (certen_kernel.abi.json, extracted unchanged from
// certen-contracts kernel-spec out/CertenKernel.sol/CertenKernel.json).
package relay

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

//go:embed certen_kernel.abi.json
var kernelABIJSON string

// KernelABI is the parsed kernel ABI.
var KernelABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(kernelABIJSON))
	if err != nil {
		panic(fmt.Sprintf("kernel ABI: %v", err))
	}
	return a
}()

// Fields is CertenKernel.Fields.
type Fields struct {
	DerivationVersion uint32
	TxHash            [32]byte
	Epoch             [32]byte
	NotBefore         uint64
	NotAfter          uint64
	AfterTx           [32]byte
}

// FieldsFor is the kernel's Fields for a leg of the transaction txHash.
func FieldsFor(l derivation.Leg, txHash [32]byte) Fields {
	return Fields{DerivationVersion: derivation.Version, TxHash: txHash, Epoch: l.Epoch, NotBefore: l.NotBefore,
		NotAfter: l.NotAfter, AfterTx: l.AfterTx}
}

// Gas rule constants (INTENT_WIRE section 3).
const (
	ExecuteBase    = 120_000
	ExecutePerCall = 10_000
	ControlFloor   = 150_000
)

// ErrPayloadNotCanonical means the payload is not the canonical ABI encoding of its type: the kernel hashes the
// re-encoded calldata (keccak256(abi.encode(calls))), so such a leg can never match its leaf and is not relayed.
var ErrPayloadNotCanonical = errors.New("kernel relay: payload is not the canonical abi encoding")

// Calldata builds execute(f, calls, verifier, evidence) or control(f, ops, salt, verifier, evidence) from the leg's
// published payload, and the gas floor of that call.
func Calldata(l derivation.Leg, txHash [32]byte, payload []byte, verifier [20]byte, evidence []byte) (data []byte, floor *big.Int, err error) {
	if derivation.Keccak(payload) != l.PayloadHash {
		return nil, nil, errors.New("kernel relay: payload does not hash to the leg's payloadHash")
	}
	f := FieldsFor(l, txHash)
	v := common.Address(verifier)
	switch l.Kind {
	case derivation.KindExecute:
		m := KernelABI.Methods["execute"]
		args := abi.Arguments{m.Inputs[1]}
		vals, err := args.Unpack(payload)
		if err != nil || len(vals) != 1 {
			return nil, nil, fmt.Errorf("%w: %v", ErrPayloadNotCanonical, err)
		}
		if re, err := args.Pack(vals[0]); err != nil || !bytes.Equal(re, payload) {
			return nil, nil, ErrPayloadNotCanonical
		}
		floor = big.NewInt(ExecuteBase)
		for _, mg := range minGases(vals[0]) {
			// minGas * 64 / 63, rounded up, plus the per-call allowance.
			x := new(big.Int).Mul(mg, big.NewInt(64))
			x.Add(x, big.NewInt(62))
			x.Div(x, big.NewInt(63))
			floor.Add(floor, x.Add(x, big.NewInt(ExecutePerCall)))
		}
		data, err = KernelABI.Pack("execute", f, vals[0], v, evidence)
		return data, floor, err
	case derivation.KindControl:
		m := KernelABI.Methods["control"]
		args := abi.Arguments{m.Inputs[1], m.Inputs[2]}
		vals, err := args.Unpack(payload)
		if err != nil || len(vals) != 2 {
			return nil, nil, fmt.Errorf("%w: %v", ErrPayloadNotCanonical, err)
		}
		if re, err := args.Pack(vals[0], vals[1]); err != nil || !bytes.Equal(re, payload) {
			return nil, nil, ErrPayloadNotCanonical
		}
		data, err = KernelABI.Pack("control", f, vals[0], vals[1], v, evidence)
		return data, big.NewInt(ControlFloor), err
	}
	return nil, nil, fmt.Errorf("kernel relay: kind %d", l.Kind)
}

// minGases reads the minGas of every decoded Call (the anonymous structs abi.Unpack returns).
func minGases(calls interface{}) []*big.Int {
	var out []*big.Int
	rv := reflect.ValueOf(calls)
	for i := 0; i < rv.Len(); i++ {
		out = append(out, rv.Index(i).FieldByName("MinGas").Interface().(*big.Int))
	}
	return out
}

// GasLimit is max(ceil(estimate × 1.25), floor), capped at the block gas limit minus 1 %.
func GasLimit(estimate uint64, floor *big.Int, blockGasLimit uint64) uint64 {
	est := new(big.Int).SetUint64(estimate)
	est.Mul(est, big.NewInt(125))
	est.Add(est, big.NewInt(99))
	est.Div(est, big.NewInt(100))
	g := est
	if floor != nil && floor.Cmp(g) > 0 {
		g = new(big.Int).Set(floor)
	}
	cap := new(big.Int).SetUint64(blockGasLimit)
	cap.Mul(cap, big.NewInt(99))
	cap.Div(cap, big.NewInt(100))
	if g.Cmp(cap) > 0 {
		g = cap
	}
	return g.Uint64()
}

// EVM is what the relayer needs of one chain. Send signs with the validator's relaying key for that chain.
type EVM interface {
	EstimateGas(ctx context.Context, to [20]byte, data []byte) (uint64, error)
	BlockGasLimit(ctx context.Context) (uint64, error)
	Send(ctx context.Context, to [20]byte, data []byte, gas uint64) ([32]byte, error)
}

// Result of one relay attempt.
type Result struct {
	Sent     bool
	EVMTx    [32]byte
	GasLimit uint64
	// Outcome is "sent", "estimate_reverted" or "send_failed" (kernel_leg_attempts.outcome), or "" when nothing was
	// tried (a read failed; retry, record nothing).
	Outcome string
	Err     error
}

// Relay estimates, sizes the gas and sends. When the estimate reverts it does not send and the result is
// estimate_reverted with the revert; when the node fails to answer, nothing is recorded and the caller retries.
func Relay(ctx context.Context, evm EVM, kernel [20]byte, data []byte, floor *big.Int) Result {
	return RelayInWindow(ctx, evm, kernel, data, floor, Window{})
}

// Window is the leg's window and the relayer's clock, for the stale-clock case of RelayInWindow.
type Window struct {
	NotBefore, NotAfter uint64
	Now                 time.Time
}

// CodeReader is a chain that can say whether an address holds a contract (relay.Eth is one).
type CodeReader interface {
	HasCode(ctx context.Context, to [20]byte) (bool, error)
}

// ErrNoKernelCode is a relay not sent because the leg's kernel address holds no contract on the chain.
var ErrNoKernelCode = errors.New("no contract at the leg's kernel address on this chain: not sent")

// ClockedEVM is what a chain offers for the stale-clock case: its latest block time, and a call at a stated block
// time with a stated gas (eth_call with a block time override, which estimateGas does not take on every node).
type ClockedEVM interface {
	LatestTime(ctx context.Context) (uint64, error)
	CallAt(ctx context.Context, to [20]byte, data []byte, gas, blockTime uint64) error
}

// RelayInWindow is Relay, except when the estimate reverts with OutsideWindow only because the chain's latest block
// is older than notBefore while the relayer's clock is inside the window: a chain that makes blocks only when it has
// transactions (Telcoin Adiri) then estimates against a stale time, though the transaction would land in a block
// stamped now. In that case the gas is measured by calls at the present time (the smallest gas the call succeeds
// with), and the gas rule applies to that as to an estimate. If the call fails even at the cap, it is the revert.
func RelayInWindow(ctx context.Context, evm EVM, kernel [20]byte, data []byte, floor *big.Int, win Window) Result {
	// A transaction to an address without code succeeds and does nothing (the estimate does not revert), so a leg
	// naming such an address is not sent: nothing is recorded, and the relay is tried again after its backoff.
	if cr, ok := evm.(CodeReader); ok {
		has, err := cr.HasCode(ctx, kernel)
		if err != nil {
			return Result{Err: fmt.Errorf("kernel code: %w", err)}
		}
		if !has {
			return Result{Err: ErrNoKernelCode}
		}
	}
	limit, err := evm.BlockGasLimit(ctx)
	if err != nil {
		return Result{Err: fmt.Errorf("block gas limit: %w", err)}
	}
	est, err := evm.EstimateGas(ctx, kernel, data)
	if err != nil {
		if !IsRevert(err) {
			// The node did not answer (rate limit, timeout, transport): a failed read, not a revert. Retry.
			return Result{Err: fmt.Errorf("estimate: %w", err)}
		}
		if isKernelError(err, "AlreadyUsed") {
			// Another relay already ran this leg on the kernel: nothing to send and nothing to record; the outcome
			// follower reads its log once it is final.
			return Result{}
		}
		ce, ok := evm.(ClockedEVM)
		if !ok || !isOutsideWindow(err) || win.Now.IsZero() {
			return Result{Outcome: "estimate_reverted", Err: RevertError(err)}
		}
		now := uint64(win.Now.Unix())
		latest, lerr := ce.LatestTime(ctx)
		if lerr != nil {
			return Result{Err: fmt.Errorf("latest block time: %w", lerr)}
		}
		if latest >= win.NotBefore || now < win.NotBefore || now > win.NotAfter {
			return Result{Outcome: "estimate_reverted", Err: RevertError(err)}
		}
		est, err = gasAt(ctx, ce, kernel, data, limit*99/100, now)
		if err != nil {
			if !executionFailed(err) {
				return Result{Err: fmt.Errorf("estimate at the present time: %w", err)}
			}
			return Result{Outcome: "estimate_reverted", Err: fmt.Errorf("at the present time: %w", RevertError(err))}
		}
	}
	gas := GasLimit(est, floor, limit)
	h, err := evm.Send(ctx, kernel, data, gas)
	if err != nil {
		return Result{Outcome: "send_failed", GasLimit: gas, Err: fmt.Errorf("send: %w", err)}
	}
	return Result{Sent: true, EVMTx: h, GasLimit: gas, Outcome: "sent"}
}

func isOutsideWindow(err error) bool { return isKernelError(err, "OutsideWindow") }

// isKernelError reports whether err's revert data is the kernel error name.
func isKernelError(err error, name string) bool {
	d := revertData(err)
	id := KernelABI.Errors[name].ID
	return len(d) >= 10 && strings.EqualFold(d[2:10], hex.EncodeToString(id[:4]))
}

// gasAt is the smallest gas (within 1 %) the call succeeds with at blockTime, searched between 21,000 and cap.
// A call that fails at the cap returns that failure.
func gasAt(ctx context.Context, ce ClockedEVM, to [20]byte, data []byte, cap, blockTime uint64) (uint64, error) {
	if err := ce.CallAt(ctx, to, data, cap, blockTime); err != nil {
		return 0, err
	}
	lo, hi := uint64(21_000), cap
	for hi-lo > hi/100 {
		mid := lo + (hi-lo)/2
		err := ce.CallAt(ctx, to, data, mid, blockTime)
		switch {
		case err == nil:
			hi = mid
		case executionFailed(err):
			lo = mid
		default:
			return 0, err // the node failed to answer
		}
	}
	return hi, nil
}

// Elected is the validator the existing on-demand election picks for (chain, txHash) over the batch leader roster
// (consensus.OnDemandLeaderIndex, the same election the legacy lanes use; the kernel accepts any caller).
func Elected(roster []string, chainID *big.Int, txHash [32]byte) string {
	if len(roster) == 0 || !chainID.IsInt64() {
		return ""
	}
	return roster[consensus.OnDemandLeaderIndex(chainID.Int64(), txHash, len(roster))]
}

// ShouldRelay: the elected validator relays at once; any other validator relays once grace has passed since the
// leg was certified and the leg is still unused (the caller checks isUsed). An empty roster is a one-node set.
func ShouldRelay(roster []string, me string, chainID *big.Int, txHash [32]byte, certifiedAt, now time.Time, grace time.Duration) bool {
	if len(roster) == 0 {
		return true
	}
	if Elected(roster, chainID, txHash) == me {
		return true
	}
	return !certifiedAt.IsZero() && now.Sub(certifiedAt) >= grace
}

// IsRevert reports whether err is the node saying the call reverted (JSON-RPC code 3, or the "execution reverted"
// message some nodes send with code -32000), as opposed to the node failing to answer.
func IsRevert(err error) bool {
	var ec rpc.Error
	if errors.As(err, &ec) && ec.ErrorCode() == 3 {
		return true
	}
	return strings.Contains(err.Error(), "execution reverted")
}

// executionFailed reports whether err is the call failing (a revert, or running out of gas) rather than the node
// failing to answer.
func executionFailed(err error) bool {
	if IsRevert(err) {
		return true
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "out of gas") || strings.Contains(m, "gas required exceeds")
}

// revertData is the hex revert data a node attached to err, if any.
func revertData(err error) string {
	var de rpc.DataError
	if errors.As(err, &de) {
		if s, ok := de.ErrorData().(string); ok {
			return s
		}
	}
	return ""
}

// RevertError is the estimate's revert stated with its data and, when the data is one of the kernel's errors or a
// revert string, its name: "execution reverted: NoCode() (0xf046a714)".
func RevertError(err error) error {
	d := revertData(err)
	if d == "" {
		return err
	}
	if name := DecodeRevert(d); name != "" {
		return fmt.Errorf("execution reverted: %s (%s)", name, d)
	}
	return fmt.Errorf("execution reverted (%s)", d)
}

// DecodeRevert names hex revert data: a kernel error (with its arguments) or Error(string); "" when unknown.
func DecodeRevert(hexData string) string {
	b, err := hex.DecodeString(strings.TrimPrefix(hexData, "0x"))
	if err != nil || len(b) < 4 {
		return ""
	}
	if reason, err := abi.UnpackRevert(b); err == nil {
		return fmt.Sprintf("Error(%q)", reason)
	}
	for _, e := range KernelABI.Errors {
		if !bytes.Equal(e.ID[:4], b[:4]) {
			continue
		}
		args, err := e.Inputs.Unpack(b[4:])
		if err != nil || len(args) == 0 {
			return e.Sig
		}
		return fmt.Sprintf("%s%v", e.Name, args)
	}
	return ""
}
