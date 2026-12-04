// Package relay hands a certified kernel leg to its kernel (INTENT_WIRE.md section 3): the execute/control
// calldata from the leg and its published payload, the gas rule (never a fixed number), the relayer election, and
// the attempt it records. The ABI is the kernel's own (certen_kernel.abi.json, extracted unchanged from
// certen-contracts kernel-spec out/CertenKernel.sol/CertenKernel.json).
package relay

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"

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

// Relay estimates, sizes the gas and sends. When the estimate fails it does not send and the result is
// estimate_reverted with the estimate's error.
func Relay(ctx context.Context, evm EVM, kernel [20]byte, data []byte, floor *big.Int) Result {
	est, err := evm.EstimateGas(ctx, kernel, data)
	if err != nil {
		return Result{Outcome: "estimate_reverted", Err: err}
	}
	limit, err := evm.BlockGasLimit(ctx)
	if err != nil {
		return Result{Err: fmt.Errorf("block gas limit: %w", err)}
	}
	gas := GasLimit(est, floor, limit)
	h, err := evm.Send(ctx, kernel, data, gas)
	if err != nil {
		return Result{Outcome: "send_failed", GasLimit: gas, Err: fmt.Errorf("send: %w", err)}
	}
	return Result{Sent: true, EVMTx: h, GasLimit: gas, Outcome: "sent"}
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
