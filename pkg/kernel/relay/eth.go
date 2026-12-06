package relay

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
)

// Eth is EVM and outcome.ChainView over one chain's RPC. Send signs with SignTx (the validator's relaying key for
// the chain, from its existing key handling); the key itself never reaches this package.
type Eth struct {
	Client  *ethclient.Client
	ChainID *big.Int
	From    common.Address
	SignTx  func(*types.Transaction) (*types.Transaction, error)
	// LogLookback bounds how far back from the finalized block settlement logs are searched (default 200,000).
	LogLookback uint64
	// LogChunk is the most blocks one eth_getLogs call asks for (default 10,000).
	LogChunk uint64
}

func (e *Eth) EstimateGas(ctx context.Context, to [20]byte, data []byte) (uint64, error) {
	t := common.Address(to)
	return e.Client.EstimateGas(ctx, ethereum.CallMsg{From: e.From, To: &t, Data: data})
}

// LatestTime is the timestamp of the chain's latest block.
func (e *Eth) LatestTime(ctx context.Context) (uint64, error) {
	h, err := e.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return 0, err
	}
	return h.Time, nil
}

// CallAt is eth_call at the latest state with the block time overridden and the gas stated.
func (e *Eth) CallAt(ctx context.Context, to [20]byte, data []byte, gas, blockTime uint64) error {
	var out hexutil.Bytes
	args := map[string]interface{}{"from": e.From, "to": common.Address(to), "data": hexutil.Bytes(data), "gas": hexutil.Uint64(gas)}
	return e.Client.Client().CallContext(ctx, &out, "eth_call", args, "latest", map[string]interface{}{},
		map[string]interface{}{"time": hexutil.Uint64(blockTime)})
}

func (e *Eth) BlockGasLimit(ctx context.Context) (uint64, error) {
	h, err := e.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return 0, err
	}
	return h.GasLimit, nil
}

func (e *Eth) Send(ctx context.Context, to [20]byte, data []byte, gas uint64) ([32]byte, error) {
	if e.SignTx == nil {
		return [32]byte{}, errors.New("no relaying key for this chain")
	}
	nonce, err := e.Client.PendingNonceAt(ctx, e.From)
	if err != nil {
		return [32]byte{}, err
	}
	tip, err := e.Client.SuggestGasTipCap(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	head, err := e.Client.HeaderByNumber(ctx, nil)
	if err != nil {
		return [32]byte{}, err
	}
	feeCap := new(big.Int).Add(tip, new(big.Int).Mul(head.BaseFee, big.NewInt(2)))
	t := common.Address(to)
	tx := types.NewTx(&types.DynamicFeeTx{ChainID: e.ChainID, Nonce: nonce, GasTipCap: tip, GasFeeCap: feeCap, Gas: gas,
		To: &t, Data: data})
	signed, err := e.SignTx(tx)
	if err != nil {
		return [32]byte{}, err
	}
	if err := e.Client.SendTransaction(ctx, signed); err != nil {
		return [32]byte{}, err
	}
	return signed.Hash(), nil
}

// Receipt reports whether the transaction is mined, its status and its block.
func (e *Eth) Receipt(ctx context.Context, h [32]byte) (mined bool, status uint64, block uint64, err error) {
	r, err := e.Client.TransactionReceipt(ctx, common.Hash(h))
	if errors.Is(err, ethereum.NotFound) {
		return false, 0, 0, nil
	}
	if err != nil {
		return false, 0, 0, err
	}
	if r.BlockNumber == nil {
		return false, 0, 0, errors.New("receipt states no block")
	}
	return true, r.Status, r.BlockNumber.Uint64(), nil
}

func (e *Eth) Finalized(ctx context.Context) (uint64, uint64, error) {
	h, err := e.Client.HeaderByNumber(ctx, big.NewInt(int64(rpc.FinalizedBlockNumber)))
	if err != nil {
		return 0, 0, err
	}
	return h.Number.Uint64(), h.Time, nil
}

func (e *Eth) call(ctx context.Context, kernel [20]byte, block uint64, method string, args ...interface{}) ([]interface{}, error) {
	data, err := KernelABI.Pack(method, args...)
	if err != nil {
		return nil, err
	}
	t := common.Address(kernel)
	at := new(big.Int).SetUint64(block)
	out, err := e.Client.CallContract(ctx, ethereum.CallMsg{To: &t, Data: data}, at)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		// A call to an address without code returns nothing; the kernel always returns its value.
		code, err := e.Client.CodeAt(ctx, t, at)
		if err != nil {
			return nil, err
		}
		if len(code) == 0 {
			return nil, fmt.Errorf("%s at block %d: %w", method, block, outcome.ErrNoCode)
		}
		return nil, fmt.Errorf("%s at block %d returned no data", method, block)
	}
	return KernelABI.Unpack(method, out)
}

// HasCode reports whether the address holds a contract at the latest block.
func (e *Eth) HasCode(ctx context.Context, to [20]byte) (bool, error) {
	code, err := e.Client.CodeAt(ctx, common.Address(to), nil)
	if err != nil {
		return false, err
	}
	return len(code) > 0, nil
}

func (e *Eth) IsUsed(ctx context.Context, kernel [20]byte, kind uint8, txHash [32]byte, block uint64) (bool, error) {
	v, err := e.call(ctx, kernel, block, "isUsed", kind, txHash)
	if err != nil {
		return false, err
	}
	b, ok := v[0].(bool)
	if !ok {
		return false, errors.New("isUsed returned no bool")
	}
	return b, nil
}

func (e *Eth) Epoch(ctx context.Context, kernel [20]byte, block uint64) ([32]byte, error) {
	v, err := e.call(ctx, kernel, block, "epoch")
	if err != nil {
		return [32]byte{}, err
	}
	b, ok := v[0].([32]byte)
	if !ok {
		return [32]byte{}, errors.New("epoch returned no bytes32")
	}
	return b, nil
}

// SettledLogs reads the kernel's Executed (kind 1) or ControlApplied (kind 2) logs with topic1 = txHash.
func (e *Eth) SettledLogs(ctx context.Context, kernel [20]byte, kind uint8, txHash [32]byte, toBlock uint64) ([]outcome.SettledLog, error) {
	ev, err := eventFor(kind)
	if err != nil {
		return nil, err
	}
	look := e.LogLookback
	if look == 0 {
		look = 200_000
	}
	chunk := e.LogChunk
	if chunk == 0 {
		chunk = 10_000
	}
	floor := uint64(0)
	if toBlock > look {
		floor = toBlock - look
	}
	// Newest first, one bounded range at a time (providers cap eth_getLogs ranges, 50,000 blocks on publicnode and
	// less elsewhere); the search stops at the first range that holds the transaction's log.
	for hi := toBlock; ; {
		lo := floor
		if hi-floor >= chunk {
			lo = hi - chunk + 1
		}
		logs, err := e.Client.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(lo), ToBlock: new(big.Int).SetUint64(hi),
			Addresses: []common.Address{kernel}, Topics: [][]common.Hash{{ev.ID}, {txHash}},
		})
		if err != nil {
			return nil, err
		}
		out, err := SettledFromLogs(kernel, kind, txHash, logs)
		if err != nil || len(out) > 0 || lo == floor {
			return out, err
		}
		hi = lo - 1
	}
}

func eventFor(kind uint8) (abi.Event, error) {
	switch kind {
	case derivation.KindExecute:
		return KernelABI.Events["Executed"], nil
	case derivation.KindControl:
		return KernelABI.Events["ControlApplied"], nil
	}
	return abi.Event{}, fmt.Errorf("kind %d", kind)
}

// SettledFromLogs keeps the logs the kernel emitted for kind with topic1 = txHash and reads each leaf.
func SettledFromLogs(kernel [20]byte, kind uint8, txHash [32]byte, logs []types.Log) ([]outcome.SettledLog, error) {
	ev, err := eventFor(kind)
	if err != nil {
		return nil, err
	}
	var out []outcome.SettledLog
	for _, l := range logs {
		if l.Address != common.Address(kernel) || len(l.Topics) < 2 || l.Topics[0] != ev.ID || l.Topics[1] != common.Hash(txHash) {
			continue
		}
		if len(l.Data) < 32 {
			return nil, fmt.Errorf("%s log without a leaf", ev.Name)
		}
		var s outcome.SettledLog
		copy(s.Leaf[:], l.Data[:32])
		s.EVMTx, s.Block, s.Removed = l.TxHash, l.BlockNumber, l.Removed
		out = append(out, s)
	}
	return out, nil
}
