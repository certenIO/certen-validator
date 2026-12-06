// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Observer reads what Midnight did from THIS validator's own indexer and node, never from the submitter: a
// transaction, the block it is in, whether that block is finalized, the contract calls it made with the state each left,
// and the unshielded outputs it created.
//
// Finality is the node's: the block at the transaction's height on the node must be the indexer's block (same hash),
// and the node's finalized head must be at or past it. An indexer that disagrees with the node, or a block not yet
// final, is never reported as a settlement.

// ErrNotFinal is a transaction whose block the node has not finalized yet: ask again later.
var ErrNotFinal = errors.New("midnight: block not finalized yet")

// ErrNotFound is a transaction the indexer does not know (yet).
var ErrNotFound = errors.New("midnight: transaction not found")

// Endpoints are one validator's Midnight endpoints.
type Endpoints struct {
	Indexer        string            // GraphQL, e.g. http://127.0.0.1:8088/api/v4/graphql
	IndexerHeaders map[string]string // e.g. a provider's project token
	Node           string            // JSON-RPC over HTTP, e.g. http://127.0.0.1:9944
}

// Observer reads one Midnight network.
type Observer struct {
	ep   Endpoints
	http *http.Client

	// blocks holds the finalized blocks already checked against the node: a finalized block never changes, so each is
	// asked of the node once (a search over a contract's history reads the block that wrote its state many times).
	mu     sync.Mutex
	blocks map[uint64]Block
}

// maxBlocks bounds Observer.blocks; past it the memo starts over.
const maxBlocks = 4096

// NewObserver returns an observer for the endpoints.
func NewObserver(ep Endpoints) (*Observer, error) {
	if ep.Indexer == "" || ep.Node == "" {
		return nil, errors.New("midnight observer: indexer and node endpoints are both required")
	}
	return &Observer{ep: ep, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

// Output is an unshielded output a transaction created.
type Output struct {
	Owner [32]byte
	Token [32]byte
	Value *big.Int
}

// Call is a contract call a transaction made, and the contract's state after it (serialized ContractState).
type Call struct {
	Address    [32]byte
	EntryPoint string
	State      []byte
}

// Observation is one finalized transaction.
type Observation struct {
	TxHash          string
	Height          uint64
	BlockHash       string // hex, no prefix
	BlockTimeMillis int64
	Status          string // the indexer's TransactionResultStatus: SUCCESS, PARTIAL_SUCCESS or FAILURE
	Calls           []Call
	Outputs         []Output
	FinalizedHeight uint64 // the node's finalized head when observed
}

const txQuery = `query($h: HexEncoded!) { transactions(offset: { hash: $h }) { hash block { height hash timestamp }
  ... on RegularTransaction { transactionResult { status }
    contractActions { address state ... on ContractCall { entryPoint } }
    unshieldedCreatedOutputs { owner tokenType value } } } }`

type gqlTx struct {
	Hash  string `json:"hash"`
	Block struct {
		Height    uint64 `json:"height"`
		Hash      string `json:"hash"`
		Timestamp int64  `json:"timestamp"`
	} `json:"block"`
	TransactionResult *struct {
		Status string `json:"status"`
	} `json:"transactionResult"`
	ContractActions []struct {
		Address    string `json:"address"`
		State      string `json:"state"`
		EntryPoint string `json:"entryPoint"`
	} `json:"contractActions"`
	UnshieldedCreatedOutputs []struct {
		Owner     string `json:"owner"`
		TokenType string `json:"tokenType"`
		Value     string `json:"value"`
	} `json:"unshieldedCreatedOutputs"`
}

// Observe reads a transaction and checks it is in a block the node has finalized.
func (o *Observer) Observe(ctx context.Context, txHash string) (*Observation, error) {
	txHash = strings.ToLower(strings.TrimPrefix(txHash, "0x"))
	if _, err := hex.DecodeString(txHash); err != nil || len(txHash) != 64 {
		return nil, fmt.Errorf("midnight: malformed transaction hash %q", txHash)
	}
	var data struct {
		Transactions []gqlTx `json:"transactions"`
	}
	if err := o.graphql(ctx, txQuery, map[string]any{"h": txHash}, &data); err != nil {
		return nil, err
	}
	if len(data.Transactions) == 0 {
		return nil, ErrNotFound
	}
	if len(data.Transactions) != 1 {
		return nil, fmt.Errorf("midnight: the indexer reports %d transactions with hash %s", len(data.Transactions), txHash)
	}
	tx := data.Transactions[0]
	if strings.ToLower(tx.Hash) != txHash {
		return nil, fmt.Errorf("midnight: the indexer answered for transaction %s, not %s", tx.Hash, txHash)
	}
	if tx.TransactionResult == nil {
		return nil, errors.New("midnight: not a regular transaction")
	}
	obs := &Observation{
		TxHash: txHash, Height: tx.Block.Height, BlockHash: strings.ToLower(strings.TrimPrefix(tx.Block.Hash, "0x")),
		BlockTimeMillis: tx.Block.Timestamp, Status: tx.TransactionResult.Status,
	}
	for _, a := range tx.ContractActions {
		c := Call{EntryPoint: a.EntryPoint}
		addr, err := hex.DecodeString(a.Address)
		if err != nil || len(addr) != 32 {
			return nil, fmt.Errorf("midnight: malformed contract address %q", a.Address)
		}
		copy(c.Address[:], addr)
		if c.State, err = hex.DecodeString(a.State); err != nil {
			return nil, errors.New("midnight: malformed contract state")
		}
		obs.Calls = append(obs.Calls, c)
	}
	for _, u := range tx.UnshieldedCreatedOutputs {
		owner, _, err := ParseUnshieldedAddress(u.Owner)
		if err != nil {
			return nil, fmt.Errorf("midnight: output owner: %w", err)
		}
		tok, err := hex.DecodeString(u.TokenType)
		if err != nil || len(tok) != 32 {
			return nil, fmt.Errorf("midnight: malformed token type %q", u.TokenType)
		}
		v, ok := new(big.Int).SetString(u.Value, 10)
		if !ok || v.Sign() < 0 {
			return nil, fmt.Errorf("midnight: malformed output value %q", u.Value)
		}
		out := Output{Owner: owner, Value: v}
		copy(out.Token[:], tok)
		obs.Outputs = append(obs.Outputs, out)
	}

	// The node decides: its block at this height must be the indexer's, and its finalized head at or past it.
	var canon string
	if err := o.rpc(ctx, "chain_getBlockHash", []any{obs.Height}, &canon); err != nil {
		return nil, err
	}
	if strings.ToLower(strings.TrimPrefix(canon, "0x")) != obs.BlockHash {
		return nil, fmt.Errorf("midnight: the node's block %d is %s, the indexer's is %s", obs.Height, canon, obs.BlockHash)
	}
	var head string
	if err := o.rpc(ctx, "chain_getFinalizedHead", []any{}, &head); err != nil {
		return nil, err
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := o.rpc(ctx, "chain_getHeader", []any{head}, &hdr); err != nil {
		return nil, err
	}
	fin, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return nil, fmt.Errorf("midnight: finalized header number %q", hdr.Number)
	}
	obs.FinalizedHeight = fin
	if fin < obs.Height {
		return obs, ErrNotFinal
	}
	return obs, nil
}

// ContractState reads a contract's serialized state as of the indexer's latest block, with that block (height and
// hash) checked against the node and its finality, so the state is finalized state.
func (o *Observer) ContractState(ctx context.Context, address [32]byte) (state []byte, height uint64, err error) {
	var data struct {
		Block struct {
			Height uint64 `json:"height"`
			Hash   string `json:"hash"`
		} `json:"block"`
		ContractAction *struct {
			State string `json:"state"`
		} `json:"contractAction"`
	}
	q := `query($a: HexEncoded!) { block { height hash } contractAction(address: $a) { state } }`
	if err := o.graphql(ctx, q, map[string]any{"a": hex.EncodeToString(address[:])}, &data); err != nil {
		return nil, 0, err
	}
	if data.ContractAction == nil {
		return nil, 0, fmt.Errorf("midnight: no contract at %x", address)
	}
	var canon, head string
	if err := o.rpc(ctx, "chain_getBlockHash", []any{data.Block.Height}, &canon); err != nil {
		return nil, 0, err
	}
	if strings.ToLower(strings.TrimPrefix(canon, "0x")) != strings.ToLower(strings.TrimPrefix(data.Block.Hash, "0x")) {
		return nil, 0, fmt.Errorf("midnight: the node's block %d differs from the indexer's", data.Block.Height)
	}
	if err := o.rpc(ctx, "chain_getFinalizedHead", []any{}, &head); err != nil {
		return nil, 0, err
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := o.rpc(ctx, "chain_getHeader", []any{head}, &hdr); err != nil {
		return nil, 0, err
	}
	fin, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return nil, 0, err
	}
	if fin < data.Block.Height {
		return nil, 0, ErrNotFinal
	}
	if state, err = hex.DecodeString(data.ContractAction.State); err != nil {
		return nil, 0, errors.New("midnight: malformed contract state")
	}
	return state, data.Block.Height, nil
}

// FinalizedTime is the time in seconds of the agreed finalized head (FinalizedHead): the clock a non-settlement is
// judged by, never ahead of the node's finality.
func (o *Observer) FinalizedTime(ctx context.Context) (height uint64, unixSeconds int64, err error) {
	b, err := o.FinalizedHead(ctx)
	if err != nil {
		return 0, 0, err
	}
	return b.Height, b.TimeMillis / 1000, nil
}

func (o *Observer) graphql(ctx context.Context, query string, vars map[string]any, out any) error {
	if err := refused(o.ep.Indexer); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.ep.Indexer, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	for k, v := range o.ep.IndexerHeaders {
		req.Header.Set(k, v)
	}
	res, err := o.http.Do(req)
	if err != nil {
		return fmt.Errorf("midnight indexer: %w", err)
	}
	defer res.Body.Close()
	noteResponse(o.ep.Indexer, res)
	raw, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("midnight indexer: HTTP %d", res.StatusCode)
	}
	var env struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("midnight indexer: %w", err)
	}
	if len(env.Errors) > 0 {
		return fmt.Errorf("midnight indexer: %s", env.Errors[0].Message)
	}
	return json.Unmarshal(env.Data, out)
}

func (o *Observer) rpc(ctx context.Context, method string, params []any, out any) error {
	if err := refused(o.ep.Node); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.ep.Node, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	res, err := o.http.Do(req)
	if err != nil {
		return fmt.Errorf("midnight node: %w", err)
	}
	defer res.Body.Close()
	noteResponse(o.ep.Node, res)
	raw, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("midnight node %s: HTTP %d", method, res.StatusCode)
	}
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("midnight node %s: %w", method, err)
	}
	if env.Error != nil {
		return fmt.Errorf("midnight node %s: %s", method, env.Error.Message)
	}
	if len(env.Result) == 0 || string(env.Result) == "null" {
		return fmt.Errorf("midnight node %s: no result", method)
	}
	return json.Unmarshal(env.Result, out)
}

// ResultHash is the observation as every validator attests it: SHA-256 over a domain tag and the facts, each
// length-prefixed. Every input is finalized chain data, so every validator observing the same transaction computes
// the same hash. FinalizedHeight is not an input: it is when this validator looked, not what happened.
func (obs *Observation) ResultHash() [32]byte {
	h := sha256.New()
	put := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	u := func(v uint64) []byte {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		return b[:]
	}
	put([]byte("certen:midnight-observation:v1"))
	put([]byte(obs.TxHash))
	put(u(obs.Height))
	put([]byte(obs.BlockHash))
	put(u(uint64(obs.BlockTimeMillis)))
	put([]byte(obs.Status))
	put(u(uint64(len(obs.Calls))))
	for _, c := range obs.Calls {
		put(c.Address[:])
		put([]byte(c.EntryPoint))
		s := sha256.Sum256(c.State)
		put(s[:])
	}
	put(u(uint64(len(obs.Outputs))))
	for _, o := range obs.Outputs {
		put(o.Owner[:])
		put(o.Token[:])
		put(o.Value.Bytes())
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Block is a block the node has finalized, as the indexer and the node agree on it.
type Block struct {
	Height     uint64
	Hash       string // 64 lowercase hex, no prefix
	TimeMillis int64
}

// MaxIndexerLag is how many blocks the indexer may trail the node's finalized head. The indexer reaches a block a
// moment after the node finalizes it, so a read in between finds the node one block ahead; a larger gap is an indexer
// that has stopped following the chain, and is an error rather than a stale clock.
const MaxIndexerLag = 10

// FinalizedHead is the latest block both the node has finalized and the indexer has reached, with its time from the
// indexer, whose hash for that height must be the node's: the node's finalized head, or the indexer's head when it
// trails the node by at most MaxIndexerLag blocks.
func (o *Observer) FinalizedHead(ctx context.Context) (Block, error) {
	var head string
	if err := o.rpc(ctx, "chain_getFinalizedHead", []any{}, &head); err != nil {
		return Block{}, err
	}
	var hdr struct {
		Number string `json:"number"`
	}
	if err := o.rpc(ctx, "chain_getHeader", []any{head}, &hdr); err != nil {
		return Block{}, err
	}
	fin, err := strconv.ParseUint(strings.TrimPrefix(hdr.Number, "0x"), 16, 64)
	if err != nil {
		return Block{}, fmt.Errorf("midnight: finalized header number %q", hdr.Number)
	}
	var data struct {
		Block *struct {
			Height uint64 `json:"height"`
		} `json:"block"`
	}
	if err := o.graphql(ctx, `query { block { height } }`, map[string]any{}, &data); err != nil {
		return Block{}, err
	}
	if data.Block == nil {
		return Block{}, errors.New("midnight: the indexer has no blocks")
	}
	h := fin
	if data.Block.Height < fin {
		if fin-data.Block.Height > MaxIndexerLag {
			return Block{}, fmt.Errorf("midnight: the indexer is at block %d, %d behind the node's finalized head %d",
				data.Block.Height, fin-data.Block.Height, fin)
		}
		h = data.Block.Height
	}
	return o.finalizedBlock(ctx, h, fin)
}

// finalizedBlock reads block h from the indexer, checks the node has the same hash at h, and that h ≤ fin.
func (o *Observer) finalizedBlock(ctx context.Context, h, fin uint64) (Block, error) {
	if h > fin {
		return Block{}, ErrNotFinal
	}
	o.mu.Lock()
	b, ok := o.blocks[h]
	o.mu.Unlock()
	if ok {
		return b, nil
	}
	var data struct {
		Block *struct {
			Height    uint64 `json:"height"`
			Hash      string `json:"hash"`
			Timestamp int64  `json:"timestamp"`
		} `json:"block"`
	}
	if err := o.graphql(ctx, `query($h: Int!) { block(offset: { height: $h }) { height hash timestamp } }`,
		map[string]any{"h": h}, &data); err != nil {
		return Block{}, err
	}
	if data.Block == nil || data.Block.Height != h {
		return Block{}, fmt.Errorf("midnight: the indexer has no block %d yet", h)
	}
	var canon string
	if err := o.rpc(ctx, "chain_getBlockHash", []any{h}, &canon); err != nil {
		return Block{}, err
	}
	hash := strings.ToLower(strings.TrimPrefix(data.Block.Hash, "0x"))
	if strings.ToLower(strings.TrimPrefix(canon, "0x")) != hash {
		return Block{}, fmt.Errorf("midnight: the node's block %d is %s, the indexer's is %s", h, canon, hash)
	}
	b = Block{Height: h, Hash: hash, TimeMillis: data.Block.Timestamp}
	o.mu.Lock()
	if o.blocks == nil || len(o.blocks) >= maxBlocks {
		o.blocks = map[uint64]Block{}
	}
	o.blocks[h] = b
	o.mu.Unlock()
	return b, nil
}

// ContractStateAt is a contract's serialized state as of finalized block h (the state its last action at or before h
// left), with that block. state is nil when the contract did not exist at h. ErrNotFinal: h is not finalized yet.
//
// It reads the indexer's contract(address, offset: {height}), which answers with the state as of that block and names
// the block whose action wrote it (stateAt); that block must be at or before h and be the node's finalized block. (contractAction with a block
// offset is NOT this read: it answers only for an action made in exactly that block, and null at every other height.)
func (o *Observer) ContractStateAt(ctx context.Context, address [32]byte, h uint64) ([]byte, Block, error) {
	head, err := o.FinalizedHead(ctx)
	if err != nil {
		return nil, Block{}, err
	}
	return o.ContractStateAtHead(ctx, address, h, head)
}

// ContractStateAtHead is ContractStateAt against a finalized head the caller already read (FinalizedHead): a reader
// asking for several heights in one pass reads the head once rather than once per height (three node calls each).
func (o *Observer) ContractStateAtHead(ctx context.Context, address [32]byte, h uint64, head Block) ([]byte, Block, error) {
	blk, err := o.finalizedBlock(ctx, h, head.Height)
	if err != nil {
		return nil, Block{}, err
	}
	var data struct {
		Contract *struct {
			State   string `json:"state"`
			StateAt struct {
				Height uint64 `json:"height"`
				Hash   string `json:"hash"`
			} `json:"stateAt"`
		} `json:"contract"`
	}
	q := `query($a: HexEncoded!, $h: Int!) { contract(address: $a, offset: { height: $h }) { state stateAt { height hash } } }`
	if err := o.graphql(ctx, q, map[string]any{"a": hex.EncodeToString(address[:]), "h": h}, &data); err != nil {
		return nil, Block{}, err
	}
	if data.Contract == nil {
		return nil, blk, nil
	}
	// stateAt is the block whose action wrote this state: at or before h, and on the node's finalized chain.
	at := data.Contract.StateAt
	if at.Height > h {
		return nil, Block{}, fmt.Errorf("midnight: asked for the contract's state at block %d, the indexer answered with the state of block %d",
			h, at.Height)
	}
	if at.Height != h {
		written, err := o.finalizedBlock(ctx, at.Height, head.Height)
		if err != nil {
			return nil, Block{}, err
		}
		blkHash := written.Hash
		if strings.ToLower(strings.TrimPrefix(at.Hash, "0x")) != blkHash {
			return nil, Block{}, fmt.Errorf("midnight: the indexer's state for block %d was written at block %d (%s), the node's block %d is %s",
				h, at.Height, at.Hash, at.Height, blkHash)
		}
	} else if strings.ToLower(strings.TrimPrefix(at.Hash, "0x")) != blk.Hash {
		return nil, Block{}, fmt.Errorf("midnight: the indexer's block %d is %s, the node's is %s", h, at.Hash, blk.Hash)
	}
	state, err := hex.DecodeString(data.Contract.State)
	if err != nil {
		return nil, Block{}, errors.New("midnight: malformed contract state")
	}
	return state, blk, nil
}

// BlockCall is one contract call of a transaction in a block.
type BlockCall struct {
	TxHash     string
	Address    [32]byte
	EntryPoint string
	State      []byte
}

// CallsAt lists, in the block's order, the contract calls the transactions of finalized block h made.
func (o *Observer) CallsAt(ctx context.Context, h uint64) ([]BlockCall, Block, error) {
	head, err := o.FinalizedHead(ctx)
	if err != nil {
		return nil, Block{}, err
	}
	return o.CallsAtHead(ctx, h, head)
}

// CallsAtHead is CallsAt against a finalized head the caller already read (FinalizedHead).
func (o *Observer) CallsAtHead(ctx context.Context, h uint64, head Block) ([]BlockCall, Block, error) {
	blk, err := o.finalizedBlock(ctx, h, head.Height)
	if err != nil {
		return nil, Block{}, err
	}
	var data struct {
		Block *struct {
			Hash         string `json:"hash"`
			Transactions []struct {
				Hash            string `json:"hash"`
				ContractActions []struct {
					Address    string `json:"address"`
					State      string `json:"state"`
					EntryPoint string `json:"entryPoint"`
				} `json:"contractActions"`
			} `json:"transactions"`
		} `json:"block"`
	}
	q := `query($h: Int!) { block(offset: { height: $h }) { hash transactions { hash
	  ... on RegularTransaction { contractActions { address state ... on ContractCall { entryPoint } } } } } }`
	if err := o.graphql(ctx, q, map[string]any{"h": h}, &data); err != nil {
		return nil, Block{}, err
	}
	if data.Block == nil || strings.ToLower(strings.TrimPrefix(data.Block.Hash, "0x")) != blk.Hash {
		return nil, Block{}, fmt.Errorf("midnight: the indexer's block %d changed while it was read", h)
	}
	var out []BlockCall
	for _, tx := range data.Block.Transactions {
		for _, a := range tx.ContractActions {
			addr, err := hex.DecodeString(a.Address)
			if err != nil || len(addr) != 32 {
				return nil, Block{}, fmt.Errorf("midnight: malformed contract address %q", a.Address)
			}
			st, err := hex.DecodeString(a.State)
			if err != nil {
				return nil, Block{}, errors.New("midnight: malformed contract state")
			}
			c := BlockCall{TxHash: strings.ToLower(tx.Hash), EntryPoint: a.EntryPoint, State: st}
			copy(c.Address[:], addr)
			out = append(out, c)
		}
	}
	return out, blk, nil
}

// Genesis is the node's block 0 hash (64 lowercase hex): which chain of its network the node serves.
func (o *Observer) Genesis(ctx context.Context) (string, error) {
	var h string
	if err := o.rpc(ctx, "chain_getBlockHash", []any{0}, &h); err != nil {
		return "", err
	}
	return strings.ToLower(strings.TrimPrefix(h, "0x")), nil
}
