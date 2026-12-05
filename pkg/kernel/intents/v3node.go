package intents

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/proof"
)

// QueryFunc is one v3 JSON-RPC call to the validator's own node (accumulate.LiteClientAdapter.QueryV3).
type QueryFunc func(ctx context.Context, method string, params interface{}) (map[string]interface{}, error)

// V3Node reads the facts the observer needs over the v3 API of the validator's own node.
type V3Node struct {
	Query QueryFunc

	mu        sync.Mutex
	routing   *protocol.RoutingTable
	netName   string
	readAt    time.Time
	statusTTL time.Duration

	partitionOf func(ctx context.Context, account string) (string, error) // RoutePartition unless a test sets it
}

// NewV3Node wraps a query function.
func NewV3Node(q QueryFunc) *V3Node { return &V3Node{Query: q, statusTTL: 5 * time.Minute} }

func (v *V3Node) Transaction(ctx context.Context, account string, txHash [32]byte) (*TxRecord, error) {
	scope := fmt.Sprintf("acc://%x@%s", txHash[:], strings.TrimPrefix(account, "acc://"))
	r, err := v.Query(ctx, "query", map[string]interface{}{"scope": scope})
	if err != nil {
		return nil, err
	}
	msg, ok := r["message"].(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("message record has no message")
	}
	if t, _ := msg["type"].(string); t != "transaction" {
		return nil, fmt.Errorf("message is a %q, not a transaction", t)
	}
	tx, ok := msg["transaction"]
	if !ok {
		return nil, fmt.Errorf("message has no transaction")
	}
	raw, err := json.Marshal(tx)
	if err != nil {
		return nil, err
	}
	status, _ := r["status"].(string)
	_, failed := r["error"]
	return &TxRecord{Transaction: raw, Status: status, Failed: failed}, nil
}

func (v *V3Node) Account(ctx context.Context, account string) (*AccountRecord, error) {
	r, err := v.Query(ctx, "query", map[string]interface{}{"scope": account})
	if err != nil {
		return nil, err
	}
	a, ok := r["account"]
	if !ok {
		return nil, fmt.Errorf("record has no account")
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	acc, err := protocol.UnmarshalAccountJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("account does not decode: %w", err)
	}
	out := &AccountRecord{URL: acc.GetUrl().String(), Type: uint64(acc.Type())}
	if full, ok := acc.(protocol.FullAccount); ok {
		for _, e := range full.GetAuth().Authorities {
			u := ""
			if e.Url != nil {
				u = e.Url.String()
			}
			out.Authorities = append(out.Authorities, derivation.Authority{URL: u, Disabled: e.Disabled})
		}
	}
	return out, nil
}

func (v *V3Node) chainCount(ctx context.Context, account, chain string) (int64, error) {
	r, err := v.Query(ctx, "query", map[string]interface{}{
		"scope": account, "query": map[string]interface{}{"queryType": "chain", "name": chain},
	})
	if err != nil {
		return 0, err
	}
	if rt, _ := r["recordType"].(string); rt != "chain" {
		return 0, fmt.Errorf("%s %s: the answer is a %q record", account, chain, rt)
	}
	c, ok := r["count"].(float64)
	if !ok || c < 0 {
		return 0, fmt.Errorf("%s %s chain states no count", account, chain)
	}
	return int64(c), nil
}

func (v *V3Node) chainEntry(ctx context.Context, account, chain string, i int64) (map[string]interface{}, error) {
	r, err := v.Query(ctx, "query", map[string]interface{}{
		"scope": account,
		"query": map[string]interface{}{
			"queryType": "chain", "name": chain,
			"range": map[string]interface{}{"start": i, "count": 1, "expand": true},
		},
	})
	if err != nil {
		return nil, err
	}
	recs, _ := r["records"].([]interface{})
	if len(recs) != 1 {
		return nil, fmt.Errorf("%s %s entry %d: %d records", account, chain, i, len(recs))
	}
	m, _ := recs[0].(map[string]interface{})
	if idx, ok := m["index"].(float64); !ok || int64(idx) != i {
		return nil, fmt.Errorf("%s %s: asked for entry %d, got %v", account, chain, i, m["index"])
	}
	return m, nil
}

func (v *V3Node) MainCount(ctx context.Context, account string) (int64, error) {
	return v.chainCount(ctx, account, "main")
}

func (v *V3Node) MainPosition(ctx context.Context, account string, txHash [32]byte) (int64, error) {
	r, err := v.Query(ctx, "query", map[string]interface{}{
		"scope": account,
		"query": map[string]interface{}{"queryType": "chain", "name": "main", "entry": hex.EncodeToString(txHash[:])},
	})
	if err != nil {
		return 0, err
	}
	if rt, _ := r["recordType"].(string); rt != "chainEntry" {
		return 0, fmt.Errorf("the answer is a %q record", rt)
	}
	idx, ok := r["index"].(float64)
	if !ok || idx < 0 {
		return 0, fmt.Errorf("chain entry states no index")
	}
	if e, _ := r["entry"].(string); e != "" && !strings.EqualFold(e, hex.EncodeToString(txHash[:])) {
		return 0, fmt.Errorf("chain entry is %s, not the transaction", e)
	}
	return int64(idx), nil
}

func (v *V3Node) MainIndexCount(ctx context.Context, account string) (int64, error) {
	return v.chainCount(ctx, account, "main-index")
}

func (v *V3Node) MainIndexEntry(ctx context.Context, account string, i int64) (IndexEntry, error) {
	m, err := v.chainEntry(ctx, account, "main-index", i)
	if err != nil {
		return IndexEntry{}, err
	}
	val, _ := m["value"].(map[string]interface{})
	inner, _ := val["value"].(map[string]interface{})
	src, ok1 := inner["source"].(float64)
	blk, ok2 := inner["blockIndex"].(float64)
	if !ok2 {
		return IndexEntry{}, fmt.Errorf("main-index entry %d states no block", i)
	}
	if !ok1 {
		src = 0 // omitempty: source 0 is the first entry
	}
	e := IndexEntry{Source: int64(src), BlockIndex: int64(blk), BlockTime: blockTimeOf(inner)}
	if e.BlockTime > 0 {
		return e, nil
	}
	// An account's index entries do not state the block's time (Accumulate sets BlockTime only on the partition
	// ledger's own index chains). The entry's anchor is the root-chain position the account's anchor was added at,
	// in this same block; the partition ledger's root-index entry for that block states its time.
	anchor, ok := inner["anchor"].(float64)
	if !ok {
		return e, nil // no time and no way to find one: the observer refuses under D-8
	}
	t, err := v.rootBlockTime(ctx, account, int64(anchor), e.BlockIndex)
	if err != nil {
		return IndexEntry{}, fmt.Errorf("main-index entry %d: block time: %w", i, err)
	}
	e.BlockTime = t
	return e, nil
}

func blockTimeOf(inner map[string]interface{}) int64 {
	if s, ok := inner["blockTime"].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// ledgerURL is the system ledger of the partition the account routes to.
func (v *V3Node) ledgerURL(ctx context.Context, account string) (string, error) {
	route := v.partitionOf
	if route == nil {
		route = v.RoutePartition
	}
	p, err := route(ctx, account)
	if err != nil {
		return "", err
	}
	if strings.EqualFold(p, protocol.Directory) {
		return protocol.DnUrl().JoinPath(protocol.Ledger).String(), nil
	}
	return protocol.PartitionUrl(p).JoinPath(protocol.Ledger).String(), nil
}

// rootBlockTime finds the first root-index entry of the account's partition ledger whose source is at or after
// anchor (the block that added that root-chain position), checks that it is the same block, and returns its time.
func (v *V3Node) rootBlockTime(ctx context.Context, account string, anchor, block int64) (int64, error) {
	ledger, err := v.ledgerURL(ctx, account)
	if err != nil {
		return 0, fmt.Errorf("route %s: %w", account, err)
	}
	count, err := v.chainCount(ctx, ledger, "root-index")
	if err != nil {
		return 0, err
	}
	lo, hi, found := int64(0), count-1, int64(-1)
	var hit map[string]interface{}
	for lo <= hi {
		mid := lo + (hi-lo)/2
		m, err := v.chainEntry(ctx, ledger, "root-index", mid)
		if err != nil {
			return 0, err
		}
		val, _ := m["value"].(map[string]interface{})
		inner, _ := val["value"].(map[string]interface{})
		src, _ := inner["source"].(float64) // omitempty: 0 for the first entry
		if int64(src) >= anchor {
			found, hit, hi = mid, inner, mid-1
		} else {
			lo = mid + 1
		}
	}
	if found < 0 {
		return 0, fmt.Errorf("%s root-index does not reach root position %d yet", ledger, anchor)
	}
	if b, _ := hit["blockIndex"].(float64); int64(b) != block {
		return 0, fmt.Errorf("%s root-index entry %d is block %v, the account's entry says block %d", ledger, found, hit["blockIndex"], block)
	}
	t := blockTimeOf(hit)
	if t <= 0 {
		return 0, fmt.Errorf("%s root-index entry %d states no time", ledger, found)
	}
	return t, nil
}

func (v *V3Node) MainEntryBodyType(ctx context.Context, account string, i int64) (string, error) {
	m, err := v.chainEntry(ctx, account, "main", i)
	if err != nil {
		return "", err
	}
	val, _ := m["value"].(map[string]interface{})
	msg, _ := val["message"].(map[string]interface{})
	tx, _ := msg["transaction"].(map[string]interface{})
	body, _ := tx["body"].(map[string]interface{})
	t, _ := body["type"].(string)
	if t == "" {
		return "", fmt.Errorf("main chain entry %d states no body type", i)
	}
	return t, nil
}

func (v *V3Node) status(ctx context.Context) (*protocol.RoutingTable, string, error) {
	v.mu.Lock()
	if v.routing != nil && time.Since(v.readAt) < v.statusTTL {
		r, n := v.routing, v.netName
		v.mu.Unlock()
		return r, n, nil
	}
	v.mu.Unlock()
	r, err := v.Query(ctx, "network-status", map[string]interface{}{})
	if err != nil {
		return nil, "", err
	}
	raw, err := json.Marshal(r["routing"])
	if err != nil {
		return nil, "", err
	}
	table := new(protocol.RoutingTable)
	if err := json.Unmarshal(raw, table); err != nil {
		return nil, "", fmt.Errorf("routing table: %w", err)
	}
	name := ""
	if nw, ok := r["network"].(map[string]interface{}); ok {
		name, _ = nw["networkName"].(string)
	}
	v.mu.Lock()
	v.routing, v.netName, v.readAt = table, name, time.Now()
	v.mu.Unlock()
	return table, name, nil
}

func (v *V3Node) RoutePartition(ctx context.Context, account string) (string, error) {
	t, _, err := v.status(ctx)
	if err != nil {
		return "", err
	}
	p, err := proof.RoutePartition(t, account)
	if err != nil {
		return "", err
	}
	return strings.ToLower(p), nil
}

func (v *V3Node) NetworkName(ctx context.Context) (string, error) {
	_, n, err := v.status(ctx)
	return n, err
}
