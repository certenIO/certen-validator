package intents

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// TxRecord is the executed transaction as the validator's own node holds it.
type TxRecord struct {
	// Transaction is the JSON of the v3 message record's message.transaction ({header, body}).
	Transaction json.RawMessage
	// Status is the record's status ("delivered" when executed).
	Status string
	// Failed is true when the record carries an execution error.
	Failed bool
}

// AccountRecord is the principal's current record and main-chain height, read together.
type AccountRecord struct {
	URL         string
	Type        uint64
	Authorities []derivation.Authority
}

// IndexEntry is one entry of an account's main-index chain: Source is the last main-chain position added in
// block BlockIndex, whose time is BlockTime (unix seconds).
type IndexEntry struct {
	Source     int64
	BlockIndex int64
	BlockTime  int64
}

// Node is what the observer reads from the validator's own Accumulate node. Every method reads; none is given a
// value by the party that asked for a signature.
type Node interface {
	Transaction(ctx context.Context, account string, txHash [32]byte) (*TxRecord, error)
	Account(ctx context.Context, account string) (*AccountRecord, error)
	MainCount(ctx context.Context, account string) (int64, error)
	// MainPosition is the position of txHash on the account's main chain.
	MainPosition(ctx context.Context, account string, txHash [32]byte) (int64, error)
	MainIndexCount(ctx context.Context, account string) (int64, error)
	MainIndexEntry(ctx context.Context, account string, i int64) (IndexEntry, error)
	// MainEntryBodyType is the body type ("writeData", "updateAccountAuth", ...) of the transaction at main-chain
	// position i.
	MainEntryBodyType(ctx context.Context, account string, i int64) (string, error)
	// RoutePartition is the partition the network's routing table sends account to (lower case, "bvn1").
	RoutePartition(ctx context.Context, account string) (string, error)
	// NetworkName is the network name the node reports.
	NetworkName(ctx context.Context) (string, error)
}

// Leg states (INTENT_WIRE section 4).
const (
	StateCertifying = "certifying"
	StateSettling   = "settling"
	StateSettled    = "settled"
	StateExpired    = "expired"
	StateRefused    = "refused"
)

// ReasonExecutedAfterWindow is section 2's late-signature expiry.
const ReasonExecutedAfterWindow = "executed_after_window"

// LegResult is one leg of a certified transaction, for a chain this validator serves.
type LegResult struct {
	Index   int // 0-based leg number in the index (item Index+1 is its payload)
	Leg     derivation.Leg
	Leaf    [32]byte
	Payload []byte
	Chain   v1set.Chain
	State   string // certifying, expired (executed_after_window) or refused
	Reason  string
	// Midnight is set for a certified leg on a Midnight network (Leaf is then the Midnight kernel's leaf).
	Midnight *MidnightLeg
}

// Certified is the outcome of observing one candidate.
type Certified struct {
	TxHash    [32]byte
	Principal string
	AccountID [32]byte
	// T is the time used for D-8 and the late-signature rule (see Observe).
	T uint64
	// Refusal, when set, is the whole transaction's refusal: "kernel_rule:<D-n>: <why>". Legs then lists every leg
	// the index names (when it parses), each refused with this reason.
	Refusal string
	Legs    []LegResult
	// Ignored counts legs for chains this validator does not serve (no_leg_for_chain: not a refusal).
	Ignored int
}

// ErrTransient means the reading could not be completed now (node unreachable, state moved while read); the
// candidate is retried, nothing is recorded.
var ErrTransient = errors.New("kernel intents: transient read failure")

func transient(format string, a ...interface{}) error {
	return fmt.Errorf("%w: %s", ErrTransient, fmt.Sprintf(format, a...))
}

// MaxLaterEntries bounds how many main-chain entries after block N are read to carry the account state back to
// header N+1 (see Observe). Past it the leg is refused under D-7, fail closed.
const MaxLaterEntries = 256

// Observer reads a candidate from the node, fills derivation.Observed, runs derivation.Check, asserts D-3, D-10 and
// D-12 and builds the leaves of the legs this validator serves.
type Observer struct {
	Node Node
	Set  *v1set.Set
	// Midnight reads Midnight kernels; nil: legs on Midnight networks are ignored.
	Midnight MidnightReader
}

// Observe certifies one candidate. A nil error with Refusal set is a final refusal; ErrTransient is not.
//
// How each rule the caller must assert is read (validator-kit README):
//   - D-12: the transaction's position p on the principal's main chain (MainPosition), and the main-index entry of
//     the block that added it: p lies after the previous index entry's source and at or before its own. The block's
//     heights are therefore the chain's heights in the states under headers N and N+1. The record must be executed
//     (status delivered, no error).
//   - D-7: route (b) only. The transaction must be the sole entry its block added to the main chain. The account
//     state under header N+1 is the current state when every main-chain entry after block N is a WriteData (a
//     WriteData changes neither the type nor the authority list; UpdateAccountAuth and every other body are refused
//     here, fail closed, because this validator cannot read historical state). Two writes to one account in one
//     block are refused (route (a) needs the state under header N, which this validator does not read).
//   - D-10: the node's network name equals the set's, and the routing table sends the account to the partition the
//     entry was read on.
//   - D-3: the transaction hash recomputed from the header bytes, the body bytes and the entry hash of the items read
//     equals the hash the node executed. This also proves the decoded header carried no field the decoder dropped
//     (D-2 unknown fields) and that the body bytes are exactly the ones checked under D-1.
//   - D-8 and the late-signature rule use T = the time of block N (its main-index entry). Header N+1's time is not
//     always readable (a block with no entries has no ledger record); block N's time is never later than it, so D-8
//     can only refuse more, never accept more.
func (o *Observer) Observe(ctx context.Context, c Candidate) (*Certified, error) {
	if o.Node == nil || o.Set == nil {
		return nil, errors.New("kernel intents: observer not configured")
	}
	out := &Certified{TxHash: c.TxHash, Principal: c.Principal}
	n := o.Node

	rec, err := n.Transaction(ctx, c.Principal, c.TxHash)
	if err != nil {
		return nil, transient("transaction %x: %v", c.TxHash, err)
	}
	var txn protocol.Transaction
	if err := json.Unmarshal(rec.Transaction, &txn); err != nil {
		return out.refuse(nil, "D-1", "the transaction does not decode: "+err.Error()), nil
	}
	if txn.Header.Principal == nil {
		return out.refuse(nil, "D-1", "no principal"), nil
	}
	wd, isWD := txn.Body.(*protocol.WriteData)
	var items [][]byte
	isDouble := false
	if isWD {
		if dh, ok := wd.Entry.(*protocol.DoubleHashDataEntry); ok {
			isDouble, items = true, dh.Data
		}
	}

	obs := derivation.Observed{
		PrincipalText:          txn.Header.Principal.String(),
		HeaderHasFields5to8:    txn.Header.Expire != nil || txn.Header.HoldUntil != nil || len(txn.Header.Authorities) > 0 || txn.Header.HashLock != nil,
		HeaderHasUnknownFields: false, // proven by the D-3 hash equality below: a dropped field would change the hash
		UserTransaction:        txn.Body != nil && txn.Body.Type().IsUser(),
		EntryIsDoubleHash:      isDouble,
		Items:                  items,
		Executed:               strings.EqualFold(rec.Status, "delivered") && !rec.Failed,
	}
	var principalJSON struct {
		Header struct {
			Principal string `json:"principal"`
		} `json:"header"`
	}
	_ = json.Unmarshal(rec.Transaction, &principalJSON)
	if principalJSON.Header.Principal != obs.PrincipalText {
		return out.refuse(items, "D-9", "the principal as served differs from its encoding"), nil
	}
	if hb, err := txn.Header.MarshalBinary(); err == nil {
		obs.HeaderBytes = hb
	} else {
		return out.refuse(items, "D-1", "the header does not encode"), nil
	}
	if isWD {
		obs.BodyWithoutEntry = []byte{0x01, 0x05}
		if wd.Scratch {
			obs.BodyWithoutEntry = append(obs.BodyWithoutEntry, 0x03, 0x01)
		}
		if wd.WriteToState {
			obs.BodyWithoutEntry = append(obs.BodyWithoutEntry, 0x04, 0x01)
		}
	} else if txn.Body != nil {
		obs.BodyWithoutEntry = []byte{0x01, byte(txn.Body.Type())}
	}

	// The account record and its main chain, read as one snapshot: the count before and after must agree.
	acctURL := obs.PrincipalText
	c1, err := n.MainCount(ctx, acctURL)
	if err != nil {
		return nil, transient("main chain count: %v", err)
	}
	acct, err := n.Account(ctx, acctURL)
	if err != nil {
		return nil, transient("account: %v", err)
	}
	c2, err := n.MainCount(ctx, acctURL)
	if err != nil {
		return nil, transient("main chain count: %v", err)
	}
	if c1 != c2 {
		return nil, transient("the main chain grew while the account was read")
	}
	if !strings.EqualFold(acct.URL, acctURL) {
		return out.refuse(items, "D-9", "the node's record is not the principal's"), nil
	}
	ru, err := url.Parse(acct.URL)
	if err != nil {
		return out.refuse(items, "D-9", "the record URL does not parse"), nil
	}
	obs.RecordAccountID = ru.AccountID32()
	out.AccountID = obs.RecordAccountID

	// D-12.
	p, err := n.MainPosition(ctx, acctURL, c.TxHash)
	if err != nil {
		return nil, transient("main chain position: %v", err)
	}
	cur, prev, err := o.indexAround(ctx, acctURL, p)
	if err != nil {
		return nil, err
	}
	before := int64(0)
	if prev != nil {
		before = prev.Source + 1
	}
	after := cur.Source + 1
	obs.D12Holds = p >= before && p < after && cur.BlockIndex > 0 &&
		(c.PartitionBlock == 0 || c.PartitionBlock == cur.BlockIndex)
	if cur.BlockTime <= 0 {
		return out.refuse(items, "D-8", "the block's time is not stated on the main-index chain"), nil
	}
	obs.HeaderN1Time = uint64(cur.BlockTime)
	out.T = obs.HeaderN1Time

	// D-7, route (b) only.
	obs.SoleEntryInBlock = before == p && after == p+1
	if !obs.SoleEntryInBlock {
		return out.refuse(items, "D-7", "not the only entry its block added to the account's main chain; route (a) needs "+
			"the account state under header N, which this validator does not read (owed: a historical account-state read)"), nil
	}
	if later := c2 - after; later > MaxLaterEntries {
		return out.refuse(items, "D-7", fmt.Sprintf("%d main-chain entries after block N; the state under header N+1 is "+
			"read back over at most %d (owed: a historical account-state read)", later, MaxLaterEntries)), nil
	}
	for i := after; i < c2; i++ {
		bt, err := n.MainEntryBodyType(ctx, acctURL, i)
		if err != nil {
			return nil, transient("main chain entry %d: %v", i, err)
		}
		if bt != "writeData" {
			return out.refuse(items, "D-7", fmt.Sprintf("main-chain entry %d after block N is a %s, so the current state "+
				"is not the state under header N+1 (owed: a historical account-state read)", i, bt)), nil
		}
	}
	obs.After = derivation.AccountState{Exists: true, Type: acct.Type, Authorities: acct.Authorities}

	// D-10.
	name, err := n.NetworkName(ctx)
	if err != nil {
		return nil, transient("network name: %v", err)
	}
	part, err := n.RoutePartition(ctx, acctURL)
	if err != nil {
		return nil, transient("routing: %v", err)
	}
	obs.D10Holds = name == o.Set.AccumulateNetworkName && c.Partition != "" && strings.EqualFold(part, c.Partition)

	res, err := derivation.Check(obs)
	if err != nil {
		rule, why := RuleOf(err)
		return out.refuse(items, rule, why), nil
	}
	// D-3 (and D-1/D-2 as decoded): the hash of what was checked is the hash that executed.
	if res.TxHash != c.TxHash {
		return out.refuse(items, "D-3", "the transaction hash recomputed from the header, body and entry read differs "+
			"from the executed transaction's"), nil
	}

	for i, g := range res.Legs {
		if n, ok := o.Set.ServesMidnight(g.ChainID); ok {
			lr, err := o.midnightLeg(ctx, i, g, items[1+i], n, out.AccountID, c.TxHash)
			if err != nil {
				return nil, err
			}
			if lr == nil {
				out.Ignored++
				continue
			}
			if lr.State == StateCertifying && g.NotAfter <= out.T+o.Set.CertificationMargin {
				lr.State, lr.Reason = StateExpired, ReasonExecutedAfterWindow
			}
			out.Legs = append(out.Legs, *lr)
			continue
		}
		ch, ok := o.Set.Serves(g.ChainID)
		if !ok {
			out.Ignored++
			continue
		}
		lr := LegResult{Index: i, Leg: g, Leaf: res.Leaves[i], Payload: items[1+i], Chain: ch, State: StateCertifying}
		if g.NotAfter <= out.T+o.Set.CertificationMargin {
			lr.State, lr.Reason = StateExpired, ReasonExecutedAfterWindow
		}
		out.Legs = append(out.Legs, lr)
	}
	return out, nil
}

// indexAround finds the main-index entry of the block that added position p, and the entry before it.
func (o *Observer) indexAround(ctx context.Context, acct string, p int64) (*IndexEntry, *IndexEntry, error) {
	count, err := o.Node.MainIndexCount(ctx, acct)
	if err != nil {
		return nil, nil, transient("main-index count: %v", err)
	}
	lo, hi := int64(0), count-1
	found := int64(-1)
	var cur IndexEntry
	for lo <= hi {
		mid := lo + (hi-lo)/2
		e, err := o.Node.MainIndexEntry(ctx, acct, mid)
		if err != nil {
			return nil, nil, transient("main-index entry %d: %v", mid, err)
		}
		if e.Source >= p {
			found, cur = mid, e
			hi = mid - 1
		} else {
			lo = mid + 1
		}
	}
	if found < 0 {
		return nil, nil, transient("position %d is not indexed yet", p)
	}
	if found == 0 {
		return &cur, nil, nil
	}
	prev, err := o.Node.MainIndexEntry(ctx, acct, found-1)
	if err != nil {
		return nil, nil, transient("main-index entry %d: %v", found-1, err)
	}
	return &cur, &prev, nil
}

// refuse records a whole-transaction refusal; every leg the index names (if it parses) is refused with it.
func (out *Certified) refuse(items [][]byte, rule, why string) *Certified {
	out.Refusal = RefusalReason(rule, why)
	if len(items) > 0 {
		if legs, err := derivation.ParseIndex(items[0]); err == nil {
			for i, g := range legs {
				out.Legs = append(out.Legs, LegResult{Index: i, Leg: g, State: StateRefused, Reason: out.Refusal})
			}
		}
	}
	return out
}

// RefusalReason is "kernel_rule:<D-n>: <why>" (INTENT_WIRE section 4).
func RefusalReason(rule, why string) string { return "kernel_rule:" + rule + ": " + why }

// RuleOf reads the rule id and the reason from a derivation error ("derivation: rule failed: D-n: why").
func RuleOf(err error) (rule, why string) {
	s := err.Error()
	if i := strings.Index(s, derivation.ErrRule.Error()+": "); i >= 0 {
		s = s[i+len(derivation.ErrRule.Error())+2:]
	}
	if j := strings.Index(s, ": "); j > 0 && strings.HasPrefix(s, "D-") {
		return s[:j], s[j+2:]
	}
	return "D-?", s
}

// LegFor returns the certified leg for (chain, kernel), if this validator serves it.
func (c *Certified) LegFor(chainID *big.Int, kernel [20]byte) (*LegResult, bool) {
	for i := range c.Legs {
		if c.Legs[i].Leg.ChainID.Cmp(chainID) == 0 && c.Legs[i].Leg.Kernel == kernel {
			return &c.Legs[i], true
		}
	}
	return nil, false
}
