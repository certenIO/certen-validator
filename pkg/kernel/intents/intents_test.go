package intents

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
)

// ---------------------------------------------------------------- discovery

func entry(principal, memo, bodyType, chain string, hash [32]byte) Entry {
	return Entry{
		Partition:      "acc://bvn-BVN1.acme",
		PartitionBlock: 101,
		Data: map[string]interface{}{
			"recordType": "chainEntry", "account": principal, "name": chain, "type": "transaction",
			"entry": hex.EncodeToString(hash[:]),
			"value": map[string]interface{}{
				"id": fmt.Sprintf("acc://%x@%s", hash[:], strings.TrimPrefix(principal, "acc://")),
				"message": map[string]interface{}{
					"type": "transaction",
					"transaction": map[string]interface{}{
						"header": map[string]interface{}{"principal": principal, "memo": memo},
						"body":   map[string]interface{}{"type": bodyType},
					},
				},
			},
		},
	}
}

func TestDiscoveryPicksMemoAndKnownAccountWritesAndIgnoresOthers(t *testing.T) {
	r := NewRecognizer([]string{v1settest.Principal, v1settest.Control})
	h := [32]byte{1}

	// An un-memo'd write on a known kernel account.
	c, ok := r.Recognize(entry(v1settest.Principal, "", "writeData", "main", h))
	if !ok || !c.ViaKnownAccount || c.ViaMemo || c.TxHash != h || c.Partition != "bvn1" || c.PartitionBlock != 101 {
		t.Fatalf("known-account write: %+v %v", c, ok)
	}
	// A memo'd write on an account the validator does not know.
	c, ok = r.Recognize(entry("acc://someone.acme/data", Memo, "writeData", "main", h))
	if !ok || !c.ViaMemo || c.ViaKnownAccount {
		t.Fatalf("memo'd write: %+v %v", c, ok)
	}
	// A memo'd write on a known account is both.
	c, ok = r.Recognize(entry(v1settest.Control, Memo, "writeData", "main", h))
	if !ok || !c.ViaMemo || !c.ViaKnownAccount {
		t.Fatalf("memo'd write on known account: %+v %v", c, ok)
	}

	ignored := map[string]Entry{
		"unknown account, no memo":       entry("acc://someone.acme/data", "", "writeData", "main", h),
		"legacy CERTEN_INTENT memo":      entry("acc://someone.acme/data", "CERTEN_INTENT", "writeData", "main", h),
		"known account, not a writeData": entry(v1settest.Principal, "", "updateAccountAuth", "main", h),
		"known account, signature chain": entry(v1settest.Principal, Memo, "writeData", "signature", h),
		"memo with different case":       entry("acc://someone.acme/data", strings.ToLower(Memo), "writeData", "main", h),
	}
	for name, e := range ignored {
		if c, ok := r.Recognize(e); ok {
			t.Errorf("%s: picked %+v", name, c)
		}
	}
	sig := entry(v1settest.Principal, Memo, "writeData", "main", h)
	sig.Data["value"].(map[string]interface{})["message"].(map[string]interface{})["type"] = "signature"
	if _, ok := r.Recognize(sig); ok {
		t.Error("a signature message was picked")
	}
	// The record's entry and the message id must agree.
	bad := entry(v1settest.Principal, Memo, "writeData", "main", h)
	bad.Data["entry"] = hex.EncodeToString(make([]byte, 32))
	if _, ok := r.Recognize(bad); ok {
		t.Error("entry/id mismatch was picked")
	}
}

// A write sent with no memo to an account the validator does not know (the gateway's governance write_data sets no
// memo) is found by its first entry item, the index magic; an item that only resembles it is not.
func TestDiscoveryPicksAnUnmemodWriteByItsIndexMagic(t *testing.T) {
	r := NewRecognizer(nil)
	h := [32]byte{2}
	withItems := func(items ...interface{}) Entry {
		e := entry("acc://someone.acme/data", "", "writeData", "main", h)
		tx := e.Data["value"].(map[string]interface{})["message"].(map[string]interface{})["transaction"].(map[string]interface{})
		tx["body"].(map[string]interface{})["entry"] = map[string]interface{}{"type": "doubleHash", "data": items}
		return e
	}
	index := derivation.EncodeIndex([]derivation.Leg{{ChainID: big.NewInt(11155111), Kernel: [20]byte{0xaa}, Kind: 1,
		Epoch: [32]byte{}, NotBefore: 1, NotAfter: 2}})
	c, ok := r.Recognize(withItems(hex.EncodeToString(index), "00"))
	if !ok || !c.ViaIndex || c.ViaMemo || c.ViaKnownAccount {
		t.Fatalf("index-magic write: %+v %v", c, ok)
	}
	c, ok = r.Recognize(withItems(strings.ToUpper(hex.EncodeToString(index))))
	if !ok || !c.ViaIndex {
		t.Fatalf("upper-case hex: %+v %v", c, ok)
	}
	almost := append([]byte("CERTEN-KERNEL-INDEX"), 1)
	for name, e := range map[string]Entry{
		"no entry":           entry("acc://someone.acme/data", "", "writeData", "main", h),
		"empty items":        withItems(),
		"magic in item 1":    withItems("00", hex.EncodeToString(index)),
		"magic, no zero pad": withItems(hex.EncodeToString(almost)),
		"too short":          withItems(hex.EncodeToString([]byte("CERTEN-KERNEL-INDEX"))),
		"not a string":       withItems(42),
	} {
		if c, ok := r.Recognize(e); ok {
			t.Errorf("%s: picked %+v", name, c)
		}
	}
}

func TestDedup(t *testing.T) {
	d := NewDedup()
	if !d.First([32]byte{1}) || d.First([32]byte{1}) {
		t.Fatal("dedup")
	}
	d.Forget([32]byte{1})
	if !d.First([32]byte{1}) {
		t.Fatal("forget")
	}
}

// ---------------------------------------------------------------- observation

const blockTime = int64(1_780_000_000)

type fakeNode struct {
	txJSON     []byte
	status     string
	failed     bool
	account    AccountRecord
	mainCount  int64
	pos        int64
	index      []IndexEntry
	bodyTypes  map[int64]string
	partition  string
	netName    string
	growOnRead bool
	reads      int
}

func (f *fakeNode) Transaction(context.Context, string, [32]byte) (*TxRecord, error) {
	return &TxRecord{Transaction: f.txJSON, Status: f.status, Failed: f.failed}, nil
}
func (f *fakeNode) Account(context.Context, string) (*AccountRecord, error) {
	a := f.account
	return &a, nil
}
func (f *fakeNode) MainCount(context.Context, string) (int64, error) {
	f.reads++
	if f.growOnRead {
		return f.mainCount + int64(f.reads), nil
	}
	return f.mainCount, nil
}
func (f *fakeNode) MainPosition(context.Context, string, [32]byte) (int64, error) { return f.pos, nil }
func (f *fakeNode) MainIndexCount(context.Context, string) (int64, error) {
	return int64(len(f.index)), nil
}
func (f *fakeNode) MainIndexEntry(_ context.Context, _ string, i int64) (IndexEntry, error) {
	if i < 0 || i >= int64(len(f.index)) {
		return IndexEntry{}, errors.New("out of range")
	}
	return f.index[i], nil
}
func (f *fakeNode) MainEntryBodyType(_ context.Context, _ string, i int64) (string, error) {
	if t, ok := f.bodyTypes[i]; ok {
		return t, nil
	}
	return "writeData", nil
}
func (f *fakeNode) RoutePartition(context.Context, string) (string, error) { return f.partition, nil }
func (f *fakeNode) NetworkName(context.Context) (string, error)            { return f.netName, nil }

type fixture struct {
	txn     *protocol.Transaction
	legs    []derivation.Leg
	payload [][]byte
	node    *fakeNode
	cand    Candidate
	set     *v1set.Set
}

func kernelAddr() (a [20]byte) {
	b, _ := hex.DecodeString(strings.TrimPrefix(v1settest.Kernel, "0x"))
	copy(a[:], b)
	return
}

func newFixture(t *testing.T, mut func(fx *fixture)) *fixture {
	t.Helper()
	set, _ := v1settest.Set([]uint64{1, 1, 1})
	fx := &fixture{set: set}
	fx.payload = [][]byte{[]byte("payload-0")}
	chain, _ := new(big.Int).SetString(v1settest.ChainID, 10)
	fx.legs = []derivation.Leg{{
		ChainID: chain, Kernel: kernelAddr(), Kind: derivation.KindExecute,
		PayloadHash: derivation.Keccak(fx.payload[0]), Epoch: [32]byte{9},
		NotBefore: uint64(blockTime - 60), NotAfter: uint64(blockTime + 24*3600),
	}}
	fx.txn = new(protocol.Transaction)
	fx.txn.Header.Principal = url.MustParse(v1settest.Principal)
	fx.txn.Header.Initiator = [32]byte{3}
	fx.txn.Header.Memo = Memo
	fx.node = &fakeNode{
		status:    "delivered",
		account:   AccountRecord{URL: v1settest.Principal, Type: derivation.AccountTypeDataAccount, Authorities: []derivation.Authority{{URL: "acc://kernel-test.acme/book"}}},
		mainCount: 5, pos: 4,
		index:     []IndexEntry{{Source: 1, BlockIndex: 90, BlockTime: blockTime - 100}, {Source: 3, BlockIndex: 100, BlockTime: blockTime - 10}, {Source: 4, BlockIndex: 101, BlockTime: blockTime}},
		partition: "bvn1", netName: v1settest.NetName,
	}
	fx.cand = Candidate{Principal: v1settest.Principal, Partition: "bvn1", PartitionBlock: 101, ViaMemo: true}
	if mut != nil {
		mut(fx)
	}
	fx.seal(t)
	return fx
}

// seal builds the body from legs and payloads (unless the test set one) and the transaction hash with
// Accumulate's own code.
func (fx *fixture) seal(t *testing.T) {
	t.Helper()
	if fx.txn.Body == nil {
		items := append([][]byte{derivation.EncodeIndex(fx.legs)}, fx.payload...)
		fx.txn.Body = &protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: items}}
	}
	raw, err := json.Marshal(fx.txn)
	if err != nil {
		t.Fatal(err)
	}
	fx.node.txJSON = raw
	if fx.cand.TxHash == ([32]byte{}) {
		copy(fx.cand.TxHash[:], fx.txn.GetHash())
	}
}

func (fx *fixture) observe(t *testing.T) *Certified {
	t.Helper()
	o := &Observer{Node: fx.node, Set: fx.set}
	c, err := o.Observe(context.Background(), fx.cand)
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	return c
}

func TestObserveCertifiesAWellFormedIntent(t *testing.T) {
	fx := newFixture(t, nil)
	c := fx.observe(t)
	if c.Refusal != "" {
		t.Fatalf("refused: %s", c.Refusal)
	}
	if len(c.Legs) != 1 || c.Legs[0].State != StateCertifying {
		t.Fatalf("legs: %+v", c.Legs)
	}
	id, _ := derivation.PrincipalAccountID(v1settest.Principal)
	want := derivation.Leaf(fx.legs[0], id, fx.cand.TxHash)
	if c.Legs[0].Leaf != want || c.AccountID != id || c.T != uint64(blockTime) {
		t.Fatal("leaf, account id or T")
	}
	// The derivation's own transaction hash agrees with Accumulate's (the D-3 assertion passed).
	if string(c.Legs[0].Payload) != "payload-0" {
		t.Fatal("payload")
	}
	if l, ok := c.LegFor(fx.legs[0].ChainID, fx.legs[0].Kernel); !ok || l.Leaf != want {
		t.Fatal("LegFor")
	}
}

func TestObserveWriteToStateAndUnservedChains(t *testing.T) {
	fx := newFixture(t, func(fx *fixture) {
		other := fx.legs[0]
		other.ChainID = big.NewInt(84532)
		fx.payload = append(fx.payload, []byte("payload-1"))
		other.PayloadHash = derivation.Keccak(fx.payload[1])
		fx.legs = append(fx.legs, other)
		items := append([][]byte{derivation.EncodeIndex(fx.legs)}, fx.payload...)
		fx.txn.Body = &protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: items}, WriteToState: true}
	})
	c := fx.observe(t)
	if c.Refusal != "" || len(c.Legs) != 1 || c.Ignored != 1 {
		t.Fatalf("refusal %q legs %d ignored %d", c.Refusal, len(c.Legs), c.Ignored)
	}
}

func TestLateSignatureRuleExpiresTheLeg(t *testing.T) {
	fx := newFixture(t, func(fx *fixture) { fx.legs[0].NotAfter = uint64(blockTime + 120) })
	c := fx.observe(t)
	if c.Refusal != "" || c.Legs[0].State != StateExpired || c.Legs[0].Reason != ReasonExecutedAfterWindow {
		t.Fatalf("%+v", c.Legs)
	}
	fx = newFixture(t, func(fx *fixture) { fx.legs[0].NotAfter = uint64(blockTime + 121) })
	if c := fx.observe(t); c.Legs[0].State != StateCertifying {
		t.Fatalf("one second past the margin expired: %+v", c.Legs)
	}
}

func TestEveryRefusalMapsToItsRule(t *testing.T) {
	cases := []struct {
		rule string
		mut  func(fx *fixture)
	}{
		{"D-12", func(fx *fixture) { fx.node.status = "pending" }},
		{"D-12", func(fx *fixture) { fx.node.failed = true }},
		{"D-12", func(fx *fixture) { fx.cand.PartitionBlock = 99 }},
		{"D-10", func(fx *fixture) { fx.node.netName = "MainNet" }},
		{"D-10", func(fx *fixture) { fx.node.partition = "bvn2" }},
		{"D-10", func(fx *fixture) { fx.cand.Partition = "" }},
		{"D-1", func(fx *fixture) {
			items := append([][]byte{derivation.EncodeIndex(fx.legs)}, fx.payload...)
			fx.txn.Body = &protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: items}, Scratch: true}
		}},
		{"D-1", func(fx *fixture) {
			fx.txn.Body = &protocol.WriteData{Entry: &protocol.AccumulateDataEntry{Data: [][]byte{derivation.EncodeIndex(fx.legs), fx.payload[0]}}}
		}},
		{"D-1", func(fx *fixture) {
			fx.txn.Body = &protocol.UpdateAccountAuth{Operations: []protocol.AccountAuthOperation{&protocol.EnableAccountAuthOperation{Authority: url.MustParse("acc://kernel-test.acme/book")}}}
		}},
		{"D-2", func(fx *fixture) { fx.txn.Header.Expire = &protocol.ExpireOptions{} }},
		{"D-2", func(fx *fixture) { fx.txn.Header.Authorities = []*url.URL{url.MustParse("acc://x.acme/book")} }},
		{"D-2", func(fx *fixture) { fx.txn.Header.HoldUntil = &protocol.HoldUntilOptions{MinorBlock: 5} }},
		{"D-9", func(fx *fixture) { fx.node.account.URL = "acc://other.acme/intents" }},
		{"D-7", func(fx *fixture) { fx.node.account.Authorities = nil }},
		{"D-7", func(fx *fixture) { fx.node.account.Authorities[0].Disabled = true }},
		{"D-7", func(fx *fixture) { fx.node.account.Type = uint64(protocol.AccountTypeTokenAccount) }},
		{"D-7", func(fx *fixture) { // two entries in block N
			fx.node.index = []IndexEntry{{Source: 2, BlockIndex: 100, BlockTime: blockTime - 10}, {Source: 4, BlockIndex: 101, BlockTime: blockTime}}
		}},
		{"D-7", func(fx *fixture) { // a later authority change: the current state is not the state under N+1
			fx.node.mainCount = 7
			fx.node.bodyTypes = map[int64]string{6: "updateAccountAuth"}
		}},
		{"D-4", func(fx *fixture) {
			fx.txn.Body = &protocol.WriteData{Entry: &protocol.DoubleHashDataEntry{Data: [][]byte{[]byte("not an index"), fx.payload[0]}}}
		}},
		{"D-4", func(fx *fixture) { // D-5 duplicate pair voids the index
			fx.legs = append(fx.legs, fx.legs[0])
			fx.payload = append(fx.payload, fx.payload[0])
		}},
		{"D-4", func(fx *fixture) { // D-6 control in company
			fx.legs[0].Kind = derivation.KindControl
			l2 := fx.legs[0]
			l2.Kind = derivation.KindExecute
			l2.ChainID = big.NewInt(84532)
			fx.legs = append(fx.legs, l2)
			fx.payload = append(fx.payload, fx.payload[0])
		}},
		{"D-11", func(fx *fixture) { fx.payload[0] = []byte("other payload") }},
		{"D-11", func(fx *fixture) { fx.payload = append(fx.payload, []byte("extra")) }},
		{"D-8", func(fx *fixture) {
			fx.legs[0].NotBefore = uint64(blockTime + 8*24*3600)
			fx.legs[0].NotAfter = uint64(blockTime + 8*24*3600 + 1)
		}},
		{"D-3", func(fx *fixture) { fx.cand.TxHash = [32]byte{0xee} }},
	}
	for i, c := range cases {
		t.Run(fmt.Sprintf("%d-%s", i, c.rule), func(t *testing.T) {
			fx := newFixture(t, c.mut)
			got := fx.observe(t)
			want := "kernel_rule:" + c.rule + ": "
			if !strings.HasPrefix(got.Refusal, want) {
				t.Fatalf("refusal %q, want prefix %q", got.Refusal, want)
			}
			for _, l := range got.Legs {
				if l.State != StateRefused || l.Reason != got.Refusal {
					t.Fatalf("leg %d not refused with the transaction's reason: %+v", l.Index, l)
				}
			}
		})
	}
}

func TestPrincipalSpellingIsD9(t *testing.T) {
	fx := newFixture(t, func(fx *fixture) {
		fx.txn.Header.Principal = url.MustParse("acc://Kernel-Test.acme/intents")
		fx.node.account.URL = "acc://Kernel-Test.acme/intents"
	})
	if got := fx.observe(t); !strings.HasPrefix(got.Refusal, "kernel_rule:D-9: ") {
		t.Fatalf("%q", got.Refusal)
	}
}

func TestTransientReadsAreNotRefusals(t *testing.T) {
	fx := newFixture(t, func(fx *fixture) { fx.node.growOnRead = true })
	_, err := (&Observer{Node: fx.node, Set: fx.set}).Observe(context.Background(), fx.cand)
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("moving chain: %v", err)
	}
	fx = newFixture(t, func(fx *fixture) { fx.node.index = fx.node.index[:1] })
	_, err = (&Observer{Node: fx.node, Set: fx.set}).Observe(context.Background(), fx.cand)
	if !errors.Is(err, ErrTransient) {
		t.Fatalf("not yet indexed: %v", err)
	}
}

func TestRuleOf(t *testing.T) {
	_, err := derivation.Check(derivation.Observed{})
	r, why := RuleOf(err)
	if r != "D-12" || why == "" {
		t.Fatalf("%s %s", r, why)
	}
	if RefusalReason("D-4", "x") != "kernel_rule:D-4: x" {
		t.Fatal("format")
	}
}

func TestV3NodeIndexEntryParsesBlockTime(t *testing.T) {
	ts := time.Unix(blockTime, 0).UTC().Format(time.RFC3339)
	n := NewV3Node(func(_ context.Context, _ string, params interface{}) (map[string]interface{}, error) {
		return map[string]interface{}{"records": []interface{}{map[string]interface{}{
			"index": float64(2),
			"value": map[string]interface{}{"value": map[string]interface{}{"source": float64(7), "blockIndex": float64(55), "blockTime": ts}},
		}}}, nil
	})
	e, err := n.MainIndexEntry(context.Background(), v1settest.Principal, 2)
	if err != nil || e.Source != 7 || e.BlockIndex != 55 || e.BlockTime != blockTime {
		t.Fatalf("%+v %v", e, err)
	}
}

// kermitLikeNode answers as Kermit does: the account's main-index entries state source, anchor and blockIndex but no
// blockTime; the partition ledger's root-index entries state blockTime.
func kermitLikeNode(t *testing.T, rootBlock int64) *V3Node {
	ts := time.Unix(blockTime, 0).UTC().Format(time.RFC3339)
	root := []map[string]interface{}{
		{"blockIndex": float64(50), "blockTime": "2026-01-01T00:00:00Z"},
		{"source": float64(10), "blockIndex": float64(54), "blockTime": "2026-01-01T00:01:00Z"},
		{"source": float64(20), "blockIndex": float64(rootBlock), "blockTime": ts},
		{"source": float64(30), "blockIndex": float64(56), "blockTime": "2026-01-01T00:03:00Z"},
	}
	n := NewV3Node(func(_ context.Context, _ string, params interface{}) (map[string]interface{}, error) {
		p := params.(map[string]interface{})
		q := p["query"].(map[string]interface{})
		scope := p["scope"].(string)
		switch {
		case scope == v1settest.Principal && q["name"] == "main-index":
			return map[string]interface{}{"records": []interface{}{map[string]interface{}{
				"index": float64(2),
				"value": map[string]interface{}{"value": map[string]interface{}{"source": float64(7), "anchor": float64(17), "blockIndex": float64(55)}},
			}}}, nil
		case strings.EqualFold(scope, "acc://bvn-BVN1.acme/ledger") && q["name"] == "root-index":
			r, ok := q["range"].(map[string]interface{})
			if !ok {
				return map[string]interface{}{"recordType": "chain", "count": float64(len(root))}, nil
			}
			i := r["start"].(int64)
			return map[string]interface{}{"records": []interface{}{map[string]interface{}{
				"index": float64(i), "value": map[string]interface{}{"value": root[i]},
			}}}, nil
		}
		t.Fatalf("unexpected query %s %v", scope, q)
		return nil, nil
	})
	n.partitionOf = func(context.Context, string) (string, error) { return "bvn1", nil }
	return n
}

func TestV3NodeIndexEntryTakesBlockTimeFromTheLedgerRootIndex(t *testing.T) {
	e, err := kermitLikeNode(t, 55).MainIndexEntry(context.Background(), v1settest.Principal, 2)
	if err != nil || e.Source != 7 || e.BlockIndex != 55 || e.BlockTime != blockTime {
		t.Fatalf("%+v %v", e, err)
	}
}

func TestV3NodeIndexEntryRefusesARootIndexEntryOfAnotherBlock(t *testing.T) {
	if e, err := kermitLikeNode(t, 54).MainIndexEntry(context.Background(), v1settest.Principal, 2); err == nil {
		t.Fatalf("mismatched block accepted: %+v", e)
	}
}
