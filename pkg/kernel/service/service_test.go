package service

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"

	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/kernel/relay"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
)

type certifier struct{ c *intents.Certified }

func (f *certifier) Observe(context.Context, intents.Candidate) (*intents.Certified, error) {
	return f.c, nil
}

type memStore struct {
	mu        sync.Mutex
	states    []string
	attempts  []string
	summaries []string
	stored    map[int]outcome.LegRecord // latest per leg index; a terminal row is never changed (as the SQL)
}

func (m *memStore) SaveLeg(_ context.Context, l outcome.LegRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stored == nil {
		m.stored = map[int]outcome.LegRecord{}
	}
	if old, ok := m.stored[l.Index]; ok && !outcome.IsOpen(old.State) {
		return nil
	}
	m.states = append(m.states, l.State)
	m.stored[l.Index] = l
	return nil
}
func (m *memStore) LegsOf(context.Context, [32]byte) ([]outcome.LegRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []outcome.LegRecord
	for _, l := range m.stored {
		out = append(out, l)
	}
	return out, nil
}
func (m *memStore) RecordAttempt(_ context.Context, a outcome.Attempt) error {
	m.mu.Lock()
	m.attempts = append(m.attempts, a.Outcome)
	m.mu.Unlock()
	return nil
}
func (m *memStore) WriteSummary(_ context.Context, _ [32]byte, legs []outcome.LegRecord) (outcome.Summary, error) {
	s := outcome.Summarize(legs)
	m.mu.Lock()
	m.summaries = append(m.summaries, s.Status)
	m.mu.Unlock()
	return s, nil
}
func (m *memStore) OpenLegs(context.Context, int) ([]outcome.LegRecord, error) { return nil, nil }

type chain struct {
	estimateErr error
	sent        int
	data        []byte
	mined       bool
	status      uint64
	logLeaf     *[32]byte
	epoch       [32]byte
}

func (c *chain) EstimateGas(context.Context, [20]byte, []byte) (uint64, error) {
	return 300_000, c.estimateErr
}
func (c *chain) BlockGasLimit(context.Context) (uint64, error) { return 30_000_000, nil }
func (c *chain) Send(_ context.Context, _ [20]byte, data []byte, _ uint64) ([32]byte, error) {
	c.sent++
	c.data = data
	return [32]byte{0xe1}, nil
}
func (c *chain) Receipt(context.Context, [32]byte) (bool, uint64, error) {
	return c.mined, c.status, nil
}
func (c *chain) Finalized(context.Context) (uint64, uint64, error) { return 100, 1500, nil }
func (c *chain) IsUsed(context.Context, [20]byte, uint8, [32]byte, uint64) (bool, error) {
	return c.logLeaf != nil, nil
}
func (c *chain) Epoch(context.Context, [20]byte, uint64) ([32]byte, error) { return c.epoch, nil }
func (c *chain) SettledLogs(context.Context, [20]byte, uint8, [32]byte, uint64) ([]outcome.SettledLog, error) {
	if c.logLeaf == nil {
		return nil, nil
	}
	return []outcome.SettledLog{{EVMTx: [32]byte{0xe1}, Block: 99, Leaf: *c.logLeaf}}, nil
}

type call struct {
	Target      common.Address
	Value       *big.Int
	Data        []byte
	MinGas      *big.Int
	CheckReturn bool
}

func fixture(t *testing.T) (*v1set.Set, []*attest.Signer, *intents.Certified, intents.Entry) {
	t.Helper()
	set, keys := v1settest.Set([]uint64{1, 1, 1, 1})
	var signers []*attest.Signer
	for i, k := range keys {
		s, err := attest.NewSigner(set, k, set.Validators[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
	}
	payload, err := abi.Arguments{relay.KernelABI.Methods["execute"].Inputs[1]}.Pack([]call{
		{Target: common.Address{1}, Value: big.NewInt(0), MinGas: big.NewInt(50_000), CheckReturn: true}})
	if err != nil {
		t.Fatal(err)
	}
	ch := set.Chains[v1settest.ChainID]
	var kernel [20]byte
	kb, _ := hex.DecodeString(strings.TrimPrefix(v1settest.Kernel, "0x"))
	copy(kernel[:], kb)
	tx := [32]byte{0x77}
	leg := derivation.Leg{ChainID: ch.ChainID, Kernel: kernel, Kind: derivation.KindExecute, PayloadHash: derivation.Keccak(payload),
		Epoch: [32]byte{5}, NotBefore: 1000, NotAfter: 2000}
	id, _ := derivation.PrincipalAccountID(v1settest.Principal)
	cert := &intents.Certified{TxHash: tx, Principal: v1settest.Principal, Legs: []intents.LegResult{{
		Index: 0, Leg: leg, Leaf: derivation.Leaf(leg, id, tx), Payload: payload, Chain: ch, State: intents.StateCertifying}}}
	e := intents.Entry{Partition: "acc://bvn-BVN1.acme", PartitionBlock: 5, Data: map[string]interface{}{
		"name": "main", "type": "transaction", "entry": hex.EncodeToString(tx[:]),
		"value": map[string]interface{}{"message": map[string]interface{}{"type": "transaction", "transaction": map[string]interface{}{
			"header": map[string]interface{}{"principal": v1settest.Principal},
			"body":   map[string]interface{}{"type": "writeData"},
		}}},
	}}
	return set, signers, cert, e
}

func TestPipelineCertifiesAttestsRelaysAndSettles(t *testing.T) {
	set, signers, cert, entry := fixture(t)
	roster := []string{"validator-1", "validator-2", "validator-3", "validator-4"}
	me := relay.Elected(roster, cert.Legs[0].Chain.ChainID, cert.TxHash)
	meIdx := set.IndexOf(me)
	var peers []string
	for i := range signers {
		if i == meIdx {
			continue
		}
		mux := http.NewServeMux()
		mux.Handle(attest.Endpoint, &attest.PeerHandler{Certifier: &certifier{c: cert}, Signer: signers[i]})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		peers = append(peers, srv.URL)
	}
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}}
	svc, err := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[meIdx], Peers: peers, Store: store,
		Chains: map[string]Chain{v1settest.ChainID: ch}, Roster: roster, Me: me, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	svc.OnEntries([]intents.Entry{entry, entry}) // a block searched twice is one candidate
	ctx := context.Background()
	svc.drain(ctx)
	if svc.OpenLegCount() != 1 {
		t.Fatalf("open legs %d", svc.OpenLegCount())
	}
	svc.tick(ctx) // collects, aggregates, relays
	if ch.sent != 1 {
		t.Fatalf("sent %d", ch.sent)
	}
	// What was sent verifies: the evidence in the calldata is VerifierV1-valid for the leaf.
	args, err := relay.KernelABI.Methods["execute"].Inputs.Unpack(ch.data[4:])
	if err != nil {
		t.Fatal(err)
	}
	ev := args[3].([]byte)
	if len(ev) != 160 || !set.Quorum(bitsOf(ev[:32], len(set.Validators))) {
		t.Fatalf("evidence %x", ev[:32])
	}
	svc.tick(ctx) // not mined yet: nothing changes
	ch.mined, ch.status = true, 1
	svc.tick(ctx) // mined: attempt recorded, still settling
	leaf := cert.Legs[0].Leaf
	ch.logLeaf = &leaf
	svc.tick(ctx) // final log: settled
	if svc.OpenLegCount() != 0 {
		t.Fatal("leg still open")
	}
	want := []string{"certifying", "settling", "settled"}
	if strings.Join(store.states, ",") != strings.Join(want, ",") {
		t.Fatalf("states %v", store.states)
	}
	if strings.Join(store.attempts, ",") != "sent,mined" {
		t.Fatalf("attempts %v", store.attempts)
	}
	if last := store.summaries[len(store.summaries)-1]; last != "complete" {
		t.Fatalf("summaries %v", store.summaries)
	}
}

func TestEstimateRevertIsRecordedAndNothingIsSent(t *testing.T) {
	set, signers, cert, entry := fixture(t)
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}, estimateErr: errors.New("execution reverted")}
	svc, _ := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[0], Store: store,
		Chains: map[string]Chain{v1settest.ChainID: ch}, Logger: log.New(io.Discard, "", 0)})
	svc.OnEntries([]intents.Entry{entry})
	ctx := context.Background()
	svc.drain(ctx)
	// Add the other partials directly (no roster: this node relays).
	k := attest.LegKey{TxHash: cert.TxHash, LegIndex: 0}
	for i := 1; i < 4; i++ {
		p, _ := signers[i].SignLeg(cert.TxHash, cert.Legs[0])
		if err := svc.agg.Add(*p); err != nil {
			t.Fatal(err)
		}
	}
	svc.tick(ctx)
	if ch.sent != 0 || strings.Join(store.attempts, ",") != outcome.AttemptEstimateReverted {
		t.Fatalf("sent %d attempts %v", ch.sent, store.attempts)
	}
	if _, ok := svc.work[k]; !ok || svc.work[k].rec.State != outcome.Certifying {
		t.Fatal("the leg must stay certifying after an estimate revert")
	}
	// The epoch moves: the leg expires with the chain-read reason and the summary is expired.
	ch.epoch = [32]byte{6}
	svc.tick(ctx)
	if svc.OpenLegCount() != 0 || store.summaries[len(store.summaries)-1] != "expired" {
		t.Fatalf("summaries %v", store.summaries)
	}
}

func bitsOf(w []byte, n int) []int {
	b := new(big.Int).SetBytes(w)
	var out []int
	for i := 0; i < n; i++ {
		if b.Bit(i) == 1 {
			out = append(out, i)
		}
	}
	return out
}

func TestRelayBackoffDoublesToTenMinutes(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute}
	for i, w := range want {
		if got := relayBackoff(i + 1); got != w {
			t.Fatalf("failure %d: %v, want %v", i+1, got, w)
		}
	}
}

// After a restart, discovery replays a transaction whose leg was already refused (or expired, or settled): the
// stored terminal state stands; the leg is not worked, signed for or relayed, and the summary stays terminal.
func TestALegTerminalInStorageIsNotWorkedAgain(t *testing.T) {
	set, signers, cert, entry := fixture(t)
	store := &memStore{stored: map[int]outcome.LegRecord{0: {TxHash: cert.TxHash, Index: 0, State: outcome.Refused,
		Reason: "kernel_rule:D-8: the block's time is not stated on the main-index chain"}}}
	ch := &chain{epoch: [32]byte{5}}
	svc, _ := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[0], Store: store,
		Chains: map[string]Chain{v1settest.ChainID: ch}, Logger: log.New(io.Discard, "", 0)})
	svc.OnEntries([]intents.Entry{entry})
	ctx := context.Background()
	svc.drain(ctx)
	svc.tick(ctx)
	if svc.OpenLegCount() != 0 || ch.sent != 0 || len(store.attempts) != 0 {
		t.Fatalf("open %d sent %d attempts %v", svc.OpenLegCount(), ch.sent, store.attempts)
	}
	if got := store.summaries[len(store.summaries)-1]; got != "failed" {
		t.Fatalf("summary %q", got)
	}
}
