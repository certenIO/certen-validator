package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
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
	inFlight  *[32]byte                 // what InFlight answers
	// candidates: recognized intents and whether certified (as kernel_intent_candidates); failCandidates refuses writes.
	candidates     map[[32]byte]*memCandidate
	failCandidates bool
}

type memCandidate struct {
	principal string
	certified bool
}

func (m *memStore) SaveCandidate(_ context.Context, tx [32]byte, principal string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failCandidates {
		return errors.New("database unavailable")
	}
	if m.candidates == nil {
		m.candidates = map[[32]byte]*memCandidate{}
	}
	if _, ok := m.candidates[tx]; !ok {
		m.candidates[tx] = &memCandidate{principal: principal}
	}
	return nil
}
func (m *memStore) CandidateCertified(_ context.Context, tx [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.candidates[tx]; ok {
		c.certified = true
	}
	return nil
}
func (m *memStore) WaitingCandidates(context.Context, int) ([]outcome.Candidate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []outcome.Candidate
	for tx, c := range m.candidates {
		if !c.certified {
			out = append(out, outcome.Candidate{TxHash: tx, Principal: c.principal})
		}
	}
	return out, nil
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
func (m *memStore) InFlight(context.Context, [32]byte, int, string) ([32]byte, bool, error) {
	if m.inFlight == nil {
		return [32]byte{}, false, nil
	}
	return *m.inFlight, true, nil
}

type chain struct {
	estimateErr error
	sent        int
	data        []byte
	mined       bool
	status      uint64
	logLeaf     *[32]byte
	used        bool // used by a transaction whose log is not final yet
	epoch       [32]byte
	finErr      error
	finCalls    int
	fixedFin    bool
	usedReads   int
	noCode      bool // the kernel address holds no contract
	receipts    int
}

func (c *chain) HasCode(context.Context, [20]byte) (bool, error) { return !c.noCode, nil }

func (c *chain) EstimateGas(context.Context, [20]byte, []byte) (uint64, error) {
	return 300_000, c.estimateErr
}
func (c *chain) BlockGasLimit(context.Context) (uint64, error) { return 30_000_000, nil }
func (c *chain) Send(_ context.Context, _ [20]byte, data []byte, _ uint64) ([32]byte, error) {
	c.sent++
	c.data = data
	return [32]byte{0xe1}, nil
}
func (c *chain) Receipt(context.Context, [32]byte) (bool, uint64, uint64, error) {
	c.receipts++
	return c.mined, c.status, 98, nil
}
func (c *chain) Finalized(context.Context) (uint64, uint64, error) {
	c.finCalls++
	if c.fixedFin {
		return 100, 1500, c.finErr
	}
	return 100 + uint64(c.finCalls), 1500, c.finErr // the finalized block moves at every read unless fixed
}
func (c *chain) IsUsed(context.Context, [20]byte, uint8, [32]byte, uint64) (bool, error) {
	c.usedReads++
	if c.noCode {
		return false, fmt.Errorf("isUsed: %w", outcome.ErrNoCode)
	}
	return c.used || c.logLeaf != nil, nil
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
		Epoch: [32]byte{5}, NotBefore: uint64(time.Now().Unix()) - 60, NotAfter: uint64(time.Now().Unix()) + 3600}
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

// flaky fails Observe until ok is set, as a node refusing reads (Preview 2026-12-06: HTTP 403) or a store check does.
type flaky struct {
	c  *intents.Certified
	ok bool
	n  int
}

func (f *flaky) Observe(context.Context, intents.Candidate) (*intents.Certified, error) {
	f.n++
	if !f.ok {
		return nil, errors.New("midnight node chain_getFinalizedHead: HTTP 403")
	}
	return f.c, nil
}

// A recognized intent whose certification keeps failing for a passing reason is not lost when the validator restarts:
// discovery resumes past its block, and Resume finds it among the candidates never certified (Preview 2026-12-06: two
// refused Midnight payloads whose refusal could not be stored were retried until the restart, then never seen again).
func TestARecognizedIntentSurvivesARestartBeforeItIsCertified(t *testing.T) {
	set, _, cert, entry := fixture(t)
	store := &memStore{}
	obs := &flaky{c: cert}
	route := func(context.Context, string) (string, error) { return "bvn1", nil }
	start := func() *Service {
		svc, err := New(Config{Set: set, Observer: obs, Store: store, Route: route, Logger: log.New(io.Discard, "", 0)})
		if err != nil {
			t.Fatal(err)
		}
		return svc
	}
	ctx := context.Background()
	first := start()
	first.OnEntries([]intents.Entry{entry})
	first.drain(ctx)
	if w, _ := store.WaitingCandidates(ctx, 10); len(w) != 1 || w[0].TxHash != cert.TxHash {
		t.Fatalf("the recognized intent is not recorded as waiting: %v", w)
	}
	if len(store.stored) != 0 {
		t.Fatal("a leg was stored from a failed certification")
	}

	// The validator restarts; discovery does not see the block again. Resume queues the candidate.
	obs.ok = true
	second := start()
	if err := second.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	second.drain(ctx)
	if second.OpenLegCount() != 1 || len(store.stored) != 1 {
		t.Fatalf("the waiting intent was not certified after the restart: open %d stored %d", second.OpenLegCount(), len(store.stored))
	}
	if w, _ := store.WaitingCandidates(ctx, 10); len(w) != 0 {
		t.Fatalf("a certified intent is still waiting: %v", w)
	}

	// A third start does not certify it again from the candidates.
	before := obs.n
	third := start()
	if err := third.Resume(ctx); err != nil {
		t.Fatal(err)
	}
	third.drain(ctx)
	if obs.n != before {
		t.Fatal("a certified candidate was queued again")
	}
}

// A candidate row that could not be written when discovery recognized the intent is written before it is certified.
func TestACandidateNotWrittenAtDiscoveryIsWrittenAgain(t *testing.T) {
	set, _, cert, entry := fixture(t)
	store := &memStore{failCandidates: true}
	obs := &flaky{c: cert}
	svc, err := New(Config{Set: set, Observer: obs, Store: store, Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	svc.OnEntries([]intents.Entry{entry})
	if w, _ := store.WaitingCandidates(ctx, 10); len(w) != 0 {
		t.Fatal("a refused write was recorded")
	}
	store.failCandidates = false
	svc.drain(ctx)
	if w, _ := store.WaitingCandidates(ctx, 10); len(w) != 1 {
		t.Fatalf("the candidate was not written again: %v", w)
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

// relayingService is a service that relays the fixture's leg on ch (no roster: it relays at once), with every
// partial already aggregated.
func relayingService(t *testing.T, store *memStore, ch *chain) (*Service, *intents.Certified) {
	t.Helper()
	set, signers, cert, entry := fixture(t)
	svc, err := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[0], Store: store,
		Chains: map[string]Chain{v1settest.ChainID: ch}, Me: "validator-1", Logger: log.New(io.Discard, "", 0)})
	if err != nil {
		t.Fatal(err)
	}
	svc.OnEntries([]intents.Entry{entry})
	svc.drain(context.Background())
	for i := 1; i < 4; i++ {
		p, _ := signers[i].SignLeg(cert.TxHash, cert.Legs[0])
		_ = svc.agg.Add(*p)
	}
	return svc, cert
}

// After a restart (or on another validator), discovery observes a transaction whose leg is stored as settling on a
// relayed transaction: the fresh observation (certifying) is not written over it, the summary stays settling, and
// the leg is worked on to its settlement.
func TestASettlingLegInStorageIsNotWrittenBackToCertifying(t *testing.T) {
	set, signers, cert, entry := fixture(t)
	store := &memStore{stored: map[int]outcome.LegRecord{0: {TxHash: cert.TxHash, Index: 0, State: outcome.Settling}}}
	ch := &chain{epoch: [32]byte{5}}
	svc, _ := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[0], Store: store,
		Chains: map[string]Chain{v1settest.ChainID: ch}, Logger: log.New(io.Discard, "", 0)})
	svc.OnEntries([]intents.Entry{entry})
	ctx := context.Background()
	svc.drain(ctx)
	if len(store.states) != 0 {
		t.Fatalf("written %v over a settling leg", store.states)
	}
	if got := store.summaries[len(store.summaries)-1]; got != "settling" {
		t.Fatalf("summary %q", got)
	}
	if svc.OpenLegCount() != 1 {
		t.Fatalf("open legs %d", svc.OpenLegCount())
	}
	leaf := cert.Legs[0].Leaf
	ch.logLeaf = &leaf
	svc.tick(ctx)
	if strings.Join(store.states, ",") != "settled" || svc.OpenLegCount() != 0 {
		t.Fatalf("states %v open %d", store.states, svc.OpenLegCount())
	}
}

// This node's attempt reverts because another relayer's transaction used the leg first: the leg stays settling on
// that transaction (it is not written back to certifying) and is not relayed again.
func TestARevertBehindAnotherRelayersLandingKeepsTheLegSettling(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}}
	svc, _ := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	if ch.sent != 1 {
		t.Fatalf("sent %d", ch.sent)
	}
	ch.mined, ch.status, ch.used = true, 0, true
	svc.tick(ctx)
	svc.tick(ctx)
	if strings.Join(store.states, ",") != "certifying,settling" {
		t.Fatalf("states %v", store.states)
	}
	if strings.Join(store.attempts, ",") != "sent,attempt_reverted" || ch.sent != 1 {
		t.Fatalf("attempts %v sent %d", store.attempts, ch.sent)
	}
}

// This node's attempt reverts and the leg is unused: the revert is provisional and the leg is certifying again.
func TestARevertWithTheLegUnusedReturnsItToCertifying(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}}
	svc, _ := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	ch.mined, ch.status = true, 0
	svc.tick(ctx)
	if strings.Join(store.states, ",") != "certifying,settling,certifying" {
		t.Fatalf("states %v", store.states)
	}
}

// A chain read that fails (a provider's rate limit) is not repeated on the next tick: reads back off.
func TestAFailedChainReadBacksOff(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}, finErr: errors.New("429 Too Many Requests")}
	svc, _ := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	svc.tick(ctx)
	if ch.finCalls != 1 || ch.sent != 0 {
		t.Fatalf("finalized read %d times, sent %d", ch.finCalls, ch.sent)
	}
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 2 * time.Minute}
	for i, w := range want {
		if got := readBackoff(i + 1); got != w {
			t.Fatalf("failure %d: %v, want %v", i+1, got, w)
		}
	}
}

// Past its window a leg is not relayed (no block can take it): nothing is estimated, sent or recorded.
func TestALegPastItsWindowIsNotRelayed(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}}
	svc, cert := relayingService(t, store, ch)
	k := attest.LegKey{TxHash: cert.TxHash, LegIndex: 0}
	svc.work[k].leg.Leg.NotAfter = uint64(time.Now().Unix()) - 1
	svc.tick(context.Background())
	if ch.sent != 0 || len(store.attempts) != 0 {
		t.Fatalf("sent %d attempts %v", ch.sent, store.attempts)
	}
}

// The chain's finalized block is read once per tick for all its legs, and a leg's outcome is read again only once
// that block has moved (it is decided at the finalized block alone).
func TestTheOutcomeIsReadOncePerFinalizedBlock(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}, fixedFin: true}
	svc, cert := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx) // reads the outcome at block 100, relays
	svc.tick(ctx)
	svc.tick(ctx)
	if ch.finCalls != 3 || ch.usedReads != 1 {
		t.Fatalf("finalized read %d times, isUsed %d times", ch.finCalls, ch.usedReads)
	}
	ch.mined, ch.status = true, 1
	leaf := cert.Legs[0].Leaf
	ch.logLeaf = &leaf
	svc.tick(ctx) // mined, but the finalized block has not moved: not settled yet
	if svc.OpenLegCount() != 1 {
		t.Fatal("settled without a new finalized block")
	}
	ch.fixedFin = false
	svc.tick(ctx)
	if svc.OpenLegCount() != 0 || store.states[len(store.states)-1] != "settled" {
		t.Fatalf("states %v", store.states)
	}
}

// On a chain that finalizes at once (Adiri) the leg settles in the same read that finds this node's transaction
// mined: the attempt is recorded mined before the leg settles, and no attempt is left at "sent".
func TestAnAttemptIsRecordedMinedWhenItsLegSettlesInTheSameRead(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}}
	svc, cert := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	ch.mined, ch.status = true, 1
	leaf := cert.Legs[0].Leaf
	ch.logLeaf = &leaf
	svc.tick(ctx)
	if strings.Join(store.attempts, ",") != "sent,mined" {
		t.Fatalf("attempts %v", store.attempts)
	}
	if store.states[len(store.states)-1] != "settled" || svc.OpenLegCount() != 0 {
		t.Fatalf("states %v open %d", store.states, svc.OpenLegCount())
	}
}

// After a restart a node's own transaction still in flight (a "sent" attempt with no outcome) is followed to its
// receipt: it is not relayed again, and its outcome is recorded.
func TestARestartedNodeFollowsItsOwnTransactionInFlight(t *testing.T) {
	h := [32]byte{0xe7}
	store := &memStore{inFlight: &h}
	ch := &chain{epoch: [32]byte{5}}
	svc, cert := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	if ch.sent != 0 || ch.receipts != 1 {
		t.Fatalf("sent %d receipts %d", ch.sent, ch.receipts)
	}
	ch.mined, ch.status = true, 1
	leaf := cert.Legs[0].Leaf
	ch.logLeaf = &leaf
	svc.tick(ctx)
	if strings.Join(store.attempts, ",") != "mined" || ch.sent != 0 || svc.OpenLegCount() != 0 {
		t.Fatalf("attempts %v sent %d open %d", store.attempts, ch.sent, svc.OpenLegCount())
	}
}

// A leg whose kernel address holds no contract is never sent (a transaction there would succeed and do nothing),
// stays open while its window lasts, and expires window_passed once the finalized block's time passes notAfter
// (before, every read of it failed and it stayed certifying for ever).
func TestALegOnAnAddressWithoutCodeIsNotSentAndExpiresAfterItsWindow(t *testing.T) {
	store := &memStore{}
	ch := &chain{epoch: [32]byte{5}, noCode: true}
	svc, cert := relayingService(t, store, ch)
	ctx := context.Background()
	svc.tick(ctx)
	if ch.sent != 0 || len(store.attempts) != 0 || svc.OpenLegCount() != 1 {
		t.Fatalf("sent %d attempts %v open %d", ch.sent, store.attempts, svc.OpenLegCount())
	}
	k := attest.LegKey{TxHash: cert.TxHash, LegIndex: 0}
	svc.work[k].rec.Leg.NotAfter = 1400 // the finalized block's time (1500) is past it
	svc.tick(ctx)
	if svc.OpenLegCount() != 0 || store.stored[0].State != "expired" || store.stored[0].Reason != "window_passed" {
		t.Fatalf("open %d leg %+v", svc.OpenLegCount(), store.stored[0])
	}
}
