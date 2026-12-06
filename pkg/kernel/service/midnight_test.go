package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/mnkernel"
	"github.com/certen/independant-validator/pkg/kernel/relay"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// The kernel's simulator states (pkg/midnight/mnstate/testdata): state 0 is the kernel unused, state 1 has used the
// EXECUTE leg of tx 1. The fake network serves state 0 until the relay lands, then state 1 from block 20.
type mnNet struct {
	mu      sync.Mutex
	addr    [32]byte
	raw     [][]byte
	landed  bool
	head    uint64
	headSec int64
}

func (n *mnNet) Head(context.Context) (midnight.Block, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return midnight.Block{Height: n.head, TimeMillis: n.headSec * 1000}, nil
}

func (n *mnNet) KernelAt(_ context.Context, a [32]byte, h uint64) (*mnstate.Kernel, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if a != n.addr || h < 10 {
		return nil, nil
	}
	if n.landed && h >= 20 {
		return mnstate.DecodeKernel(n.raw[1])
	}
	return mnstate.DecodeKernel(n.raw[0])
}

func (n *mnNet) CallsAt(_ context.Context, h uint64) ([]midnight.BlockCall, error) {
	if h != 20 {
		return nil, nil
	}
	return []midnight.BlockCall{{TxHash: strings.Repeat("ab", 32), Address: n.addr, EntryPoint: "execute", State: n.raw[1]}}, nil
}

type mnRelayer struct {
	net    *mnNet
	record midnight.VerifierRecord
	refuse bool
	calls  chan midnight.KernelCall
}

func (r *mnRelayer) KernelCall(_ context.Context, c midnight.KernelCall) (*midnight.TxResult, error) {
	r.calls <- c
	if r.refuse {
		return nil, &midnight.ErrRefused{Reason: "already used"}
	}
	r.net.mu.Lock()
	r.net.landed, r.net.head = true, 20
	r.net.mu.Unlock()
	return &midnight.TxResult{TxHash: strings.Repeat("ab", 32), BlockHeight: 20}, nil
}

func mnServiceFixture(t *testing.T, refuse bool) (*Service, *memStore, *mnNet, *mnRelayer, *intents.Certified, intents.Entry, string) {
	t.Helper()
	raw, err := os.ReadFile("../../midnight/mnstate/testdata/kernel_states.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		Kernel   string
		UsedKeys map[string]string
		States   []struct {
			State  string
			Ledger struct{ Used map[string]string }
		}
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	net := &mnNet{head: 10, headSec: time.Now().Unix()}
	ab, _ := hex.DecodeString(fx.Kernel)
	copy(net.addr[:], ab)
	for _, s := range fx.States {
		b, _ := hex.DecodeString(s.State)
		net.raw = append(net.raw, b)
	}
	lb, _ := hex.DecodeString(fx.States[1].Ledger.Used[fx.UsedKeys["execute1"]])
	var leaf [32]byte
	copy(leaf[:], lb)

	set, keys, mk := v1settest.MidnightSet([]uint64{1, 1, 1, 1}, 4, 3)
	var signers []*attest.Signer
	for i, k := range keys {
		s, _ := attest.NewSigner(set, k, set.Validators[i].ID)
		if err := s.WithMidnight(mk[i]); err != nil {
			t.Fatal(err)
		}
		signers = append(signers, s)
	}
	n, _ := set.ServesMidnight(big.NewInt(6436001))
	p := &midnight.KernelPayload{Address: net.addr, Kind: midnight.KindExecute, Payment: &midnight.Payment{Tag: midnight.PaymentUnshielded,
		Amount: big.NewInt(40), Recipient: midnight.Recipient{Address: [32]byte{0x77}}}}
	var tx [32]byte
	tx[0], tx[31] = 1, 0x77
	now := uint64(time.Now().Unix())
	leg := derivation.Leg{ChainID: big.NewInt(6436001), Kernel: [20]byte(net.addr[12:]), Kind: derivation.KindExecute,
		PayloadHash: derivation.Keccak(p.Encode()), NotBefore: now - 60, NotAfter: now + 3600}
	cert := &intents.Certified{TxHash: tx, Principal: v1settest.Principal, Legs: []intents.LegResult{{Index: 0, Leg: leg, Leaf: leaf,
		Payload: p.Encode(), State: intents.StateCertifying, Chain: set.Chains["x"], Midnight: &intents.MidnightLeg{Network: n, Payload: p, Slot: 0}}}}
	cert.Legs[0].Chain.ChainID = leg.ChainID

	roster := []string{"validator-1", "validator-2", "validator-3", "validator-4"}
	me := relay.Elected(roster, leg.ChainID, tx)
	meIdx := set.IndexOf(me)
	var peers []string
	for i := range signers {
		if i == meIdx {
			continue
		}
		mux := http.NewServeMux()
		mux.Handle(attest.Endpoint, &attest.PeerHandler{Certifier: &certifier{c: cert}, Signer: signers[i]})
		srv := httptest.NewServer(mux)
		t.Cleanup(srv.Close)
		peers = append(peers, srv.URL)
	}
	rel := &mnRelayer{net: net, record: n.Record, refuse: refuse, calls: make(chan midnight.KernelCall, 4)}
	store := &memStore{}
	svc, err := New(Config{Set: set, Observer: &certifier{c: cert}, Signer: signers[meIdx], Peers: peers, Store: store, Roster: roster,
		Me: me, Logger: log.New(io.Discard, "", 0), Midnight: mnkernel.Chains{6436001: {ChainID: 6436001, View: net, Relay: rel}}})
	if err != nil {
		t.Fatal(err)
	}
	e := intents.Entry{Partition: "acc://bvn-BVN1.acme", PartitionBlock: 5, Data: map[string]interface{}{
		"name": "main", "type": "transaction", "entry": hex.EncodeToString(tx[:]),
		"value": map[string]interface{}{"message": map[string]interface{}{"type": "transaction", "transaction": map[string]interface{}{
			"header": map[string]interface{}{"principal": v1settest.Principal},
			"body":   map[string]interface{}{"type": "writeData"},
		}}},
	}}
	return svc, store, net, rel, cert, e, me
}

// tickUntil ticks until cond holds (the relay answers on its own goroutine).
func tickUntil(t *testing.T, svc *Service, cond func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		svc.tick(context.Background())
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition never held")
}

func TestAMidnightLegIsRelayedThroughTheSubmitterAndSettlesFromTheIndexer(t *testing.T) {
	svc, store, _, rel, cert, entry, _ := mnServiceFixture(t, false)
	svc.OnEntries([]intents.Entry{entry})
	svc.drain(context.Background())
	if svc.OpenLegCount() != 1 {
		t.Fatalf("open legs %d", svc.OpenLegCount())
	}
	svc.tick(context.Background()) // reads the head (unused), collects the slots' signatures, relays
	var c midnight.KernelCall
	select {
	case c = <-rel.calls:
	case <-time.After(5 * time.Second):
		t.Fatal("not relayed")
	}
	leg := cert.Legs[0]
	if c.Address != leg.Midnight.Payload.Address || c.TxHash != cert.TxHash || c.Slot != 0 || c.Kind != 1 || c.DerivationVersion != 1 {
		t.Fatalf("call %+v", c)
	}
	if got := rel.record.SignedPower(leg.Leaf, c.Sigs); got < 3 {
		t.Fatalf("the relayed signatures carry power %d of threshold 3", got)
	}
	if _, body, err := c.Body(); err != nil || body["payment"] == nil {
		t.Fatalf("request body: %v", err)
	}
	tickUntil(t, svc, func() bool { return svc.OpenLegCount() == 0 })
	if strings.Join(store.states, ",") != "certifying,settling,settled" {
		t.Fatalf("states %v", store.states)
	}
	if strings.Join(store.attempts, ",") != "mined" {
		t.Fatalf("attempts %v", store.attempts)
	}
	if last := store.summaries[len(store.summaries)-1]; last != "complete" {
		t.Fatalf("summaries %v", store.summaries)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if l := store.stored[0]; l.SettledBlock != 20 || hex.EncodeToString(l.SettledTx[:]) != strings.Repeat("ab", 32) {
		t.Fatalf("settlement %d %x", l.SettledBlock, l.SettledTx)
	}
}

func TestAMidnightRelayTheKernelRefusesIsAnAttemptNotAState(t *testing.T) {
	svc, store, net, rel, _, entry, _ := mnServiceFixture(t, true)
	svc.OnEntries([]intents.Entry{entry})
	svc.drain(context.Background())
	svc.tick(context.Background())
	<-rel.calls
	tickUntil(t, svc, func() bool { return strings.Join(store.attempts, ",") == "estimate_reverted" })
	if svc.OpenLegCount() != 1 || strings.Join(store.states, ",") != "certifying" {
		t.Fatalf("states %v", store.states)
	}
	// Backing off: the next ticks relay nothing.
	svc.tick(context.Background())
	select {
	case <-rel.calls:
		t.Fatal("relayed again within the back-off")
	default:
	}
	// The window passes at a finalized head with the leg unused: expired window_passed.
	net.mu.Lock()
	net.head, net.headSec = 11, time.Now().Unix()+7200
	net.mu.Unlock()
	svc.tick(context.Background())
	if svc.OpenLegCount() != 0 || !strings.HasSuffix(fmt.Sprint(store.states), "expired]") {
		t.Fatalf("states %v", store.states)
	}
}
