package mnkernel

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// The kernel's four simulator states (pkg/midnight/mnstate/testdata/kernel_states.json) as finalized blocks 10, 20,
// 30 and 40: constructed; after deposits and the execute of tx 1; after the control of tx 2 (adds a verifier, moves
// the epoch); after the control of tx 3.
type states struct {
	Kernel   string
	UsedKeys map[string]string
	States   []struct {
		State  string
		Ledger struct{ Used map[string]string }
	}
}

type fakeView struct {
	addr     [32]byte
	raw      [][]byte
	head     midnight.Block
	notReal  bool
	entry    string // the entry point CallsAt reports
	kernelAt int
	// base shifts the fixture's history: its block b is block base+b here.
	base uint64
	// upgradableTo: below it (above base+10) the contract reads as upgradable, as between a kernel's deployment and
	// the replacement of its maintenance authority.
	upgradableTo uint64
}

func (f *fakeView) Head(context.Context) (midnight.Block, error) { return f.head, nil }

func (f *fakeView) KernelAt(_ context.Context, a [32]byte, h uint64) (*mnstate.Kernel, error) {
	f.kernelAt++
	if f.notReal || (h >= f.base+10 && h < f.upgradableTo) {
		return nil, fmt.Errorf("%w: upgradable", midnight.ErrNotGenuine)
	}
	if h < f.base {
		return nil, nil
	}
	h -= f.base
	if a != f.addr || h < 10 || len(f.raw) == 0 {
		return nil, nil
	}
	i := int(h/10) - 1
	if i >= len(f.raw) {
		i = len(f.raw) - 1
	}
	return mnstate.DecodeKernel(f.raw[i])
}

func (f *fakeView) CallsAt(_ context.Context, h uint64) ([]midnight.BlockCall, error) {
	if h < f.base {
		return nil, nil
	}
	h -= f.base
	if h%10 != 0 || h < 10 || int(h/10) > len(f.raw) {
		return nil, nil
	}
	tx := fmt.Sprintf("%064x", h)
	return []midnight.BlockCall{{TxHash: "0x" + strings.Repeat("ee", 32), Address: [32]byte{1}, EntryPoint: "execute", State: f.raw[0]},
		{TxHash: tx, Address: f.addr, EntryPoint: f.entry, State: f.raw[h/10-1]}}, nil
}

func load(t *testing.T) (*fakeView, *states) {
	t.Helper()
	b, err := os.ReadFile("../../midnight/mnstate/testdata/kernel_states.json")
	if err != nil {
		t.Fatal(err)
	}
	var s states
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	v := &fakeView{entry: "execute"}
	a, _ := hex.DecodeString(s.Kernel)
	copy(v.addr[:], a)
	for _, st := range s.States {
		r, _ := hex.DecodeString(st.State)
		v.raw = append(v.raw, r)
	}
	return v, &s
}

func tx(x byte) (u [32]byte) { u[0] = x; u[31] = 0x77; return }

func h32(s string) (o [32]byte) { b, _ := hex.DecodeString(s); copy(o[:], b); return }

const nowMs = 1_800_000_000_000

// leg is an open EXECUTE leg for tx(x) at epoch zero with the window [now-60, now+600].
func leg(x byte, leaf [32]byte) outcome.LegRecord {
	return outcome.LegRecord{TxHash: tx(x), State: outcome.Settling, Leaf: leaf, Leg: derivation.Leg{ChainID: big.NewInt(6436001),
		Kind: derivation.KindExecute, NotBefore: nowMs/1000 - 60, NotAfter: nowMs/1000 + 600}}
}

func TestALegSettlesOnTheCallThatUsedIt(t *testing.T) {
	v, s := load(t)
	leaf := h32(s.States[1].Ledger.Used[s.UsedKeys["execute1"]])
	got, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: 40, TimeMillis: nowMs})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != outcome.Settled || got.SettledBlock != 20 || got.SettledTx != h32(fmt.Sprintf("%064x", 20)) {
		t.Fatalf("%s at %d tx %x", got.State, got.SettledBlock, got.SettledTx)
	}
	// The binary search reads a handful of blocks, not every one.
	if v.kernelAt > 12 {
		t.Fatalf("%d reads", v.kernelAt)
	}
	// A settled leg is not read again.
	v.kernelAt = 0
	if again, _ := Evaluate(context.Background(), v, got, v.addr, midnight.Block{Height: 50, TimeMillis: nowMs}); again != got || v.kernelAt != 0 {
		t.Fatal("a settled leg was read again")
	}
}

// A leg read soon after it settled is found by stepping back from the head: the reads grow with how long ago it
// settled, not with the chain's height (Preview 2026-12-06: a search from block 0, on all seven validators of one
// host, was refused by the public node with HTTP 403).
func TestASettlementIsFoundNearTheHeadInAFewReads(t *testing.T) {
	v, s := load(t)
	v.base = 429_000
	leaf := h32(s.States[1].Ledger.Used[s.UsedKeys["execute1"]])
	got, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: v.base + 40, TimeMillis: nowMs})
	if err != nil {
		t.Fatal(err)
	}
	if got.State != outcome.Settled || got.SettledBlock != v.base+20 || got.SettledTx != h32(fmt.Sprintf("%064x", 20)) {
		t.Fatalf("%s at %d tx %x", got.State, got.SettledBlock, got.SettledTx)
	}
	if v.kernelAt > 12 {
		t.Fatalf("%d reads for a settlement 20 blocks back", v.kernelAt)
	}
}

// Between a kernel's deployment and the replacement of its maintenance authority the contract reads as upgradable
// (Preview 2026-12-06: a search landing there left a settled leg open with "not genuine"). Those blocks hold no
// entry; an entry first seen right after them is not a settlement.
func TestTheBlocksBeforeTheKernelWasImmutableHoldNoSettlement(t *testing.T) {
	v, s := load(t)
	leaf := h32(s.States[1].Ledger.Used[s.UsedKeys["execute1"]])
	// Upgradable at blocks 10 to 17; the entry is written at 20.
	v.upgradableTo = 18
	for _, head := range []uint64{21, 25, 40, 1000} {
		got, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: head, TimeMillis: nowMs})
		if err != nil {
			t.Fatalf("head %d: %v", head, err)
		}
		if got.State != outcome.Settled || got.SettledBlock != 20 {
			t.Fatalf("head %d: %s at %d", head, got.State, got.SettledBlock)
		}
	}
	// Upgradable up to block 29: the entry first shows at 30, right after; the calls there do not count.
	v.upgradableTo = 30
	got, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: 40, TimeMillis: nowMs})
	if err == nil || got.State == outcome.Settled {
		t.Fatalf("an entry first seen after upgradable blocks settled: %s %v", got.State, err)
	}
	// At the head itself a kernel that is not genuine is still refused (ErrNotGenuineNow).
	v.upgradableTo = 41
	if _, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: 40, TimeMillis: nowMs}); !errors.Is(err, ErrNotGenuineNow) {
		t.Fatalf("not genuine at the head: %v", err)
	}
}

func TestAnEntryWithAnotherLeafOrCircuitIsNotASettlement(t *testing.T) {
	v, s := load(t)
	if _, err := Evaluate(context.Background(), v, leg(1, [32]byte{9}), v.addr, midnight.Block{Height: 40, TimeMillis: nowMs}); !errors.Is(err, outcome.ErrForeignLeaf) {
		t.Fatalf("foreign leaf: %v", err)
	}
	v.entry = "control"
	leaf := h32(s.States[1].Ledger.Used[s.UsedKeys["execute1"]])
	if _, err := Evaluate(context.Background(), v, leg(1, leaf), v.addr, midnight.Block{Height: 40, TimeMillis: nowMs}); err == nil {
		t.Fatal("an execute leg settled on a call of control")
	}
}

func TestUnusedLegsExpireOnlyForAReasonReadAtHead(t *testing.T) {
	v, _ := load(t)
	ctx := context.Background()
	open := leg(5, [32]byte{5})
	// In the window, epoch zero at block 20: open.
	if got, _ := Evaluate(ctx, v, open, v.addr, midnight.Block{Height: 20, TimeMillis: nowMs}); got.State != outcome.Settling {
		t.Fatalf("in the window: %s %s", got.State, got.Reason)
	}
	// The control of tx 2 moved the epoch (block 30).
	if got, _ := Evaluate(ctx, v, open, v.addr, midnight.Block{Height: 30, TimeMillis: nowMs}); got.Reason != outcome.ReasonEpochMoved {
		t.Fatalf("epoch: %s %s", got.State, got.Reason)
	}
	late := midnight.Block{Height: 20, TimeMillis: (nowMs/1000 + 601) * 1000}
	at := midnight.Block{Height: 20, TimeMillis: (nowMs/1000+600)*1000 + 999}
	if got, _ := Evaluate(ctx, v, open, v.addr, at); got.State != outcome.Settling {
		t.Fatal("expired within notAfter's second")
	}
	if got, _ := Evaluate(ctx, v, open, v.addr, late); got.Reason != outcome.ReasonWindowPassed {
		t.Fatalf("window: %s", got.Reason)
	}
	withAfter := open
	withAfter.Leg.AfterTx = tx(9) // never ran
	if got, _ := Evaluate(ctx, v, withAfter, v.addr, late); got.Reason != outcome.ReasonAfterTxUnused {
		t.Fatalf("afterTx unused: %s", got.Reason)
	}
	withAfter.Leg.AfterTx = tx(1) // ran at block 20
	if got, _ := Evaluate(ctx, v, withAfter, v.addr, late); got.Reason != outcome.ReasonWindowPassed {
		t.Fatalf("afterTx used: %s", got.Reason)
	}
}

func TestNoKernelYetAndAKernelThatIsNotGenuine(t *testing.T) {
	v, _ := load(t)
	ctx := context.Background()
	open := leg(5, [32]byte{5})
	if got, err := Evaluate(ctx, v, open, v.addr, midnight.Block{Height: 5, TimeMillis: nowMs}); err != nil || got.State != outcome.Settling {
		t.Fatalf("no contract in the window: %s %v", got.State, err)
	}
	if got, _ := Evaluate(ctx, v, open, v.addr, midnight.Block{Height: 5, TimeMillis: (nowMs/1000 + 601) * 1000}); got.Reason != outcome.ReasonWindowPassed {
		t.Fatalf("no contract after the window: %s", got.Reason)
	}
	v.notReal = true
	if _, err := Evaluate(ctx, v, open, v.addr, midnight.Block{Height: 20, TimeMillis: nowMs}); !errors.Is(err, ErrNotGenuineNow) {
		t.Fatalf("not genuine: %v", err)
	}
}

func TestChainsAnswerGenuineKernelAtTheHead(t *testing.T) {
	v, _ := load(t)
	v.head = midnight.Block{Height: 40}
	cs := Chains{6436001: {ChainID: 6436001, View: v}}
	k, err := cs.GenuineKernel(context.Background(), 6436001, v.addr)
	if err != nil || k.PrincipalHash != bytesOf(0xa1) || k.VerifierIDs[1] != ([32]byte{}) {
		t.Fatalf("kernel %+v err %v", k, err)
	}
	if _, err := cs.GenuineKernel(context.Background(), 6436002, v.addr); err == nil {
		t.Fatal("an unread network answered")
	}
	v.head = midnight.Block{Height: 40, TimeMillis: 1_800_000_000_500}
	_, err = cs.GenuineKernel(context.Background(), 6436001, [32]byte{1})
	var none *intents.NoKernelYet
	if !errors.As(err, &none) || errors.Is(err, midnight.ErrNotGenuine) || none.Height != 40 || none.HeadTime != 1_800_000_000 ||
		none.Address != ([32]byte{1}) {
		t.Fatalf("no contract is retried with the head's height and time, not refused: %v", err)
	}
	v.notReal = true
	if _, err := cs.GenuineKernel(context.Background(), 6436001, v.addr); !errors.Is(err, midnight.ErrNotGenuine) {
		t.Fatalf("not genuine: %v", err)
	}
}

func bytesOf(b byte) (o [32]byte) {
	for i := range o {
		o[i] = b
	}
	return
}
