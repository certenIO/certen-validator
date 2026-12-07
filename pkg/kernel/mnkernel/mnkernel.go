// Package mnkernel is the kernel pipeline's Midnight chain (MIDNIGHT-KERNEL.md 4 and 5): it reads Midnight kernels
// from this validator's own indexer and node (genuineness for certification, outcomes at the finalized head) and relays
// signed legs through the submitter sidecar, which is trusted with nothing: every outcome is read back here.
package mnkernel

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// View reads one Midnight network at finalized blocks.
type View interface {
	// Head is the finalized head both the node and the indexer have.
	Head(ctx context.Context) (midnight.Block, error)
	// KernelAt is the kernel at address as of finalized block h, checked genuine for this network; nil, nil when no
	// contract was there at h. An error wrapping midnight.ErrNotGenuine: a contract that is not the kernel release.
	KernelAt(ctx context.Context, address [32]byte, h uint64) (*mnstate.Kernel, error)
	// CallsAt is every contract call of block h, in block order.
	CallsAt(ctx context.Context, h uint64) ([]midnight.BlockCall, error)
}

// Relayer proves and submits a call (the submitter sidecar, midnight.Submitter.KernelCall).
type Relayer interface {
	KernelCall(ctx context.Context, c midnight.KernelCall) (*midnight.TxResult, error)
}

// Chain is one Midnight network the pipeline reads and relays on.
type Chain struct {
	ChainID uint64
	View    View
	Relay   Relayer // nil: legs are followed, never relayed
}

// Chains are the Midnight networks by chain id; it is the observer's intents.MidnightReader.
type Chains map[uint64]*Chain

// GenuineKernel reads the kernel at the network's finalized head (MIDNIGHT-KERNEL.md 5).
func (cs Chains) GenuineKernel(ctx context.Context, chainID uint64, address [32]byte) (*intents.MidnightKernel, error) {
	c, ok := cs[chainID]
	if !ok {
		return nil, fmt.Errorf("Midnight %d is not read by this validator", chainID)
	}
	head, err := c.View.Head(ctx)
	if err != nil {
		return nil, err
	}
	k, err := c.View.KernelAt(ctx, address, head.Height)
	if err != nil {
		return nil, err
	}
	if k == nil {
		return nil, &intents.NoKernelYet{Address: address, Height: head.Height, HeadTime: uint64(head.TimeMillis / 1000)}
	}
	return &intents.MidnightKernel{PrincipalHash: k.PrincipalHash, ControlHash: k.ControlHash, VerifierIDs: k.VerifierIDs}, nil
}

// ErrNotGenuineNow: the kernel read for an outcome is not genuine. A deployed kernel can never change, so this is a
// reading that is wrong somewhere; the leg is left open and the error surfaced.
var ErrNotGenuineNow = errors.New("mnkernel: the leg's kernel does not read as genuine")

// Evaluate reads the leg's outcome at finalized block head (MIDNIGHT-KERNEL.md 4.4). Terminal legs are returned
// unchanged. address is the kernel's full address (from the leg's payload).
//
//   - settled: used[(kind, txHash)] holds the local leaf; the settling transaction is the call, in the first block
//     whose state has the entry, that wrote it. An entry with another leaf is outcome.ErrForeignLeaf.
//   - expired epoch_moved: no entry, and the kernel's epoch is not the leg's.
//   - expired after_tx_unused / window_passed: no entry, and head's time is past notAfter (afterTx unused at head:
//     after_tx_unused).
//   - no contract at head: open while the window lasts, then expired as an unused leg.
func Evaluate(ctx context.Context, v View, l outcome.LegRecord, address [32]byte, head midnight.Block) (outcome.LegRecord, error) {
	if !outcome.IsOpen(l.State) {
		return l, nil
	}
	headTime := uint64(head.TimeMillis / 1000)
	expireUnused := func(afterTxUsed bool) outcome.LegRecord {
		l.State, l.Reason = outcome.Expired, outcome.ReasonWindowPassed
		if l.Leg.AfterTx != ([32]byte{}) && !afterTxUsed {
			l.Reason = outcome.ReasonAfterTxUnused
		}
		return l
	}
	k, err := v.KernelAt(ctx, address, head.Height)
	if errors.Is(err, midnight.ErrNotGenuine) {
		return l, fmt.Errorf("%w: %v", ErrNotGenuineNow, err)
	}
	if err != nil {
		return l, err
	}
	if k == nil {
		if headTime <= l.Leg.NotAfter {
			return l, nil
		}
		return expireUnused(false), nil
	}
	key := midnight.UsedKey(l.Leg.Kind, l.TxHash)
	if leaf, ok := k.Used(key); ok {
		if leaf != l.Leaf {
			return l, outcome.ErrForeignLeaf
		}
		tx, block, err := Settlement(ctx, v, address, key, l.Leg.Kind, head.Height)
		if err != nil {
			return l, err
		}
		l.State, l.Reason, l.SettledTx, l.SettledBlock = outcome.Settled, "", tx, block
		return l, nil
	}
	if k.Epoch != l.Leg.Epoch {
		l.State, l.Reason = outcome.Expired, outcome.ReasonEpochMoved
		return l, nil
	}
	if headTime > l.Leg.NotAfter {
		_, afterUsed := k.Used(midnight.UsedKey(derivation.KindExecute, l.Leg.AfterTx))
		return expireUnused(afterUsed), nil
	}
	return l, nil
}

// EntryPoint is the kernel circuit a leg of kind runs.
func EntryPoint(kind uint8) string {
	if kind == derivation.KindControl {
		return "control"
	}
	return "execute"
}

// Settlement finds the transaction that wrote used[key] on the kernel at or before finalized block head: the first
// block whose state has the entry (binary search; block 0 holds no kernel), then, in that block's order, the first call
// on the kernel whose state has it, which must be a call of the leg's circuit.
func Settlement(ctx context.Context, v View, address, key [32]byte, kind uint8, head uint64) ([32]byte, uint64, error) {
	// upgradable holds the heights below head at which the contract read as not genuine: a kernel is deployed with the
	// deploying key as its maintenance committee, which a second transaction replaces by an empty one (deploy/kernel.mjs),
	// so the blocks between the two read as upgradable. No entry is there, and the search counts them as absent.
	upgradable := map[uint64]bool{}
	has := func(h uint64) (bool, error) {
		k, err := v.KernelAt(ctx, address, h)
		if errors.Is(err, midnight.ErrNotGenuine) && h < head {
			upgradable[h] = true
			return false, nil
		}
		if err != nil || k == nil {
			return false, err
		}
		_, ok := k.Used(key)
		return ok, nil
	}
	if ok, err := has(head); err != nil || !ok {
		return [32]byte{}, 0, fmt.Errorf("mnkernel: the entry is not at block %d (%v)", head, err)
	}
	// Step back from head by 1, 2, 4, ... blocks to a block without the entry, then halve: a leg read soon after it
	// settled costs about twice the log of how long ago, not the log of the chain's height (each read asks the node;
	// Preview 2026-12-06: a search from block 0 by seven validators on one host was refused with HTTP 403).
	lo, hi := uint64(0), head
	for step := uint64(1); step < head; step *= 2 {
		ok, err := has(head - step)
		if err != nil {
			return [32]byte{}, 0, err
		}
		if !ok {
			lo = head - step
			break
		}
		hi = head - step
	}
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		ok, err := has(mid)
		if err != nil {
			return [32]byte{}, 0, err
		}
		if ok {
			hi = mid
		} else {
			lo = mid
		}
	}
	// The entry first shows at hi. If the contract was upgradable at hi-1, the circuits that ran in block hi are not
	// known to be the kernel's: whatever wrote the entry there is not a settlement.
	if upgradable[hi-1] {
		return [32]byte{}, 0, fmt.Errorf("mnkernel: the entry first shows at block %d, and at block %d the contract was upgradable", hi, hi-1)
	}
	calls, err := v.CallsAt(ctx, hi)
	if err != nil {
		return [32]byte{}, 0, err
	}
	for _, c := range calls {
		if c.Address != address {
			continue
		}
		k, err := mnstate.DecodeKernel(c.State)
		if err != nil {
			return [32]byte{}, 0, err
		}
		if _, ok := k.Used(key); !ok {
			continue
		}
		if c.EntryPoint != EntryPoint(kind) {
			return [32]byte{}, 0, fmt.Errorf("mnkernel: the entry was written by a call of %q, not %s", c.EntryPoint, EntryPoint(kind))
		}
		b, err := hex.DecodeString(strings.TrimPrefix(c.TxHash, "0x"))
		if err != nil || len(b) != 32 {
			return [32]byte{}, 0, fmt.Errorf("mnkernel: transaction hash %q", c.TxHash)
		}
		return [32]byte(b), hi, nil
	}
	return [32]byte{}, 0, fmt.Errorf("mnkernel: block %d wrote the entry, but none of its calls on the kernel did", hi)
}

// CallOf is the call relaying certified leg l with the slot signatures sigs.
func CallOf(txHash [32]byte, l intents.LegResult, sigs [midnight.Slots]*mnjubjub.Signature) midnight.KernelCall {
	return midnight.KernelCall{Address: l.Midnight.Payload.Address, Kind: l.Leg.Kind, DerivationVersion: derivation.Version,
		PayloadHash: l.Leg.PayloadHash, TxHash: txHash, NotBefore: l.Leg.NotBefore, NotAfter: l.Leg.NotAfter, AfterTx: l.Leg.AfterTx,
		Payload: l.Midnight.Payload, Slot: l.Midnight.Slot, Sigs: sigs}
}

// ObserverView is the production View: the validator's own indexer and node, each state checked genuine. Check, when
// set, must pass once (the node serves the pinned genesis, the submitter this chain) before any read is answered; until
// it does every read fails and is retried.
//
// Every validator reads the same public node, often from one address, and the node refuses an address that asks too
// often (Preview, 2026-12-06: HTTP 403 to all seven within minutes of the first kernel leg). So the view asks the node
// as little as correctness allows: a finalized head is reused for HeadTTL (it stays finalized; a later head is only
// newer), and a kernel's state or a block's calls at a finalized height, which can never change, are read once.
type ObserverView struct {
	O       *midnight.Observer
	ChainID uint64
	Check   func(ctx context.Context) error
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	mu      sync.Mutex
	checked bool

	cache   sync.Mutex
	head    midnight.Block
	headAt  time.Time
	kernels map[kernelAt]*mnstate.Kernel
	calls   map[uint64][]midnight.BlockCall
}

// HeadTTL is how long ObserverView reuses a finalized head it read.
const HeadTTL = 5 * time.Second

// maxMemo bounds each per-height memo; past it the memo starts over.
const maxMemo = 4096

type kernelAt struct {
	address [32]byte
	height  uint64
}

func (o *ObserverView) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *ObserverView) ready(ctx context.Context) error {
	if o.Check == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.checked {
		return nil
	}
	if err := o.Check(ctx); err != nil {
		return fmt.Errorf("Midnight %d is not checked yet: %w", o.ChainID, err)
	}
	o.checked = true
	return nil
}

func (o *ObserverView) Head(ctx context.Context) (midnight.Block, error) {
	if err := o.ready(ctx); err != nil {
		return midnight.Block{}, err
	}
	o.cache.Lock()
	if !o.headAt.IsZero() && o.now().Sub(o.headAt) < HeadTTL {
		h := o.head
		o.cache.Unlock()
		return h, nil
	}
	o.cache.Unlock()
	h, err := o.O.FinalizedHead(ctx)
	if err != nil {
		return midnight.Block{}, err
	}
	o.cache.Lock()
	if h.Height >= o.head.Height {
		o.head, o.headAt = h, o.now()
	}
	h = o.head
	o.cache.Unlock()
	return h, nil
}

func (o *ObserverView) KernelAt(ctx context.Context, address [32]byte, h uint64) (*mnstate.Kernel, error) {
	head, err := o.Head(ctx)
	if err != nil {
		return nil, err
	}
	key := kernelAt{address, h}
	o.cache.Lock()
	k, ok := o.kernels[key]
	o.cache.Unlock()
	if ok {
		return k, nil
	}
	st, _, err := o.O.ContractStateAtHead(ctx, address, h, head)
	if err != nil {
		return nil, err
	}
	if st != nil {
		if _, k, err = midnight.DecodeGenuineKernel(st, o.ChainID); err != nil {
			return nil, err
		}
	}
	// Only a read at a finalized height gets here (ContractStateAtHead refuses a later one), so it holds for good;
	// a state that does not read as genuine is not kept, and is read again.
	o.cache.Lock()
	if o.kernels == nil || len(o.kernels) >= maxMemo {
		o.kernels = map[kernelAt]*mnstate.Kernel{}
	}
	o.kernels[key] = k
	o.cache.Unlock()
	return k, nil
}

func (o *ObserverView) CallsAt(ctx context.Context, h uint64) ([]midnight.BlockCall, error) {
	head, err := o.Head(ctx)
	if err != nil {
		return nil, err
	}
	o.cache.Lock()
	c, ok := o.calls[h]
	o.cache.Unlock()
	if ok {
		return c, nil
	}
	calls, _, err := o.O.CallsAtHead(ctx, h, head)
	if err != nil {
		return nil, err
	}
	o.cache.Lock()
	if o.calls == nil || len(o.calls) >= maxMemo {
		o.calls = map[uint64][]midnight.BlockCall{}
	}
	o.calls[h] = calls
	o.cache.Unlock()
	return calls, nil
}
