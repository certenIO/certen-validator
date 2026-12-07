package intents

import (
	"context"
	"errors"
	"fmt"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/midnight"
)

// A leg on a Midnight network the set serves (MIDNIGHT-KERNEL.md 2 and 5). The D-rules are the same; the leaf is the
// Midnight kernel's (SHA-256 over the kernel's own encoding) and a leg is certified only for a genuine kernel that
// holds this set's verifier record and names the transaction's principal.

// MidnightKernel is what certification reads of a genuine Midnight kernel at its network's finalized head.
type MidnightKernel struct {
	PrincipalHash [32]byte
	ControlHash   [32]byte
	VerifierIDs   [4][32]byte
}

// MidnightReader reads Midnight kernels from this validator's own indexer and node.
type MidnightReader interface {
	// GenuineKernel reads the contract at address on network chainID at the finalized head and returns it only when it
	// is the pinned, immutable kernel release bound to that network (midnight.CheckGenuineKernel). An error wrapping
	// midnight.ErrNotGenuine is final; a *NoKernelYet is retried while the leg's window lasts; any other error (an
	// indexer that did not answer) is retried.
	GenuineKernel(ctx context.Context, chainID uint64, address [32]byte) (*MidnightKernel, error)
}

// NoKernelYet: there is no contract at Address at the finalized head (block Height, whose time is HeadTime in seconds).
// A leg naming it is retried while its window lasts. Once the head is past the window the leg can never execute, even
// if a kernel appears there later, and it is certified expired, as Evaluate expires a stored leg whose kernel never
// appeared (window_passed, or after_tx_unused when it waits on another transaction).
type NoKernelYet struct {
	Address          [32]byte
	Height, HeadTime uint64
}

func (e *NoKernelYet) Error() string {
	return fmt.Sprintf("no contract at %x at block %d (yet)", e.Address, e.Height)
}

// Expired reasons of a Midnight leg whose kernel never appeared (outcome uses the same values).
const (
	ReasonWindowPassed  = "window_passed"
	ReasonAfterTxUnused = "after_tx_unused"
)

// MidnightLeg is the Midnight part of a certified leg.
type MidnightLeg struct {
	Network v1set.MidnightNetwork
	Payload *midnight.KernelPayload
	// Slot is the kernel's verifier slot holding this set's record: the slot the relay names.
	Slot int
}

// Midnight refusal rules (the leg is refused; the rest of the transaction is not).
const (
	RulePayload = "MN-2.2"
	RuleGenuine = "MN-5"
)

// midnightLeg certifies leg i on Midnight network n. A nil result with a nil error means this validator does not
// serve the network (no Midnight reader): the leg is ignored, never certified without the genuineness check.
func (o *Observer) midnightLeg(ctx context.Context, i int, g derivation.Leg, item []byte, n v1set.MidnightNetwork,
	accountID, txHash [32]byte) (*LegResult, error) {
	if o.Midnight == nil {
		return nil, nil
	}
	lr := &LegResult{Index: i, Leg: g, Payload: item, Chain: v1set.Chain{ChainID: g.ChainID}, State: StateCertifying}
	refuse := func(rule, why string) (*LegResult, error) {
		lr.State, lr.Reason = StateRefused, RefusalReason(rule, why)
		return lr, nil
	}
	network := n.ChainID.Uint64()
	p, err := midnight.DecodeKernelPayload(item, g.Kind, g.Kernel, network)
	if err != nil {
		return refuse(RulePayload, err.Error())
	}
	lr.Leaf = MidnightLeaf(g, network, p, accountID, txHash)
	k, err := o.Midnight.GenuineKernel(ctx, network, p.Address)
	if errors.Is(err, midnight.ErrNotGenuine) {
		return refuse(RuleGenuine, err.Error())
	}
	var none *NoKernelYet
	if errors.As(err, &none) && none.HeadTime > g.NotAfter {
		lr.State, lr.Reason = StateExpired, ReasonWindowPassed
		if g.AfterTx != ([32]byte{}) {
			lr.Reason = ReasonAfterTxUnused
		}
		return lr, nil
	}
	if err != nil {
		return nil, transient("Midnight kernel %x: %v", p.Address, err)
	}
	source := k.PrincipalHash
	if g.Kind == derivation.KindControl {
		source = k.ControlHash
	}
	if source != accountID {
		return refuse(RuleGenuine, "the kernel's account for this kind is not the transaction's principal")
	}
	slot := -1
	for s, id := range k.VerifierIDs {
		if id == n.RecordID {
			slot = s
		}
	}
	if slot < 0 {
		return refuse(RuleGenuine, "the kernel does not hold this set's verifier record")
	}
	lr.Midnight = &MidnightLeg{Network: n, Payload: p, Slot: slot}
	return lr, nil
}

// MidnightLeaf is the leaf the Midnight kernel computes for leg g (kernelLeafOf): the kernel's full address, the
// principal's account id as the source, the body of the decoded payload.
func MidnightLeaf(g derivation.Leg, network uint64, p *midnight.KernelPayload, accountID, txHash [32]byte) [32]byte {
	l := midnight.KernelLeaf{DerivationVersion: derivation.Version, ChainID: network, Kernel: p.Address, SourceHash: accountID,
		Kind: g.Kind, PayloadHash: g.PayloadHash, TxHash: txHash, Epoch: g.Epoch, NotBefore: g.NotBefore, NotAfter: g.NotAfter,
		AfterTx: g.AfterTx, Body: p.Body()}
	return l.Leaf()
}
