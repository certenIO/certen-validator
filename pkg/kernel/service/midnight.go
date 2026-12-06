package service

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/mnkernel"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/kernel/relay"
	"github.com/certen/independant-validator/pkg/midnight"
)

// Midnight legs (MIDNIGHT-KERNEL.md 4): read at the network's finalized head with mnkernel.Evaluate; relayed by the
// elected validator (the same election and grace) through its submitter sidecar, which proves and submits and answers
// only once the transaction is finalized, minutes later. The relay runs beside the tick; its answer is taken up by
// the next step, so every change to a leg is still made on the tick's goroutine.

// mnRelay is the answer of one relay through the sidecar.
type mnRelay struct {
	res *midnight.TxResult
	err error
}

// midnightKey is the per-tick cache key of a Midnight network's head.
func midnightKey(id string) string { return "midnight:" + id }

func (s *Service) stepMidnight(ctx context.Context, k attest.LegKey, w *legWork, fins map[string]finRead) error {
	ml := w.leg.Midnight
	id := ml.Network.ChainID.Uint64()
	ch, ok := s.cfg.Midnight[id]
	if !ok {
		return nil // certified and attested on request; this validator does not read or relay this network
	}
	// A relay that answered since the last step: its attempt is recorded before the leg's outcome is read.
	if w.mnPending != nil {
		select {
		case r := <-w.mnPending:
			w.mnPending = nil
			if err := s.midnightRelayed(ctx, k, w, r); err != nil {
				return err
			}
		default:
		}
	}
	if time.Now().Before(w.readAfter) {
		return nil
	}
	key := midnightKey(ml.Network.ChainID.String())
	f, ok := fins[key]
	if !ok {
		head, err := ch.View.Head(ctx)
		f = finRead{number: head.Height, time: uint64(head.TimeMillis), err: err}
		fins[key] = f
	}
	if f.err != nil {
		w.readFailed(time.Now())
		return f.err
	}
	next := w.rec
	if f.number != w.evaluatedAt {
		var err error
		next, err = mnkernel.Evaluate(ctx, ch.View, w.rec, ml.Payload.Address, midnight.Block{Height: f.number, TimeMillis: int64(f.time)})
		if err != nil {
			w.readFailed(time.Now())
			return err
		}
		w.evaluatedAt = f.number
	}
	w.readFailures, w.readAfter = 0, time.Time{}
	if next.State != w.rec.State {
		return s.transition(ctx, k, w, next)
	}
	if s.cfg.Signer == nil || ch.Relay == nil || w.landed || w.mnPending != nil || time.Now().Before(w.relayAfter) {
		return nil
	}
	now := uint64(time.Now().Unix())
	if now > w.leg.Leg.NotAfter || now < w.leg.Leg.NotBefore {
		return nil // the kernel takes the leg only inside its window
	}
	if !relay.ShouldRelay(s.cfg.Roster, s.cfg.Me, w.leg.Chain.ChainID, k.TxHash, w.certifiedAt, time.Now(),
		time.Duration(s.cfg.Set.RelayGrace)*time.Second) {
		return nil
	}
	sigs, err := s.agg.MidnightSignatures(k)
	if errors.Is(err, attest.ErrNoQuorum) {
		s.collect(ctx, k, w)
		sigs, err = s.agg.MidnightSignatures(k)
	}
	if err != nil {
		return err
	}
	call := mnkernel.CallOf(k.TxHash, w.leg, sigs)
	done := make(chan mnRelay, 1)
	w.mnPending = done
	timeout := s.cfg.MidnightRelayTimeout
	if timeout <= 0 {
		timeout = 20 * time.Minute
	}
	go func() {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		res, err := ch.Relay.KernelCall(rctx, call)
		done <- mnRelay{res: res, err: err}
	}()
	s.cfg.Logger.Printf("[KERNEL] %x/%d: relaying %s on Midnight %d through the submitter", k.TxHash[:8], k.LegIndex,
		mnkernel.EntryPoint(w.leg.Leg.Kind), id)
	return nil
}

// midnightRelayed records the sidecar's answer as an attempt. A finalized transaction makes the leg settling (its
// outcome is still read from this validator's own indexer); the kernel refusing the call while it was built is
// estimate_reverted; anything else is send_failed. Neither failure is a state: the leg may be relayed again after the
// back-off.
func (s *Service) midnightRelayed(ctx context.Context, k attest.LegKey, w *legWork, r mnRelay) error {
	a := outcome.Attempt{TxHash: k.TxHash, LegIndex: k.LegIndex, ChainID: w.leg.Chain.ChainID, Relayer: s.cfg.Me}
	var refused *midnight.ErrRefused
	switch {
	case r.err == nil && r.res != nil:
		h, err := hex.DecodeString(strings.TrimPrefix(r.res.TxHash, "0x"))
		if err != nil || len(h) != 32 {
			a.Outcome, a.Error = outcome.AttemptSendFailed, "the submitter reported a malformed transaction hash"
			break
		}
		a.Outcome, a.EVMTx = outcome.AttemptMined, [32]byte(h)
	case errors.As(r.err, &refused):
		a.Outcome, a.Error = outcome.AttemptEstimateReverted, refused.Error()
	default:
		a.Outcome = outcome.AttemptSendFailed
		if r.err != nil {
			a.Error = r.err.Error()
		}
	}
	if err := s.attempt(ctx, a); err != nil {
		return err
	}
	if a.Outcome != outcome.AttemptMined {
		w.relayFailed(time.Now())
		s.cfg.Logger.Printf("[KERNEL] %x/%d: Midnight relay %s: %s", k.TxHash[:8], k.LegIndex, a.Outcome, a.Error)
		return nil
	}
	w.relayFailures, w.relayAfter = 0, time.Time{}
	w.landed = true
	s.cfg.Logger.Printf("[KERNEL] %x/%d: Midnight transaction %x finalized at block %d", k.TxHash[:8], k.LegIndex, a.EVMTx[:8], r.res.BlockHeight)
	w.evaluatedAt = 0 // read the outcome at the next head, whatever it is
	if outcome.IsOpen(w.rec.State) && w.rec.State != outcome.Settling {
		next := w.rec
		next.State = outcome.Settling
		return s.transition(ctx, k, w, next)
	}
	return nil
}
