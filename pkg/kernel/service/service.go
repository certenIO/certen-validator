// Package service runs the kernel-intent pipeline beside the legacy CERTEN_INTENT path: candidates from discovery's
// block entries are certified from this validator's own node, signed with the V1 key, attested by peers over the
// existing peer HTTP transport, relayed by the elected validator (others after a grace period) and followed to a
// settled or expired state read from the chain. It shares no state with the legacy path.
package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/kernel/attest"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/mnkernel"
	"github.com/certen/independant-validator/pkg/kernel/outcome"
	"github.com/certen/independant-validator/pkg/kernel/relay"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// Chain is what the service needs of one EVM chain (relay.Eth is one).
type Chain interface {
	relay.EVM
	outcome.ChainView
	// Receipt reports whether the transaction is mined, its status and the block it is in.
	Receipt(ctx context.Context, h [32]byte) (mined bool, status uint64, block uint64, err error)
}

// Store persists legs, attempts and summaries (outcome.Repository is one). Nil keeps state in memory only.
type Store interface {
	SaveLeg(ctx context.Context, l outcome.LegRecord) error
	RecordAttempt(ctx context.Context, a outcome.Attempt) error
	WriteSummary(ctx context.Context, txHash [32]byte, legs []outcome.LegRecord) (outcome.Summary, error)
	OpenLegs(ctx context.Context, limit int) ([]outcome.LegRecord, error)
	// LegsOf is what is stored for a transaction's legs (state and reason at least).
	LegsOf(ctx context.Context, txHash [32]byte) ([]outcome.LegRecord, error)
	// InFlight is relayer's latest "sent" attempt on the leg with no later outcome for the same EVM transaction.
	InFlight(ctx context.Context, txHash [32]byte, legIndex int, relayer string) ([32]byte, bool, error)
	// SaveCandidate records a recognized intent before it is certified; CandidateCertified marks its legs stored;
	// WaitingCandidates are those never certified (Resume queues them: discovery does not see their blocks again).
	SaveCandidate(ctx context.Context, txHash [32]byte, principal string) error
	CandidateCertified(ctx context.Context, txHash [32]byte) error
	WaitingCandidates(ctx context.Context, limit int) ([]outcome.Candidate, error)
}

// candidateWrite bounds the write of a recognized intent's candidate row, which discovery waits for.
const candidateWrite = 5 * time.Second

// Config wires a service.
type Config struct {
	Set      *v1set.Set
	Observer attest.Certifier // intents.Observer in production
	// Route names the partition an account routes to (intents.V3Node.RoutePartition); used by Resume.
	Route  func(ctx context.Context, account string) (string, error)
	Signer *attest.Signer // nil: certify and record, never sign or relay
	Peers  []string
	HTTP   *http.Client
	Store  Store
	Chains map[string]Chain // by decimal chain id; a chain without an entry is certified but not relayed
	// Midnight are the Midnight networks read and relayed on (a network without an entry is certified, not relayed).
	Midnight mnkernel.Chains
	// MidnightRelayTimeout bounds one relay through the submitter (proving and finality); default 20 minutes.
	MidnightRelayTimeout time.Duration
	Roster               []string
	Me                   string
	Logger               *log.Logger
	TickEvery            time.Duration
	RetryAfter           time.Duration
}

// Service is the running pipeline.
type Service struct {
	cfg   Config
	rec   *intents.Recognizer
	dedup *intents.Dedup
	agg   *attest.Aggregator

	mu      sync.Mutex
	pending []pendingCand
	work    map[attest.LegKey]*legWork
	legs    map[[32]byte]map[int]outcome.LegRecord // every leg of each intent with an open leg, for the summary
	kick    chan struct{}
}

type pendingCand struct {
	c        intents.Candidate
	notUntil time.Time
	tries    int
	unsaved  bool // its candidate row is not written yet
}

type legWork struct {
	cand        intents.Candidate
	leg         intents.LegResult
	rec         outcome.LegRecord
	certifiedAt time.Time
	inFlight    [32]byte // the EVM tx of the attempt not yet mined
	// landed: a transaction that uses this leg is mined (this node's, or another relayer's that made this node's
	// revert); the leg only waits for its log to be final and is not relayed again.
	landed bool
	// After a relay that did not send (estimate reverted, send failed, node did not answer), the next relay waits
	// until relayAfter: 30 s, doubling per failure up to 10 min. The outcome is still read every tick.
	relayFailures int
	relayAfter    time.Time
	// After a chain read that failed (a rate limit, a node that did not answer), the next read waits until
	// readAfter: 15 s, doubling per failure up to 2 min, so a limited provider is not asked again every tick.
	readFailures int
	readAfter    time.Time
	// evaluatedAt is the finalized block the outcome was last read at (0: not yet read).
	evaluatedAt uint64
	// mnPending is a Midnight relay still running (its answer arrives here).
	mnPending chan mnRelay
}

func backoff(n int, first, max time.Duration) time.Duration {
	d := first
	for i := 1; i < n && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

// relayBackoff is the wait after the n-th consecutive relay failure.
func relayBackoff(n int) time.Duration { return backoff(n, 30*time.Second, 10*time.Minute) }

// readBackoff is the wait after the n-th consecutive failed chain read.
func readBackoff(n int) time.Duration { return backoff(n, 15*time.Second, 2*time.Minute) }

func (w *legWork) relayFailed(now time.Time) {
	w.relayFailures++
	w.relayAfter = now.Add(relayBackoff(w.relayFailures))
}

func (w *legWork) readFailed(now time.Time) {
	w.readFailures++
	w.readAfter = now.Add(readBackoff(w.readFailures))
}

// New builds a service.
func New(cfg Config) (*Service, error) {
	if cfg.Set == nil || cfg.Observer == nil {
		return nil, errors.New("kernel service: set and observer are required")
	}
	if cfg.TickEvery <= 0 {
		cfg.TickEvery = 15 * time.Second
	}
	if cfg.RetryAfter <= 0 {
		cfg.RetryAfter = 30 * time.Second
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	return &Service{
		cfg: cfg, rec: intents.NewRecognizer(cfg.Set.KernelAccounts()), dedup: intents.NewDedup(),
		agg: attest.NewAggregator(cfg.Set), work: map[attest.LegKey]*legWork{}, legs: map[[32]byte]map[int]outcome.LegRecord{}, kick: make(chan struct{}, 1),
	}, nil
}

// OnEntries is discovery's hook: it never fails discovery. Each recognized intent's candidate row is written before
// it returns (bounded by candidateWrite), so that discovery's watermark never passes an intent a restart could lose; a
// row that could not be written is written again before the intent is certified.
func (s *Service) OnEntries(entries []intents.Entry) {
	added := 0
	for _, e := range entries {
		c, ok := s.rec.Recognize(e)
		if !ok || !s.dedup.First(c.TxHash) {
			continue
		}
		p := pendingCand{c: *c}
		if err := s.saveCandidate(c.TxHash, c.Principal); err != nil {
			s.cfg.Logger.Printf("[KERNEL] %x: %v (written again before it is certified)", c.TxHash[:8], err)
			p.unsaved = true
		}
		s.mu.Lock()
		s.pending = append(s.pending, p)
		s.mu.Unlock()
		added++
	}
	if added > 0 {
		select {
		case s.kick <- struct{}{}:
		default:
		}
	}
}

// Run processes candidates and open legs until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.TickEvery)
	defer t.Stop()
	for {
		s.drain(ctx)
		s.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		}
	}
}

func (s *Service) saveCandidate(txHash [32]byte, principal string) error {
	if s.cfg.Store == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), candidateWrite)
	defer cancel()
	return s.cfg.Store.SaveCandidate(ctx, txHash, principal)
}

// Resume reloads open legs, and the recognized intents never certified, after a restart and queues their transactions
// for certification again (the payload and the leaf are re-derived from the node, never taken from storage).
func (s *Service) Resume(ctx context.Context) error {
	if s.cfg.Store == nil || s.cfg.Route == nil {
		return nil
	}
	legs, err := s.cfg.Store.OpenLegs(ctx, 10_000)
	if err != nil {
		return err
	}
	waiting, err := s.cfg.Store.WaitingCandidates(ctx, 10_000)
	if err != nil {
		return err
	}
	queue := make([]outcome.Candidate, 0, len(legs)+len(waiting))
	for _, l := range legs {
		queue = append(queue, outcome.Candidate{TxHash: l.TxHash, Principal: l.Principal})
	}
	queue = append(queue, waiting...)
	for _, q := range queue {
		if !s.dedup.First(q.TxHash) {
			continue
		}
		part, err := s.cfg.Route(ctx, q.Principal)
		if err != nil {
			s.dedup.Forget(q.TxHash)
			continue
		}
		s.mu.Lock()
		s.pending = append(s.pending, pendingCand{c: intents.Candidate{TxHash: q.TxHash, Principal: q.Principal, Partition: part}})
		s.mu.Unlock()
	}
	return nil
}

func (s *Service) drain(ctx context.Context) {
	s.mu.Lock()
	now := time.Now()
	var due, later []pendingCand
	for _, p := range s.pending {
		if p.notUntil.After(now) {
			later = append(later, p)
		} else {
			due = append(due, p)
		}
	}
	s.pending = later
	s.mu.Unlock()
	for _, p := range due {
		if ctx.Err() != nil {
			return
		}
		if p.unsaved {
			if err := s.saveCandidate(p.c.TxHash, p.c.Principal); err == nil {
				p.unsaved = false
			}
		}
		err := s.certify(ctx, p.c)
		if err == nil && s.cfg.Store != nil {
			// Its legs are stored (or it has none this validator serves): Resume needs the candidate no more. A failed
			// mark only means a restart certifies it again, which changes nothing stored.
			if merr := s.cfg.Store.CandidateCertified(ctx, p.c.TxHash); merr != nil {
				s.cfg.Logger.Printf("[KERNEL] %x: %v", p.c.TxHash[:8], merr)
			}
		}
		if err != nil {
			p.tries++
			p.notUntil = time.Now().Add(s.cfg.RetryAfter * time.Duration(min(p.tries, 20)))
			s.cfg.Logger.Printf("[KERNEL] %x: %v (retry %d)", p.c.TxHash[:8], err, p.tries)
			s.mu.Lock()
			s.pending = append(s.pending, p)
			s.mu.Unlock()
		}
	}
}

// certify observes one candidate and records its legs. A transient read error is returned (retried).
func (s *Service) certify(ctx context.Context, c intents.Candidate) error {
	cert, err := s.cfg.Observer.Observe(ctx, c)
	if err != nil {
		return err
	}
	recs := outcome.FromCertified(cert)
	if len(recs) == 0 {
		s.cfg.Logger.Printf("[KERNEL] %x: no leg for a chain this validator serves (%d ignored)", c.TxHash[:8], cert.Ignored)
		return nil
	}
	// What is stored is read first: discovery replays the account's entries after a restart, and every validator
	// observes the same transaction, so a leg may already be stored. A stored leg past certifying (settling on a
	// relayed transaction, or settled, expired or refused) keeps that state and is not written again: the fresh
	// observation says certifying, and writing it would undo a later statement. A terminal leg is never worked,
	// signed for or relayed again; a settling one is worked on to its outcome.
	stored := map[int]outcome.LegRecord{}
	if s.cfg.Store != nil {
		st, err := s.cfg.Store.LegsOf(ctx, c.TxHash)
		if err != nil {
			return err
		}
		for _, l := range st {
			stored[l.Index] = l
		}
	}
	for i := range recs {
		if st, ok := stored[recs[i].Index]; ok && (st.State != outcome.Certifying || st.State == recs[i].State) {
			if st.State != outcome.Certifying {
				recs[i].State, recs[i].Reason = st.State, st.Reason
			}
			continue
		}
		if err := s.save(ctx, recs[i]); err != nil {
			return err
		}
	}
	s.mu.Lock()
	all := map[int]outcome.LegRecord{}
	for _, r := range recs {
		all[r.Index] = r
	}
	s.legs[c.TxHash] = all
	s.mu.Unlock()
	if err := s.summary(ctx, c.TxHash, recs); err != nil {
		return err
	}
	if cert.Refusal != "" {
		s.cfg.Logger.Printf("[KERNEL] %x refused: %s", c.TxHash[:8], cert.Refusal)
		return nil
	}
	for i, l := range cert.Legs {
		if l.State != intents.StateCertifying || !outcome.IsOpen(recs[i].State) {
			continue
		}
		k := attest.LegKey{TxHash: c.TxHash, LegIndex: l.Index}
		s.agg.Expect(c.TxHash, l)
		if s.cfg.Signer != nil {
			if p, err := s.cfg.Signer.SignLeg(c.TxHash, l); err == nil {
				_ = s.agg.Add(*p)
			}
		}
		w := &legWork{cand: c, leg: l, rec: recs[i], certifiedAt: time.Now()}
		if s.cfg.Store != nil && s.cfg.Me != "" {
			// After a restart this node's own transaction may still be in flight: it is followed to its receipt (and
			// not relayed over) as before the restart.
			h, ok, err := s.cfg.Store.InFlight(ctx, c.TxHash, l.Index, s.cfg.Me)
			if err != nil {
				return err
			}
			if ok {
				w.inFlight = h
			}
		}
		s.mu.Lock()
		s.work[k] = w
		s.mu.Unlock()
	}
	return nil
}

func (s *Service) save(ctx context.Context, r outcome.LegRecord) error {
	if s.cfg.Store == nil {
		return nil
	}
	return s.cfg.Store.SaveLeg(ctx, r)
}

func (s *Service) summary(ctx context.Context, txHash [32]byte, legs []outcome.LegRecord) error {
	if s.cfg.Store == nil {
		return nil
	}
	_, err := s.cfg.Store.WriteSummary(ctx, txHash, legs)
	return err
}

// legsOf is every leg of txHash (open and terminal) with the latest records. Called with s.mu held.
func (s *Service) legsOf(txHash [32]byte) []outcome.LegRecord {
	var out []outcome.LegRecord
	for _, r := range s.legs[txHash] {
		out = append(out, r)
	}
	return out
}

func (s *Service) tick(ctx context.Context) {
	s.mu.Lock()
	keys := make([]attest.LegKey, 0, len(s.work))
	for k := range s.work {
		keys = append(keys, k)
	}
	s.mu.Unlock()
	fins := map[string]finRead{}
	for _, k := range keys {
		if ctx.Err() != nil {
			return
		}
		s.mu.Lock()
		w := s.work[k]
		s.mu.Unlock()
		if w == nil {
			continue
		}
		if err := s.step(ctx, k, w, fins); err != nil {
			s.cfg.Logger.Printf("[KERNEL] %x/%d: %v", k.TxHash[:8], k.LegIndex, err)
		}
	}
}

// finRead is one chain's finalized block, read once per tick for every leg on that chain.
type finRead struct {
	number, time uint64
	err          error
}

// pinned answers Finalized from the tick's one read of the chain.
type pinned struct {
	Chain
	f finRead
}

func (p pinned) Finalized(context.Context) (uint64, uint64, error) {
	return p.f.number, p.f.time, p.f.err
}

// step advances one open leg: read the outcome, follow an attempt in flight, or collect signatures and relay.
func (s *Service) step(ctx context.Context, k attest.LegKey, w *legWork, fins map[string]finRead) error {
	if w.leg.Midnight != nil {
		return s.stepMidnight(ctx, k, w, fins)
	}
	id := w.leg.Chain.ChainID.String()
	ch, ok := s.cfg.Chains[id]
	if !ok {
		return nil // certified and attested on request; this validator does not read or relay this chain
	}
	if time.Now().Before(w.readAfter) {
		return nil
	}
	f, ok := fins[id]
	if !ok {
		f.number, f.time, f.err = ch.Finalized(ctx)
		fins[id] = f
	}
	if f.err != nil {
		w.readFailed(time.Now())
		return f.err
	}
	// A leg's outcome is read at a finalized block (outcome.Evaluate decides from that block alone), so it is read
	// again only once the chain's finalized block has moved.
	next := w.rec
	if f.number != w.evaluatedAt {
		var err error
		next, err = outcome.Evaluate(ctx, pinned{Chain: ch, f: f}, w.rec)
		if err != nil {
			w.readFailed(time.Now())
			return err
		}
		w.evaluatedAt = f.number
	}
	w.readFailures, w.readAfter = 0, time.Time{}
	if w.inFlight != ([32]byte{}) {
		mined, status, block, err := ch.Receipt(ctx, w.inFlight)
		if err != nil || !mined {
			if outcome.IsOpen(next.State) {
				if next.State != w.rec.State {
					return s.transition(ctx, k, w, next)
				}
				return err
			}
			// The leg's outcome is final though this node's own attempt is not known mined (another relayer's
			// transaction settled it, or the receipt could not be read): the attempt keeps its "sent" row.
			return s.transition(ctx, k, w, next)
		}
		a := outcome.Attempt{TxHash: k.TxHash, LegIndex: k.LegIndex, ChainID: w.leg.Chain.ChainID, EVMTx: w.inFlight, Relayer: s.cfg.Me}
		w.inFlight = [32]byte{}
		if status == 1 {
			a.Outcome = outcome.AttemptMined
			w.landed = true
		} else {
			a.Outcome, a.Error = outcome.AttemptReverted, "receipt status 0"
		}
		// The attempt is recorded before the leg's own transition, so a leg that reaches its outcome in the same
		// read (a chain that finalizes at once) leaves no attempt at "sent".
		if err := s.attempt(ctx, a); err != nil {
			return err
		}
		if status != 1 && outcome.IsOpen(next.State) {
			// Another relayer's transaction may have used the leg first (this one then reverts AlreadyUsed): the leg
			// is settling on that transaction and stays so.
			used, err := ch.IsUsed(ctx, w.leg.Leg.Kernel, w.leg.Leg.Kind, k.TxHash, block)
			if err != nil {
				return err
			}
			if used {
				w.landed = true
			} else {
				// A revert is provisional (REPLIES 2): the leg returns to certifying and may be relayed again.
				next.State = outcome.Certifying
			}
		}
		if next.State != w.rec.State {
			return s.transition(ctx, k, w, next)
		}
		return nil
	}
	if next.State != w.rec.State {
		return s.transition(ctx, k, w, next)
	}
	// Certifying, or settling with nothing in flight here (resumed after a restart, or relayed by another node):
	// relayed unless a transaction using the leg is known mined. A relay of a leg already used is refused by the
	// estimate (AlreadyUsed) and sends nothing.
	if s.cfg.Signer == nil || w.landed {
		return nil
	}
	if time.Now().Before(w.relayAfter) {
		return nil
	}
	// Past the window no block can take the leg (the kernel refuses OutsideWindow): it is not relayed, and it
	// expires when a finalized block's time passes notAfter.
	if uint64(time.Now().Unix()) > w.leg.Leg.NotAfter {
		return nil
	}
	if !relay.ShouldRelay(s.cfg.Roster, s.cfg.Me, w.leg.Chain.ChainID, k.TxHash, w.certifiedAt, time.Now(),
		time.Duration(s.cfg.Set.RelayGrace)*time.Second) {
		return nil
	}
	ev, err := s.agg.Evidence(k)
	if errors.Is(err, attest.ErrNoQuorum) {
		s.collect(ctx, k, w)
		ev, err = s.agg.Evidence(k)
	}
	if err != nil {
		return err
	}
	data, floor, err := relay.Calldata(w.leg.Leg, k.TxHash, w.leg.Payload, w.leg.Chain.Verifier, ev)
	if err != nil {
		return err
	}
	res := relay.RelayInWindow(ctx, ch, w.leg.Leg.Kernel, data, floor,
		relay.Window{NotBefore: w.leg.Leg.NotBefore, NotAfter: w.leg.Leg.NotAfter, Now: time.Now()})
	if !res.Sent {
		w.relayFailed(time.Now())
	} else {
		w.relayFailures, w.relayAfter = 0, time.Time{}
	}
	if res.Outcome == "" {
		return res.Err
	}
	a := outcome.Attempt{TxHash: k.TxHash, LegIndex: k.LegIndex, ChainID: w.leg.Chain.ChainID, Outcome: res.Outcome,
		EVMTx: res.EVMTx, GasLimit: res.GasLimit, Relayer: s.cfg.Me}
	if res.Err != nil {
		a.Error = res.Err.Error()
	}
	if err := s.attempt(ctx, a); err != nil {
		return err
	}
	if !res.Sent {
		return res.Err
	}
	w.inFlight = res.EVMTx
	next.State = outcome.Settling
	return s.transition(ctx, k, w, next)
}

func (s *Service) collect(ctx context.Context, k attest.LegKey, w *legWork) {
	req := &attest.Request{TxHash: hex.EncodeToString(k.TxHash[:]), Principal: w.cand.Principal, Partition: w.cand.Partition,
		PartitionBlock: w.cand.PartitionBlock, LegIndex: k.LegIndex, Leaf: hex.EncodeToString(w.leg.Leaf[:])}
	for _, r := range attest.Collect(ctx, s.cfg.HTTP, s.cfg.Peers, req) {
		if r.Code != attest.CodeSigned {
			if r.Code == attest.CodeLeafMismatch || r.Code == attest.CodeRefused {
				s.cfg.Logger.Printf("[KERNEL] %x/%d: peer %d says %s: %s", k.TxHash[:8], k.LegIndex, r.SignerIndex, r.Code, r.Error)
			}
			continue
		}
		p, err := r.ToPartial()
		if err == nil {
			err = s.agg.Add(*p)
		}
		if err != nil {
			s.cfg.Logger.Printf("[KERNEL] %x/%d: partial from signer %d refused: %v", k.TxHash[:8], k.LegIndex, r.SignerIndex, err)
		}
	}
}

func (s *Service) attempt(ctx context.Context, a outcome.Attempt) error {
	if s.cfg.Store == nil {
		return nil
	}
	return s.cfg.Store.RecordAttempt(ctx, a)
}

func (s *Service) transition(ctx context.Context, k attest.LegKey, w *legWork, next outcome.LegRecord) error {
	w.rec = next
	if err := s.save(ctx, next); err != nil {
		return err
	}
	s.mu.Lock()
	if m, ok := s.legs[k.TxHash]; ok {
		m[k.LegIndex] = next
	} else {
		s.legs[k.TxHash] = map[int]outcome.LegRecord{k.LegIndex: next}
	}
	legs := s.legsOf(k.TxHash)
	if !outcome.IsOpen(next.State) {
		delete(s.work, k)
		open := false
		for _, r := range legs {
			open = open || outcome.IsOpen(r.State)
		}
		if !open {
			delete(s.legs, k.TxHash)
		}
	}
	s.mu.Unlock()
	if !outcome.IsOpen(next.State) {
		s.agg.Forget(k)
		s.cfg.Logger.Printf("[KERNEL] %x/%d %s %s", k.TxHash[:8], k.LegIndex, next.State, next.Reason)
	}
	return s.summary(ctx, k.TxHash, legs)
}

// OpenLegCount is the number of legs being worked (for health output).
func (s *Service) OpenLegCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.work)
}

// ChainKey formats a chain id for Config.Chains.
func ChainKey(id *big.Int) string { return fmt.Sprint(id) }
