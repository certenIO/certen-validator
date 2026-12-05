// Copyright 2026 Certen Protocol

package midnightlane

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
	"github.com/certen/independant-validator/pkg/execution"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// Network is one enabled Midnight network as this validator reaches it.
type Network struct {
	ChainID  int64
	Observer *midnight.Observer
	// Submitter relays this validator's executes. Every validator that may lead needs one.
	Submitter *midnight.Submitter
	// Check establishes that the endpoints serve this network (its genesis, an indexer and node that agree, a submitter
	// for this chain). The lane runs it, again and again until it passes, before it reads or submits anything on the
	// network, so a validator starts while a submitter is still syncing its wallet, or the network is briefly out of
	// reach, and its other chains are not held hostage. A Check error wrapping ErrMisconfigured is a wrong endpoint, not
	// an outage: it is reported as such and still retried, since the operator may fix it. Nil: nothing to check.
	Check func(ctx context.Context) error
}

// ErrMisconfigured marks a Network.Check failure that is a wrong endpoint (another genesis, a submitter for another
// chain) rather than one out of reach.
var ErrMisconfigured = errors.New("misconfigured")

// ErrNetworkNotReady is the error of every read or submission on a network whose Check has not passed yet.
var ErrNetworkNotReady = errors.New("not checked yet")

// netState is a network's Check progress. Guarded by Lane.mu.
type netState struct {
	ready bool
	err   error
	fails int
	next  time.Time
}

// Certificates is CERTEN's committed record of intent certificates (the validator app).
type Certificates interface {
	IntentCertified(operationID [32]byte) (consensus.CertifiedIntent, bool)
}

// Config configures a Lane.
type Config struct {
	ValidatorID string
	Key         *midnight.Key
	Roster      *Roster
	Networks    map[int64]*Network
	Certs       Certificates
	// Peers are the other validators' base URLs (ATTESTATION_PEERS); each serves SignPath.
	Peers     []string
	StorePath string
	Codec     AttestationCodec
	// Attest closes a member's proof cycle (consensus BFTValidator.RunMidnightMemberAttestation).
	Attest func(ctx context.Context, attestation interface{}, txHash string, chainID int64, success bool, reason string)
	Logf   func(format string, args ...interface{})

	// Poll is how often open members are re-evaluated (default 5 s).
	Poll time.Duration
	// Turn is how long one validator leads a member before the next does (default 3 min): leadership of a member
	// rotates through the roster from its commit time, so a validator that is down delays it by one turn.
	Turn time.Duration
	// Resubmit is how long a submitted execute is waited for before it is sent again (default 3 min). A second send
	// of the same leaf can never execute twice: the account consumes the leaf.
	Resubmit time.Duration
	// Retain is how long a decided member is kept, to answer a re-driven round with ErrMemberAlreadyDecided
	// (default 30 days).
	Retain time.Duration
	// SignTimeout bounds one peer's signature request (default 20 s).
	SignTimeout time.Duration
	// CheckTimeout bounds one Network.Check (default 30 s); CheckBackoff is the longest wait between two failed
	// Checks (default 1 min; they start at Poll and double).
	CheckTimeout time.Duration
	CheckBackoff time.Duration
}

// Lane settles members on Midnight networks. It implements consensus.MidnightLane and execution.MidnightSettlements.
type Lane struct {
	cfg     Config
	mu      sync.Mutex
	entries map[string]*entry
	nets    map[int64]*netState
	unsaved error
	now     func() time.Time
}

// New opens the lane and restores its members.
func New(cfg Config) (*Lane, error) {
	switch {
	case cfg.ValidatorID == "" || cfg.Key == nil || cfg.Roster == nil:
		return nil, errors.New("midnight lane: validator id, key and roster are required")
	case len(cfg.Networks) == 0:
		return nil, errors.New("midnight lane: no Midnight network configured")
	case cfg.Certs == nil || cfg.Attest == nil || cfg.StorePath == "" || cfg.Codec == nil:
		return nil, errors.New("midnight lane: certificates, attest, store path and codec are required")
	}
	if err := cfg.Roster.CheckOwnKey(cfg.ValidatorID, cfg.Key); err != nil {
		return nil, fmt.Errorf("midnight lane: %w", err)
	}
	for id, n := range cfg.Networks {
		if n == nil || n.Observer == nil || n.ChainID != id {
			return nil, fmt.Errorf("midnight lane: network %d is not configured with its observer", id)
		}
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.Poll, 5*time.Second)
	def(&cfg.Turn, 3*time.Minute)
	def(&cfg.Resubmit, 3*time.Minute)
	def(&cfg.Retain, 30*24*time.Hour)
	def(&cfg.SignTimeout, 20*time.Second)
	def(&cfg.CheckTimeout, 30*time.Second)
	def(&cfg.CheckBackoff, time.Minute)
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...interface{}) {}
	}
	entries, err := load(cfg.StorePath, cfg.Codec)
	if err != nil {
		return nil, err
	}
	nets := make(map[int64]*netState, len(cfg.Networks))
	for id, n := range cfg.Networks {
		nets[id] = &netState{ready: n.Check == nil}
	}
	return &Lane{cfg: cfg, entries: entries, nets: nets, now: time.Now}, nil
}

// Ready reports whether the network's Check has passed, and the last Check error while it has not.
func (l *Lane) Ready(chainID int64) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.nets[chainID]
	if !ok {
		return false, fmt.Errorf("Midnight network %d is not configured on this validator", chainID)
	}
	return st.ready, st.err
}

// checkNetworks runs the Check of every network that has not passed it and is due.
func (l *Lane) checkNetworks(ctx context.Context) {
	for id, n := range l.cfg.Networks {
		l.mu.Lock()
		st := l.nets[id]
		due := !st.ready && !l.now().Before(st.next)
		l.mu.Unlock()
		if !due || ctx.Err() != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, l.cfg.CheckTimeout)
		err := n.Check(cctx)
		cancel()
		l.mu.Lock()
		if err == nil {
			st.ready, st.err = true, nil
			l.mu.Unlock()
			l.cfg.Logf("🌘 [MIDNIGHT] network %d checked: reads and submissions open", id)
			continue
		}
		st.err = err
		st.fails++
		wait := l.cfg.Poll << min(st.fails-1, 16)
		if wait > l.cfg.CheckBackoff || wait <= 0 {
			wait = l.cfg.CheckBackoff
		}
		st.next = l.now().Add(wait)
		l.mu.Unlock()
		if errors.Is(err, ErrMisconfigured) {
			l.cfg.Logf("❌ [MIDNIGHT] network %d is misconfigured, nothing is read or submitted on it: %v (checked again in %s)", id, err, wait)
		} else {
			l.cfg.Logf("⏳ [MIDNIGHT] network %d not reachable yet, nothing is read or submitted on it: %v (checked again in %s)", id, err, wait)
		}
	}
}

// persistLocked writes the lane. Caller holds l.mu.
func (l *Lane) persistLocked() error {
	l.unsaved = save(l.cfg.StorePath, l.entries, l.cfg.Codec)
	return l.unsaved
}

// =============================================================================
// consensus.MidnightLane
// =============================================================================

// CheckMember: the member's network is configured here and the lane's store is writable. Anything about the account
// is read from the chain when the member is evaluated, never at admission: consensus must decide the same on every
// validator, and chain reads are this validator's own.
func (l *Lane) CheckMember(m *consensus.MidnightMember) error {
	if m == nil {
		return errors.New("no member")
	}
	if _, ok := l.cfg.Networks[m.ChainID]; !ok {
		return fmt.Errorf("%w: Midnight network %d is not configured on this validator", consensus.ErrBatchUnavailable, m.ChainID)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.unsaved != nil {
		return fmt.Errorf("%w: the Midnight lane cannot be saved: %v", consensus.ErrBatchUnavailable, l.unsaved)
	}
	return nil
}

// Enqueue queues the member on this validator.
func (l *Lane) Enqueue(m *consensus.MidnightMember, attestation interface{}, commitHeight uint64) error {
	if err := l.CheckMember(m); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	k := key(m.IntentID, m.ChainID)
	if e, ok := l.entries[k]; ok {
		if e.decided != "" {
			if e.decided == "settled" {
				return fmt.Errorf("%w: settled by %s", consensus.ErrMemberAlreadyDecided, e.settledTx)
			}
			return fmt.Errorf("%w: %s (%s)", consensus.ErrMemberAlreadyDecided, e.decided, e.reason)
		}
		return consensus.ErrMemberAlreadyQueued
	}
	l.entries[k] = &entry{member: m, attestation: attestation, commitHeight: commitHeight, queuedAt: l.now().UTC()}
	if err := l.persistLocked(); err != nil {
		delete(l.entries, k)
		return fmt.Errorf("%w: the member could not be saved: %v", consensus.ErrBatchUnavailable, err)
	}
	return nil
}

// Remove takes back a member queued by a round that went on to refuse the intent. A member this validator already
// submitted is kept: its execute may land.
func (l *Lane) Remove(intentID string, chainID int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := key(intentID, chainID)
	if e, ok := l.entries[k]; ok && e.txHash == "" && e.decided == "" {
		delete(l.entries, k)
		if err := l.persistLocked(); err != nil {
			l.cfg.Logf("❌ [MIDNIGHT] removing %s: %v", k, err)
		}
	}
}

// =============================================================================
// Evaluation: what the chain says about one member now
// =============================================================================

// view is a member evaluated against this validator's own reads of finalized chain state.
type view struct {
	transfer *midnight.Transfer
	leaf     [32]byte
	head     midnight.Block
	account  *mnstate.Account // nil: no contract at the account's address yet
	consumed bool
	// failure is a permanent reason the member can never settle as signed (it is then decided failed).
	failure string
	// wait is why the member cannot be signed for yet (retried).
	wait string
}

func (l *Lane) network(chainID int64) (*Network, error) {
	n, ok := l.cfg.Networks[chainID]
	if !ok {
		return nil, fmt.Errorf("Midnight network %d is not configured on this validator", chainID)
	}
	if ready, cerr := l.Ready(chainID); !ready {
		if cerr != nil {
			return nil, fmt.Errorf("Midnight network %d: %w (last check: %v)", chainID, ErrNetworkNotReady, cerr)
		}
		return nil, fmt.Errorf("Midnight network %d: %w", chainID, ErrNetworkNotReady)
	}
	return n, nil
}

// transferOf is the member's transfer under its certificate's authority; ok is false while the intent is not certified.
func (l *Lane) transferOf(m *consensus.MidnightMember) (t *midnight.Transfer, ok bool, failure string) {
	cert, ok := l.cfg.Certs.IntentCertified(m.OperationID)
	if !ok {
		return nil, false, ""
	}
	if cert.KeyPageURL == "" || cert.KeyBookURL == "" {
		return nil, true, "its intent certificate names no key page or key book"
	}
	book, page, err := execution.AuthorityOf(cert.KeyPageURL, cert.KeyBookURL)
	if err != nil {
		return nil, true, "its certified authority cannot be bound: " + err.Error()
	}
	return m.Transfer(book, page), true, ""
}

// evaluate reads the member's state at the node's finalized head. An error is a read that failed (retried).
func (l *Lane) evaluate(ctx context.Context, m *consensus.MidnightMember) (*view, error) {
	n, err := l.network(m.ChainID)
	if err != nil {
		return nil, err
	}
	t, certified, failure := l.transferOf(m)
	if !certified {
		return &view{wait: "its intent is not yet quorum-certified"}, nil
	}
	if failure != "" {
		return &view{failure: failure}, nil
	}
	leaf, err := t.Leaf()
	if err != nil {
		return &view{failure: err.Error()}, nil
	}
	v := &view{transfer: t, leaf: leaf}
	if v.head, err = n.Observer.FinalizedHead(ctx); err != nil {
		return nil, err
	}
	state, _, err := n.Observer.ContractStateAt(ctx, m.Account, v.head.Height)
	if err != nil {
		return nil, err
	}
	v.judgeState(state, m, l.cfg.Roster)
	return v, nil
}

// judgeState decides the member against the account's state at the view's finalized head (nil: no contract there): it
// sets the account and whether the leaf is consumed, or why the member must wait, or why it can never settle.
func (v *view) judgeState(state []byte, m *consensus.MidnightMember, roster *Roster) {
	expired := uint64(v.head.TimeMillis/1000) >= m.NotAfter
	if state == nil {
		if expired {
			v.failure = fmt.Sprintf("no account was deployed at %x before the member's deadline", m.Account[:8])
		} else {
			v.wait = fmt.Sprintf("no contract at the account address %x yet", m.Account[:8])
		}
		return
	}
	cs, acct, err := CheckGenuine(state)
	if err != nil {
		v.failure = err.Error()
		return
	}
	if err := CheckForMember(acct, m.ChainID, m.ADIHash, v.transfer.AuthorityBook); err != nil {
		v.failure = err.Error()
		return
	}
	v.account, v.consumed = acct, acct.Consumed(v.leaf)
	switch {
	case v.consumed:
	case m.Shielded != nil && acct.Version < 2:
		// Only a version 2 account has executeShielded; a version 1 account never gains it (it is immutable).
		v.failure = fmt.Sprintf("the account at %x is version %d, which cannot pay a shielded transfer", m.Account[:8], acct.Version)
	case expired:
		v.failure = fmt.Sprintf("its deadline %d passed (Midnight finalized block %d at %d) with its leaf unconsumed",
			m.NotAfter, v.head.Height, v.head.TimeMillis/1000)
	case uint64(v.head.TimeMillis/1000) < m.NotBefore:
		v.wait = "Midnight's finalized time has not reached the member's commit time"
	default:
		if err := roster.SameSet(SetOf(acct)); err != nil {
			v.wait = err.Error() + " (it awaits a rotation)"
		} else if held := Holding(cs, acct, m); held.Cmp(m.Amount) < 0 {
			// The account's execute would fail on the chain (and cost the submitter's DUST); it may still be funded
			// before the deadline, so the member waits rather than fails.
			v.wait = fmt.Sprintf("the account holds %s of token %x, the transfer needs %s", held, m.Token[:4], m.Amount)
		}
	}
}

// Holding is what the account holds of the member's token in the form the member pays it: its unshielded balance, or
// for a shielded member the value of the shielded coin of that type it holds (0 when none).
func Holding(cs *mnstate.ContractState, acct *mnstate.Account, m *consensus.MidnightMember) *big.Int {
	if m.Shielded == nil {
		return UnshieldedBalance(cs, m.Token)
	}
	if c, ok := acct.ShieldedCoin(m.Token); ok {
		return c.Value
	}
	return new(big.Int)
}

// UnshieldedBalance is what the contract holds of an unshielded token (0 when none).
func UnshieldedBalance(cs *mnstate.ContractState, token [32]byte) *big.Int {
	for _, b := range cs.Balance {
		if b.Token.Kind == mnstate.TokenUnshielded && b.Token.Raw == token {
			return new(big.Int).Set(b.Amount)
		}
	}
	return new(big.Int)
}

// =============================================================================
// Leadership
// =============================================================================

// turnHolder is the roster index leading the member at time t: rotating every Turn from its commit time, starting at
// a position its leaf picks, so members spread over the roster. Every validator computes the same.
func (l *Lane) turnHolder(m *consensus.MidnightMember, leaf [32]byte, t time.Time) int {
	n := uint64(len(l.cfg.Roster.Entries))
	start := binary.BigEndian.Uint64(leaf[:8]) % n
	var turns uint64
	if el := t.Unix() - int64(m.NotBefore); el > 0 {
		turns = uint64(el) / uint64(l.cfg.Turn/time.Second)
	}
	return int((start + turns) % n)
}

func (l *Lane) leads(m *consensus.MidnightMember, leaf [32]byte) bool {
	i, _, _ := l.cfg.Roster.Entry(l.cfg.ValidatorID)
	return l.turnHolder(m, leaf, l.now()) == i
}

// =============================================================================
// The loop
// =============================================================================

// Run evaluates open members until ctx ends.
func (l *Lane) Run(ctx context.Context) {
	t := time.NewTicker(l.cfg.Poll)
	defer t.Stop()
	for {
		l.checkNetworks(ctx)
		l.tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (l *Lane) snapshot() []*entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	out := make([]*entry, 0, len(l.entries))
	changed := false
	for k, e := range l.entries {
		if e.decided != "" && e.attested && now.Sub(e.decidedAt) > l.cfg.Retain {
			delete(l.entries, k)
			changed = true
			continue
		}
		if !e.attested {
			out = append(out, e)
		}
	}
	if changed {
		if err := l.persistLocked(); err != nil {
			l.cfg.Logf("❌ [MIDNIGHT] pruning: %v", err)
		}
	}
	return out
}

func (l *Lane) tick(ctx context.Context) {
	for _, e := range l.snapshot() {
		if ctx.Err() != nil {
			return
		}
		if err := l.step(ctx, e); err != nil {
			l.cfg.Logf("⏳ [MIDNIGHT] %s: %v", e.member, err)
		}
	}
}

// update applies f to the entry under the lock and saves.
func (l *Lane) update(e *entry, f func(*entry)) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f(e)
	return l.persistLocked()
}

// step advances one member.
func (l *Lane) step(ctx context.Context, e *entry) error {
	m := e.member
	l.mu.Lock()
	decided, settledTx := e.decided, e.settledTx
	l.mu.Unlock()
	if decided != "" {
		return l.attestIfTurn(ctx, e)
	}
	v, err := l.evaluate(ctx, m)
	if err != nil {
		return err
	}
	switch {
	case v.consumed:
		if settledTx == "" {
			n, _ := l.network(m.ChainID)
			tx, err := l.consumer(ctx, n, m.Account, v.leaf, v.transfer.EntryPoint(), v.head.Height)
			if err != nil {
				return fmt.Errorf("its leaf is consumed; finding the transaction that consumed it: %w", err)
			}
			settledTx = tx
		}
		if err := l.update(e, func(e *entry) {
			e.decided, e.settledTx, e.reason, e.decidedAt = "settled", settledTx, "", l.now().UTC()
		}); err != nil {
			return err
		}
		l.cfg.Logf("✅ [MIDNIGHT] %s settled by %s", m, settledTx)
		return l.attestIfTurn(ctx, e)
	case v.failure != "":
		if err := l.update(e, func(e *entry) {
			e.decided, e.reason, e.decidedAt = "failed", v.failure, l.now().UTC()
		}); err != nil {
			return err
		}
		l.cfg.Logf("❌ [MIDNIGHT] %s can never settle: %s", m, v.failure)
		return l.attestIfTurn(ctx, e)
	case v.wait != "":
		return errors.New(v.wait)
	}
	if !l.leads(m, v.leaf) {
		return nil
	}
	l.mu.Lock()
	inFlight := e.txHash != "" && l.now().Sub(e.submittedAt) < l.cfg.Resubmit
	l.mu.Unlock()
	if inFlight {
		return nil
	}
	return l.lead(ctx, e, v)
}

// lead collects the quorum's signatures over the member's leaf and relays the execute.
func (l *Lane) lead(ctx context.Context, e *entry, v *view) error {
	m := e.member
	n, err := l.network(m.ChainID)
	if err != nil {
		return err
	}
	if n.Submitter == nil {
		return fmt.Errorf("this validator leads the member but has no submitter for Midnight %d", m.ChainID)
	}
	sigs, power, err := l.collect(ctx, m, v.leaf)
	if err != nil {
		return err
	}
	if power < l.cfg.Roster.Threshold {
		return fmt.Errorf("signatures of power %d collected, the threshold is %d", power, l.cfg.Roster.Threshold)
	}
	var res *midnight.TxResult
	if v.transfer.Shielded != nil {
		res, err = n.Submitter.ExecuteShielded(ctx, v.transfer, sigs)
	} else {
		res, err = n.Submitter.Execute(ctx, v.transfer, sigs)
	}
	var refused *midnight.ErrRefused
	if errors.As(err, &refused) {
		return fmt.Errorf("the account refused the %s as built: %s", v.transfer.EntryPoint(), refused.Reason)
	}
	if err != nil {
		return err
	}
	if err := l.update(e, func(e *entry) { e.txHash, e.submittedAt = res.TxHash, l.now().UTC() }); err != nil {
		return err
	}
	l.cfg.Logf("🌘 [MIDNIGHT] %s: %s %s submitted (power %d of %d), block %d per the submitter; observing",
		m, v.transfer.EntryPoint(), res.TxHash, power, l.cfg.Roster.Threshold, res.BlockHeight)
	return nil
}

// attestIfTurn runs the member's proof cycle when it is this validator's turn: the validator whose turn it is when
// the member is decided, then, every Turn after, the next. A cycle a peer already ran is known from its verification
// request (NoteAttested), and a second write-back is refused at Phase 9 in any case.
func (l *Lane) attestIfTurn(ctx context.Context, e *entry) error {
	m := e.member
	l.mu.Lock()
	decided, settledTx, decidedAt, attested, peer, reason := e.decided, e.settledTx, e.decidedAt, e.attested, e.peerCycle, e.reason
	l.mu.Unlock()
	if attested {
		return nil
	}
	if peer {
		// A peer is running the member's cycle: this validator verified it (NoteAttested).
		return l.update(e, func(e *entry) { e.attested = true })
	}
	me, _, _ := l.cfg.Roster.Entry(l.cfg.ValidatorID)
	n := len(l.cfg.Roster.Entries)
	seed := m.OperationID
	first := int(binary.BigEndian.Uint64(seed[:8]) % uint64(n))
	order := (me - first + n) % n
	if l.now().Before(decidedAt.Add(time.Duration(order) * l.cfg.Turn)) {
		return nil
	}
	if e.attestation == nil {
		return fmt.Errorf("decided %s but its proof-cycle snapshot is missing", decided)
	}
	if err := l.update(e, func(e *entry) { e.attested = true }); err != nil {
		return err
	}
	l.cfg.Logf("🧾 [MIDNIGHT] %s: running its proof cycle (%s)", m, decided)
	go l.cfg.Attest(context.WithoutCancel(ctx), e.attestation, settledTx, m.ChainID, decided == "settled", reason)
	return nil
}

// consumer finds the transaction whose call of entry (execute, or executeShielded for a shielded leaf) consumed leaf on
// account, at or before finalized block head: the first block whose state has it consumed (binary search), then, in
// that block's order, the first call on the account that left it consumed.
func (l *Lane) consumer(ctx context.Context, n *Network, account, leaf [32]byte, entry string, head uint64) (string, error) {
	consumedAt := func(h uint64) (bool, error) {
		st, _, err := n.Observer.ContractStateAt(ctx, account, h)
		if err != nil || st == nil {
			return false, err
		}
		a, err := mnstate.DecodeAccount(st)
		if err != nil {
			return false, err
		}
		return a.Consumed(leaf), nil
	}
	lo, hi := uint64(0), head // consumed at hi; not consumed at lo (block 0 holds no account)
	if ok, err := consumedAt(hi); err != nil || !ok {
		return "", fmt.Errorf("the leaf is not consumed at block %d (%v)", hi, err)
	}
	for hi-lo > 1 {
		mid := lo + (hi-lo)/2
		ok, err := consumedAt(mid)
		if err != nil {
			return "", err
		}
		if ok {
			hi = mid
		} else {
			lo = mid
		}
	}
	tx, found, err := consumerInBlock(ctx, n.Observer, account, leaf, entry, hi)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("block %d consumed the leaf, but none of its calls on the account did", hi)
	}
	return tx, nil
}

// consumerInBlock is the transaction of block h whose call of entry on account consumed leaf: not consumed before the
// block, and the first call on the account, in block order, whose state has it consumed.
func consumerInBlock(ctx context.Context, o *midnight.Observer, account, leaf [32]byte, entry string, h uint64) (string, bool, error) {
	if h == 0 {
		return "", false, nil
	}
	before, _, err := o.ContractStateAt(ctx, account, h-1)
	if err != nil {
		return "", false, err
	}
	if before != nil {
		a, err := mnstate.DecodeAccount(before)
		if err != nil {
			return "", false, err
		}
		if a.Consumed(leaf) {
			return "", false, nil
		}
	}
	calls, _, err := o.CallsAt(ctx, h)
	if err != nil {
		return "", false, err
	}
	for _, c := range calls {
		if c.Address != account {
			continue
		}
		a, err := mnstate.DecodeAccount(c.State)
		if err != nil {
			return "", false, err
		}
		if a.Consumed(leaf) {
			if c.EntryPoint != entry {
				return "", false, fmt.Errorf("the leaf was consumed by a call of %q, not %s", c.EntryPoint, entry)
			}
			return c.TxHash, true, nil
		}
	}
	return "", false, nil
}

// =============================================================================
// execution.MidnightSettlements
// =============================================================================

func (l *Lane) entryByIntent(intentID string, chainID int64) (*entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.entries[key(intentID, chainID)]
	return e, ok
}

func (l *Lane) entryByOperation(chainID int64, op [32]byte) (*entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if e.member.ChainID == chainID && e.member.OperationID == op {
			return e, true
		}
	}
	return nil, false
}

// sameMember refuses a signed intent's member that is not this validator's queued member.
func sameMember(signed, own *consensus.MidnightMember) error {
	switch {
	case signed.Account != own.Account:
		return errors.New("the signed intent's account is not the queued member's")
	case signed.ADIHash != own.ADIHash:
		return errors.New("the signed intent's ADI is not the queued member's")
	case signed.OperationID != own.OperationID:
		return errors.New("the signed intent's operation is not the queued member's")
	case signed.Recipient != own.Recipient || signed.Token != own.Token || signed.Amount.Cmp(own.Amount) != 0:
		return errors.New("the signed intent's transfer is not the queued member's")
	case (signed.Shielded == nil) != (own.Shielded == nil) || (signed.Shielded != nil && *signed.Shielded != *own.Shielded):
		return errors.New("the signed intent's shielded recipient is not the queued member's")
	case signed.NotAfter != own.NotAfter:
		return errors.New("the signed intent's deadline is not the queued member's")
	}
	return nil
}

// VerifySettlement implements execution.MidnightSettlements.
func (l *Lane) VerifySettlement(ctx context.Context, signed *consensus.CertenIntent, chainID int64, obs *midnight.Observation) (*execution.MidnightSettlement, error) {
	if signed == nil || obs == nil {
		return nil, errors.New("no intent or observation")
	}
	e, ok := l.entryByIntent(signed.IntentID, chainID)
	if !ok {
		return nil, fmt.Errorf("intent %s's member on Midnight %d is not held by this validator", signed.IntentID, chainID)
	}
	own := e.member
	sm, err := consensus.MidnightMemberFor(signed, chainID, time.Unix(int64(own.NotBefore), 0))
	if err != nil {
		return nil, err
	}
	if err := sameMember(sm, own); err != nil {
		return nil, err
	}
	t, certified, failure := l.transferOf(own)
	if !certified || failure != "" {
		return nil, fmt.Errorf("the member's authority is not certified here: %s", failure)
	}
	leaf, err := t.Leaf()
	if err != nil {
		return nil, err
	}
	if obs.Status != "SUCCESS" {
		return nil, fmt.Errorf("transaction %s did not succeed (%s)", obs.TxHash, obs.Status)
	}
	entry := t.EntryPoint()
	var state []byte
	for _, c := range obs.Calls {
		if c.Address == own.Account && c.EntryPoint == entry {
			if a, derr := mnstate.DecodeAccount(c.State); derr == nil && a.Consumed(leaf) {
				state = c.State
				break
			}
		}
	}
	if state == nil {
		return nil, fmt.Errorf("transaction %s made no %s on account %x that consumed the member's leaf %x", obs.TxHash, entry, own.Account[:8], leaf[:8])
	}
	if _, acct, err := CheckGenuine(state); err != nil {
		return nil, err
	} else if err := CheckForMember(acct, chainID, own.ADIHash, t.AuthorityBook); err != nil {
		return nil, err
	}
	// It is THIS transaction that consumed the leaf, not one before it. Neither a network not checked yet nor a failed
	// read of the block is a verdict on the transaction: both are chain reads that did not happen, and the caller waits
	// rather than record the member as not settled.
	n, err := l.network(chainID)
	if err != nil {
		return nil, execution.ChainReadError(err)
	}
	tx, found, err := consumerInBlock(ctx, n.Observer, own.Account, leaf, entry, obs.Height)
	if err != nil {
		return nil, execution.ChainReadError(err)
	}
	if !found || !strings.EqualFold(tx, obs.TxHash) {
		return nil, fmt.Errorf("transaction %s is not the one that consumed the member's leaf", obs.TxHash)
	}
	// An unshielded user is paid by an output the chain shows. A shielded payment shows no owner or value: what proves it
	// is the leaf, consumed only by the pinned executeShielded circuit, which pays exactly its token and amount to its
	// coin key in the same transaction.
	if own.Shielded == nil && !own.Recipient.Contract {
		paid := false
		for _, o := range obs.Outputs {
			if o.Owner == own.Recipient.Address && o.Token == own.Token && o.Value.Cmp(own.Amount) == 0 {
				paid = true
				break
			}
		}
		if !paid {
			return nil, fmt.Errorf("transaction %s created no output of %s of token %x to %x", obs.TxHash, own.Amount,
				own.Token[:4], own.Recipient.Address[:8])
		}
	}
	return &execution.MidnightSettlement{Transfer: *t, Leaf: leaf, TxHash: obs.TxHash, Height: obs.Height, State: state}, nil
}

// MemberFacts implements execution.MidnightSettlements.
func (l *Lane) MemberFacts(chainID int64, operationID [32]byte) (execution.NonSettlementFacts, bool, error) {
	var f execution.NonSettlementFacts
	e, ok := l.entryByOperation(chainID, operationID)
	if !ok {
		return f, false, nil
	}
	m := e.member
	t, certified, failure := l.transferOf(m)
	if !certified {
		return f, true, errors.New("the member's intent is not quorum-certified here")
	}
	if failure != "" {
		// Its leaf cannot be stated; the facts bind the leaf, so none can be given.
		return f, true, errors.New(failure)
	}
	leaf, err := t.Leaf()
	if err != nil {
		return f, true, err
	}
	return execution.NonSettlementFacts{IntentID: m.IntentID, ChainID: chainID, OperationID: m.OperationID, Leaf: leaf,
		Deadline: time.Unix(int64(m.NotAfter), 0).UTC(), MidnightAccount: fmt.Sprintf("%x", m.Account)}, true, nil
}

// LeafAt implements execution.MidnightSettlements.
func (l *Lane) LeafAt(ctx context.Context, chainID int64, account, leaf [32]byte, height uint64) (execution.MidnightBlock, bool, error) {
	var b execution.MidnightBlock
	n, err := l.network(chainID)
	if err != nil {
		return b, false, err
	}
	if height == 0 {
		head, err := n.Observer.FinalizedHead(ctx)
		if err != nil {
			return b, false, err
		}
		height = head.Height
	}
	state, blk, err := n.Observer.ContractStateAt(ctx, account, height)
	if errors.Is(err, midnight.ErrNotFinal) {
		return b, false, fmt.Errorf("block %d: %w", height, execution.ErrNotYetFinalized)
	}
	if err != nil {
		return b, false, err
	}
	b = execution.MidnightBlock{Height: blk.Height, Hash: blk.Hash, TimeSec: blk.TimeMillis / 1000}
	if state == nil {
		return b, false, nil
	}
	a, err := mnstate.DecodeAccount(state)
	if err != nil {
		return b, false, err
	}
	return b, a.Consumed(leaf), nil
}

// NoteAttested records that a peer is running the member's proof cycle (this validator verified it), so this
// validator does not run a second one.
func (l *Lane) NoteAttested(chainID int64, operationID [32]byte) {
	e, ok := l.entryByOperation(chainID, operationID)
	if !ok {
		return
	}
	if err := l.update(e, func(e *entry) { e.peerCycle = true }); err != nil {
		l.cfg.Logf("❌ [MIDNIGHT] %s: recording a peer's proof cycle: %v", e.member, err)
	}
}

// own signature over a leaf.
func (l *Lane) sign(leaf [32]byte) (mnjubjub.Signature, error) {
	return l.cfg.Key.Sign(rand.Reader, leaf)
}
