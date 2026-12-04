// Package attest is the V1 attestation of kernel leaves (INTENT_WIRE.md section 3): each validator signs
// kernelsign.MessageFor(chainId, verifier, network, kernel, leaf) with its V1 key, peers exchange
// (txHash, legIndex, leaf, signerIndex, sig) over the validators' existing HTTP peer transport (a new route beside
// the batch attestation routes, same request/response discipline: the request carries only keys, the peer re-reads
// the transaction from its own node and signs only the leaf it derived itself), and any validator holding
// signatures above two thirds of V1's power aggregates them into the 160-byte evidence.
package attest

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"

	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// Endpoint is the peer route for kernel leaf attestation.
const Endpoint = "/api/kernel/v1/attestation"

// Partial is one validator's signature over one leg's leaf.
type Partial struct {
	TxHash      [32]byte
	LegIndex    int
	Leaf        [32]byte
	SignerIndex int
	Sig         bls.G1Affine
}

// Signer signs leaves with this validator's V1 key.
type Signer struct {
	Set   *v1set.Set
	Key   *v1set.Key
	Index int // this validator's position in the set
}

// NewSigner checks that key is the set's key for validator id.
func NewSigner(set *v1set.Set, key *v1set.Key, id string) (*Signer, error) {
	i, err := key.MatchesSet(set, id)
	if err != nil {
		return nil, err
	}
	return &Signer{Set: set, Key: key, Index: i}, nil
}

// SignLeg signs a certified leg. Only a leg in state certifying is signed.
func (s *Signer) SignLeg(txHash [32]byte, l intents.LegResult) (*Partial, error) {
	if l.State != intents.StateCertifying {
		return nil, fmt.Errorf("leg %d is %s, not certifying", l.Index, l.State)
	}
	msg := s.Set.Message(l.Chain, l.Leg.Kernel, l.Leaf)
	sig, err := s.Key.Sign(msg)
	if err != nil {
		return nil, err
	}
	return &Partial{TxHash: txHash, LegIndex: l.Index, Leaf: l.Leaf, SignerIndex: s.Index, Sig: sig}, nil
}

// LegKey names one leg.
type LegKey struct {
	TxHash   [32]byte
	LegIndex int
}

// Aggregator collects partials for legs this validator certified itself and builds the evidence when the
// signers hold strictly more than two thirds of the power.
type Aggregator struct {
	Set *v1set.Set

	mu   sync.Mutex
	legs map[LegKey]*legSigs
}

type legSigs struct {
	leaf   [32]byte
	msg    [32]byte
	byIdx  map[int]bls.G1Affine
	chain  v1set.Chain
	kernel [20]byte
}

func NewAggregator(set *v1set.Set) *Aggregator {
	return &Aggregator{Set: set, legs: map[LegKey]*legSigs{}}
}

// Expect registers a leg this validator certified: only partials over this leaf, from set members, whose
// signature verifies on this leg's message, are kept.
func (a *Aggregator) Expect(txHash [32]byte, l intents.LegResult) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := LegKey{txHash, l.Index}
	if _, ok := a.legs[k]; ok {
		return
	}
	a.legs[k] = &legSigs{leaf: l.Leaf, msg: a.Set.Message(l.Chain, l.Leg.Kernel, l.Leaf), byIdx: map[int]bls.G1Affine{},
		chain: l.Chain, kernel: l.Leg.Kernel}
}

// Forget drops a leg (terminal).
func (a *Aggregator) Forget(k LegKey) {
	a.mu.Lock()
	delete(a.legs, k)
	a.mu.Unlock()
}

var (
	ErrUnexpectedLeg = errors.New("kernel attest: no such certified leg")
	ErrLeafMismatch  = errors.New("kernel attest: partial is over another leaf")
	ErrBadSigner     = errors.New("kernel attest: signer index is not in the set")
	ErrBadSignature  = errors.New("kernel attest: signature does not verify for its signer")
)

// Add verifies and keeps one partial.
func (a *Aggregator) Add(p Partial) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	ls, ok := a.legs[LegKey{p.TxHash, p.LegIndex}]
	if !ok {
		return ErrUnexpectedLeg
	}
	if p.Leaf != ls.leaf {
		return ErrLeafMismatch
	}
	if p.SignerIndex < 0 || p.SignerIndex >= len(a.Set.Validators) {
		return ErrBadSigner
	}
	if !v1set.VerifyOne(a.Set.Validators[p.SignerIndex].Key, ls.msg, p.Sig) {
		return ErrBadSignature
	}
	ls.byIdx[p.SignerIndex] = p.Sig
	return nil
}

// Signers is the sorted signer indexes held for a leg.
func (a *Aggregator) Signers(k LegKey) []int {
	a.mu.Lock()
	defer a.mu.Unlock()
	ls, ok := a.legs[k]
	if !ok {
		return nil
	}
	out := make([]int, 0, len(ls.byIdx))
	for i := range ls.byIdx {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

// ErrNoQuorum means the signatures held do not reach strictly more than two thirds of the power.
var ErrNoQuorum = errors.New("kernel attest: signatures held are not above two thirds of V1's power")

// Evidence aggregates the leg's signatures into the 160-byte evidence once they are above two thirds of the power.
// The aggregate is verified against the signers' keys before it is returned.
func (a *Aggregator) Evidence(k LegKey) ([]byte, error) {
	a.mu.Lock()
	ls, ok := a.legs[k]
	if !ok {
		a.mu.Unlock()
		return nil, ErrUnexpectedLeg
	}
	idx := make([]int, 0, len(ls.byIdx))
	for i := range ls.byIdx {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	sigs := make([]bls.G1Affine, len(idx))
	keys := make([]bls.G2Affine, len(idx))
	for j, i := range idx {
		sigs[j] = ls.byIdx[i]
		keys[j] = a.Set.Validators[i].Key
	}
	msg := ls.msg
	a.mu.Unlock()
	if !a.Set.Quorum(idx) {
		return nil, ErrNoQuorum
	}
	agg := kernelsign.Aggregate(sigs)
	if !kernelsign.Verify(keys, msg, agg) {
		return nil, errors.New("kernel attest: the aggregate does not verify")
	}
	return kernelsign.Evidence(idx, agg)
}

// ---------------------------------------------------------------- wire

// Request asks a peer to sign one leg. It carries only what names the transaction: the peer reads the transaction
// and the account from its own node and signs the leaf it derives, never the requester's.
type Request struct {
	TxHash         string `json:"txHash"`
	Principal      string `json:"principal"`
	Partition      string `json:"partition"`
	PartitionBlock int64  `json:"partitionBlock"`
	LegIndex       int    `json:"legIndex"`
	// Leaf is the requester's leaf, compared with the peer's own; a mismatch is refused and reported.
	Leaf string `json:"leaf"`
}

// Response codes.
const (
	CodeSigned       = "signed"
	CodeNotReady     = "not_ready"     // the peer could not finish reading now; retry
	CodeRefused      = "refused"       // the peer refuses the transaction (Error carries the kernel_rule reason)
	CodeNotCertified = "not_certified" // the leg is not in state certifying at the peer (expired, unserved, no such leg)
	CodeLeafMismatch = "leaf_mismatch" // the peer derived a different leaf
	CodeBadRequest   = "bad_request"
	CodeNoKey        = "no_key" // this peer holds no V1 key
)

// Response is the tuple INTENT_WIRE names, plus a code.
type Response struct {
	TxHash      string `json:"txHash"`
	LegIndex    int    `json:"legIndex"`
	Leaf        string `json:"leaf,omitempty"`
	SignerIndex int    `json:"signerIndex"`
	Signature   string `json:"signature,omitempty"` // EIP-2537 G1, 128 bytes hex
	Code        string `json:"code"`
	Error       string `json:"error,omitempty"`
}

// ToPartial decodes a signed response.
func (r *Response) ToPartial() (*Partial, error) {
	if r.Code != CodeSigned {
		return nil, fmt.Errorf("response is %s: %s", r.Code, r.Error)
	}
	h, err := hex32(r.TxHash)
	if err != nil {
		return nil, err
	}
	leaf, err := hex32(r.Leaf)
	if err != nil {
		return nil, err
	}
	sb, err := hex.DecodeString(strings.TrimPrefix(r.Signature, "0x"))
	if err != nil {
		return nil, err
	}
	sig, err := v1set.DecodeG1(sb)
	if err != nil {
		return nil, err
	}
	return &Partial{TxHash: h, LegIndex: r.LegIndex, Leaf: leaf, SignerIndex: r.SignerIndex, Sig: sig}, nil
}

// FromPartial encodes a partial as a signed response.
func FromPartial(p *Partial) *Response {
	return &Response{
		TxHash: hex.EncodeToString(p.TxHash[:]), LegIndex: p.LegIndex, Leaf: hex.EncodeToString(p.Leaf[:]),
		SignerIndex: p.SignerIndex, Signature: hex.EncodeToString(kernelsign.EncodeG1(p.Sig)), Code: CodeSigned,
	}
}

func hex32(s string) (o [32]byte, err error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return o, fmt.Errorf("not 32 bytes of hex")
	}
	copy(o[:], b)
	return o, nil
}

// ChainKey is a leg's chain id as a decimal string (for logs and keys).
func ChainKey(id *big.Int) string { return id.String() }
