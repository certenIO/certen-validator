package attest

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/intents"
	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
)

var txHash = [32]byte{0x42}

func leg(set *v1set.Set, leaf [32]byte) intents.LegResult {
	chain := set.Chains[v1settest.ChainID]
	var k [20]byte
	b, _ := hex.DecodeString(strings.TrimPrefix(v1settest.Kernel, "0x"))
	copy(k[:], b)
	return intents.LegResult{Index: 0, Leaf: leaf, Chain: chain, State: intents.StateCertifying,
		Leg: derivation.Leg{ChainID: chain.ChainID, Kernel: k, Kind: derivation.KindExecute}}
}

func signers(t *testing.T, set *v1set.Set, keys []*v1set.Key) []*Signer {
	out := make([]*Signer, len(keys))
	for i, k := range keys {
		s, err := NewSigner(set, k, set.Validators[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = s
	}
	return out
}

// decodeEvidence reads the evidence back and verifies it as VerifierV1 would: bitmap, power above two thirds,
// aggregate signature against the sum of the named keys.
func verifyEvidence(t *testing.T, set *v1set.Set, l intents.LegResult, ev []byte) bool {
	t.Helper()
	if len(ev) != 160 {
		t.Fatalf("evidence is %d bytes", len(ev))
	}
	bm := new(big.Int).SetBytes(ev[:32])
	var idx []int
	var keys []bls.G2Affine
	for i := range set.Validators {
		if bm.Bit(i) == 1 {
			idx = append(idx, i)
			keys = append(keys, set.Validators[i].Key)
		}
	}
	sig, err := v1set.DecodeG1(ev[32:])
	if err != nil {
		t.Fatal(err)
	}
	return set.Quorum(idx) && kernelsign.Verify(keys, set.Message(l.Chain, l.Leg.Kernel, l.Leaf), sig)
}

func TestAggregationHitsAndMissesTwoThirdsWithWeightedPowers(t *testing.T) {
	set, keys := v1settest.Set([]uint64{5, 1, 1, 1}) // total 8
	ss := signers(t, set, keys)
	l := leg(set, [32]byte{7})
	k := LegKey{txHash, 0}

	agg := NewAggregator(set)
	agg.Expect(txHash, l)
	for _, i := range []int{1, 2, 3} { // power 3 of 8
		p, err := ss[i].SignLeg(txHash, l)
		if err != nil {
			t.Fatal(err)
		}
		if err := agg.Add(*p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := agg.Evidence(k); !errors.Is(err, ErrNoQuorum) {
		t.Fatalf("three light validators made evidence: %v", err)
	}
	p0, _ := ss[0].SignLeg(txHash, l)
	if err := agg.Add(*p0); err != nil {
		t.Fatal(err)
	}
	ev, err := agg.Evidence(k)
	if err != nil {
		t.Fatal(err)
	}
	if !verifyEvidence(t, set, l, ev) {
		t.Fatal("evidence does not verify")
	}
	if got := agg.Signers(k); len(got) != 4 {
		t.Fatalf("signers %v", got)
	}

	// The heavy validator plus one light: 6 of 8 > 2/3.
	agg2 := NewAggregator(set)
	agg2.Expect(txHash, l)
	p1, _ := ss[1].SignLeg(txHash, l)
	_ = agg2.Add(*p0)
	if _, err := agg2.Evidence(k); !errors.Is(err, ErrNoQuorum) {
		t.Fatal("5 of 8 is not above two thirds")
	}
	_ = agg2.Add(*p1)
	ev2, err := agg2.Evidence(k)
	if err != nil || !verifyEvidence(t, set, l, ev2) {
		t.Fatalf("5+1 of 8: %v", err)
	}
	if ev2[31] != 0b11 {
		t.Fatalf("bitmap %x", ev2[:32])
	}
}

func TestAggregatorRefusesBadPartials(t *testing.T) {
	set, keys := v1settest.Set([]uint64{1, 1, 1})
	ss := signers(t, set, keys)
	l := leg(set, [32]byte{7})
	agg := NewAggregator(set)
	agg.Expect(txHash, l)

	p, _ := ss[0].SignLeg(txHash, l)
	wrongSigner := *p
	wrongSigner.SignerIndex = 1
	if err := agg.Add(wrongSigner); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("signature credited to another validator: %v", err)
	}
	other := leg(set, [32]byte{8})
	po, _ := ss[1].SignLeg(txHash, other)
	if err := agg.Add(*po); !errors.Is(err, ErrLeafMismatch) {
		t.Fatalf("other leaf: %v", err)
	}
	// A signature over the right leaf but for another chain's verifier is not this leg's message.
	l2 := l
	l2.Chain.Verifier = [20]byte{0xaa}
	pc, _ := ss[1].SignLeg(txHash, l2)
	if err := agg.Add(*pc); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("other verifier: %v", err)
	}
	out := *p
	out.SignerIndex = 7
	if err := agg.Add(out); !errors.Is(err, ErrBadSigner) {
		t.Fatalf("index outside the set: %v", err)
	}
	unk := *p
	unk.LegIndex = 3
	if err := agg.Add(unk); !errors.Is(err, ErrUnexpectedLeg) {
		t.Fatalf("unknown leg: %v", err)
	}
	expired := l
	expired.State = intents.StateExpired
	if _, err := ss[0].SignLeg(txHash, expired); err == nil {
		t.Fatal("signed an expired leg")
	}
}

type fakeCertifier struct {
	c     *intents.Certified
	err   error
	calls int
}

func (f *fakeCertifier) Observe(context.Context, intents.Candidate) (*intents.Certified, error) {
	f.calls++
	return f.c, f.err
}

func TestPeerExchangeOverHTTP(t *testing.T) {
	set, keys := v1settest.Set([]uint64{1, 1, 1, 1})
	ss := signers(t, set, keys)
	l := leg(set, [32]byte{9})
	cert := &intents.Certified{TxHash: txHash, Legs: []intents.LegResult{l}}

	var peers []string
	for i := 1; i < 4; i++ {
		h := &PeerHandler{Certifier: &fakeCertifier{c: cert}, Signer: ss[i]}
		mux := http.NewServeMux()
		mux.Handle(Endpoint, h)
		srv := httptest.NewServer(mux)
		defer srv.Close()
		peers = append(peers, srv.URL)
	}
	// One peer without a key and one that is down.
	noKey := httptest.NewServer(&PeerHandler{Certifier: &fakeCertifier{c: cert}})
	defer noKey.Close()
	peers = append(peers, noKey.URL, "http://127.0.0.1:1")

	req := &Request{TxHash: hex.EncodeToString(txHash[:]), Principal: v1settest.Principal, Partition: "bvn1",
		PartitionBlock: 101, LegIndex: 0, Leaf: hex.EncodeToString(l.Leaf[:])}
	resps := Collect(context.Background(), nil, peers, req)
	agg := NewAggregator(set)
	agg.Expect(txHash, l)
	own, _ := ss[0].SignLeg(txHash, l)
	_ = agg.Add(*own)
	signed := 0
	for _, r := range resps {
		if r.Code == CodeNoKey {
			continue
		}
		p, err := r.ToPartial()
		if err != nil {
			t.Fatalf("%+v: %v", r, err)
		}
		if err := agg.Add(*p); err != nil {
			t.Fatal(err)
		}
		signed++
	}
	if signed != 3 {
		t.Fatalf("%d peers signed", signed)
	}
	ev, err := agg.Evidence(LegKey{txHash, 0})
	if err != nil || !verifyEvidence(t, set, l, ev) {
		t.Fatalf("evidence: %v", err)
	}
}

func TestPeerHandlerRefusals(t *testing.T) {
	set, keys := v1settest.Set([]uint64{1, 1, 1})
	ss := signers(t, set, keys)
	l := leg(set, [32]byte{9})
	base := &Request{TxHash: hex.EncodeToString(txHash[:]), Principal: v1settest.Principal, Partition: "bvn1",
		LegIndex: 0, Leaf: hex.EncodeToString(l.Leaf[:])}

	mismatch := *base
	mismatch.Leaf = hex.EncodeToString(make([]byte, 32))
	h := &PeerHandler{Certifier: &fakeCertifier{c: &intents.Certified{Legs: []intents.LegResult{l}}}, Signer: ss[1]}
	if r := h.Handle(context.Background(), &mismatch); r.Code != CodeLeafMismatch {
		t.Fatalf("%+v", r)
	}
	refused := &PeerHandler{Certifier: &fakeCertifier{c: &intents.Certified{Refusal: "kernel_rule:D-7: x"}}, Signer: ss[1]}
	if r := refused.Handle(context.Background(), base); r.Code != CodeRefused || r.Error != "kernel_rule:D-7: x" {
		t.Fatalf("%+v", r)
	}
	notReady := &PeerHandler{Certifier: &fakeCertifier{err: intents.ErrTransient}, Signer: ss[1]}
	if r := notReady.Handle(context.Background(), base); r.Code != CodeNotReady {
		t.Fatalf("%+v", r)
	}
	exp := l
	exp.State, exp.Reason = intents.StateExpired, intents.ReasonExecutedAfterWindow
	expired := &PeerHandler{Certifier: &fakeCertifier{c: &intents.Certified{Legs: []intents.LegResult{exp}}}, Signer: ss[1]}
	if r := expired.Handle(context.Background(), base); r.Code != CodeNotCertified {
		t.Fatalf("%+v", r)
	}
	other := *base
	other.LegIndex = 2
	if r := h.Handle(context.Background(), &other); r.Code != CodeNotCertified {
		t.Fatalf("%+v", r)
	}
	bad := *base
	bad.TxHash = "zz"
	if r := h.Handle(context.Background(), &bad); r.Code != CodeBadRequest {
		t.Fatalf("%+v", r)
	}
	// A certification is cached; a refusal is not.
	fc := &fakeCertifier{c: &intents.Certified{Legs: []intents.LegResult{l}}}
	hc := &PeerHandler{Certifier: fc, Signer: ss[2]}
	hc.Handle(context.Background(), base)
	hc.Handle(context.Background(), base)
	if fc.calls != 1 {
		t.Fatalf("certification read %d times", fc.calls)
	}
}
