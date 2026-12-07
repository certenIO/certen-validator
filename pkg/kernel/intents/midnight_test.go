package intents

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
	"github.com/certen/independant-validator/pkg/midnight"
)

type fakeMidnight struct {
	k     *MidnightKernel
	err   error
	calls int
}

func (f *fakeMidnight) GenuineKernel(_ context.Context, chainID uint64, _ [32]byte) (*MidnightKernel, error) {
	f.calls++
	if chainID != 6436001 {
		return nil, fmt.Errorf("asked for network %d", chainID)
	}
	return f.k, f.err
}

func mnAddress() (a [32]byte) {
	b, _ := hex.DecodeString(v1settest.MidnightKernel)
	copy(a[:], b)
	return
}

// mnFixture is an intent with one EXECUTE leg on Midnight Preview, from the fixture's principal, and a genuine kernel
// that names that principal and holds the set's record in slot 1.
func mnFixture(t *testing.T, mut func(fx *fixture, p *midnight.KernelPayload)) (*fixture, *fakeMidnight) {
	t.Helper()
	var reader *fakeMidnight
	fx := newFixture(t, func(fx *fixture) {
		set, _, _ := v1settest.MidnightSet([]uint64{1, 1, 1}, 4, 3)
		fx.set = set
		addr := mnAddress()
		p := &midnight.KernelPayload{Address: addr, Kind: midnight.KindExecute, Payment: &midnight.Payment{Tag: midnight.PaymentUnshielded,
			Color: [32]byte{1}, Amount: big.NewInt(40), Recipient: midnight.Recipient{Address: [32]byte{0x77}}}}
		if mut != nil {
			mut(fx, p)
		}
		fx.payload = [][]byte{p.Encode()}
		fx.legs[0].ChainID = big.NewInt(6436001)
		fx.legs[0].Kernel = [20]byte(addr[12:])
		fx.legs[0].PayloadHash = derivation.Keccak(fx.payload[0])
		id, _ := derivation.PrincipalAccountID(v1settest.Principal)
		n, _ := set.ServesMidnight(big.NewInt(6436001))
		reader = &fakeMidnight{k: &MidnightKernel{PrincipalHash: id, ControlHash: [32]byte{0xcc}, VerifierIDs: [4][32]byte{{1}, n.RecordID}}}
	})
	return fx, reader
}

func (fx *fixture) observeWith(t *testing.T, r MidnightReader) (*Certified, error) {
	t.Helper()
	o := &Observer{Node: fx.node, Set: fx.set}
	if r != nil {
		o.Midnight = r
	}
	return o.Observe(context.Background(), fx.cand)
}

func TestAMidnightLegIsCertifiedWithTheMidnightLeaf(t *testing.T) {
	fx, r := mnFixture(t, nil)
	c, err := fx.observeWith(t, r)
	if err != nil || c.Refusal != "" || len(c.Legs) != 1 {
		t.Fatalf("err %v refusal %q legs %d", err, c.Refusal, len(c.Legs))
	}
	l := c.Legs[0]
	if l.State != StateCertifying || l.Midnight == nil || l.Midnight.Slot != 1 {
		t.Fatalf("leg %+v", l)
	}
	id, _ := derivation.PrincipalAccountID(v1settest.Principal)
	want := midnight.KernelLeaf{DerivationVersion: 1, ChainID: 6436001, Kernel: mnAddress(), SourceHash: id, Kind: 1,
		PayloadHash: fx.legs[0].PayloadHash, TxHash: fx.cand.TxHash, Epoch: fx.legs[0].Epoch, NotBefore: fx.legs[0].NotBefore,
		NotAfter: fx.legs[0].NotAfter, Body: l.Midnight.Payload.Body()}
	if l.Leaf != want.Leaf() {
		t.Fatal("the leaf is not the Midnight kernel's")
	}
	if l.Leaf == derivation.Leaf(fx.legs[0], id, fx.cand.TxHash) {
		t.Fatal("the leaf is the EVM leaf")
	}
	if pb, _ := l.Midnight.Payload.Payment.Body(); pb != l.Midnight.Payload.Body() {
		t.Fatal("payload body")
	}
}

func TestAMidnightLegWithoutAReaderIsIgnored(t *testing.T) {
	fx, _ := mnFixture(t, nil)
	c, err := fx.observeWith(t, nil)
	if err != nil || c.Refusal != "" || len(c.Legs) != 0 || c.Ignored != 1 {
		t.Fatalf("err %v legs %d ignored %d", err, len(c.Legs), c.Ignored)
	}
}

func TestMidnightLegsTheKernelCannotTakeAreRefused(t *testing.T) {
	cases := map[string]struct {
		mut  func(fx *fixture, p *midnight.KernelPayload)
		read func(r *fakeMidnight)
		rule string
	}{
		"a payload of another kernel": {mut: func(_ *fixture, p *midnight.KernelPayload) { p.Address[31] ^= 1 }, rule: RulePayload},
		"a zero payment":              {mut: func(_ *fixture, p *midnight.KernelPayload) { p.Payment.Amount = new(big.Int) }, rule: RulePayload},
		"a kernel that is not genuine": {read: func(r *fakeMidnight) {
			r.k, r.err = nil, fmt.Errorf("%w: it is upgradable", midnight.ErrNotGenuine)
		}, rule: RuleGenuine},
		"a kernel of another principal": {read: func(r *fakeMidnight) { r.k.PrincipalHash = [32]byte{1} }, rule: RuleGenuine},
		"a kernel without the record":   {read: func(r *fakeMidnight) { r.k.VerifierIDs[1] = [32]byte{2} }, rule: RuleGenuine},
	}
	for name, c := range cases {
		fx, r := mnFixture(t, c.mut)
		if c.read != nil {
			c.read(r)
		}
		got, err := fx.observeWith(t, r)
		if err != nil || got.Refusal != "" || len(got.Legs) != 1 {
			t.Fatalf("%s: err %v refusal %q", name, err, got.Refusal)
		}
		l := got.Legs[0]
		if l.State != StateRefused || !strings.HasPrefix(l.Reason, "kernel_rule:"+c.rule+":") || l.Midnight != nil {
			t.Fatalf("%s: %s %s", name, l.State, l.Reason)
		}
	}
}

func TestAControlLegNeedsTheKernelsControlAccount(t *testing.T) {
	fx, r := mnFixture(t, func(fx *fixture, p *midnight.KernelPayload) {
		fx.legs[0].Kind = derivation.KindControl
		p.Kind, p.Payment = midnight.KindControl, nil
		p.Control, p.Added = &midnight.ControlBody{Salt: [32]byte{5}}, midnight.EmptyRecord()
	})
	c, err := fx.observeWith(t, r)
	if err != nil || len(c.Legs) != 1 {
		t.Fatalf("err %v refusal %q", err, c.Refusal)
	}
	if c.Legs[0].State != StateRefused || !strings.Contains(c.Legs[0].Reason, RuleGenuine) {
		t.Fatalf("control leg against the principal account: %s %s", c.Legs[0].State, c.Legs[0].Reason)
	}
	r.k.ControlHash = r.k.PrincipalHash // the control account is the transaction's principal
	if c, _ = fx.observeWith(t, r); c.Legs[0].State != StateCertifying {
		t.Fatalf("control leg: %s %s", c.Legs[0].State, c.Legs[0].Reason)
	}
}

func TestAMidnightReadThatFailsIsRetriedNotRefused(t *testing.T) {
	fx, r := mnFixture(t, nil)
	r.k, r.err = nil, errors.New("indexer did not answer")
	if _, err := fx.observeWith(t, r); !errors.Is(err, ErrTransient) {
		t.Fatalf("err %v", err)
	}
}

func TestALegWhoseKernelNeverAppearedWaitsThenExpires(t *testing.T) {
	fx, r := mnFixture(t, nil)
	notAfter := fx.legs[0].NotAfter
	r.k = nil
	r.err = &NoKernelYet{Address: mnAddress(), Height: 9, HeadTime: notAfter}
	if _, err := fx.observeWith(t, r); !errors.Is(err, ErrTransient) {
		t.Fatalf("no kernel yet, inside the window: err %v", err)
	}
	r.err = &NoKernelYet{Address: mnAddress(), Height: 10, HeadTime: notAfter + 1}
	c, err := fx.observeWith(t, r)
	if err != nil || len(c.Legs) != 1 || c.Legs[0].State != StateExpired || c.Legs[0].Reason != ReasonWindowPassed {
		t.Fatalf("no kernel by the window's end: %+v err %v", c, err)
	}
	if c.Legs[0].Leaf == ([32]byte{}) {
		t.Fatal("the expired leg carries no leaf")
	}
}

func TestALegWaitingOnAnotherWhoseKernelNeverAppearedExpiresAfterTxUnused(t *testing.T) {
	fx, r := mnFixture(t, func(fx *fixture, _ *midnight.KernelPayload) { fx.legs[0].AfterTx = [32]byte{0xaf} })
	r.k, r.err = nil, &NoKernelYet{Address: mnAddress(), Height: 10, HeadTime: fx.legs[0].NotAfter + 1}
	c, err := fx.observeWith(t, r)
	if err != nil || len(c.Legs) != 1 || c.Legs[0].State != StateExpired || c.Legs[0].Reason != ReasonAfterTxUnused {
		t.Fatalf("%+v err %v", c, err)
	}
}

var _ = v1set.Chain{}
