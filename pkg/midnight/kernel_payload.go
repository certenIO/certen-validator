// Copyright 2026 Certen Protocol

package midnight

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// The payload item of a Midnight kernel leg (MIDNIGHT-KERNEL.md 2.2): 32-byte big-endian words.
//
//	0 magic "CERTEN-MN-PAYLOAD" then zero bytes
//	1 version 1
//	2 the kernel's full 32-byte address (its last 20 bytes are the leg's kernel word)
//	3 kind: 1 EXECUTE, 2 CONTROL (the leg's)
//	EXECUTE: tag, color, amount (low 16 bytes), recipient kind (0 user, 1 contract), recipient, coinKey, encKey
//	CONTROL: salt, op count m (0..4), m × (op, id), then, when the first op adds, the added record:
//	         8 × (key x, key y), 8 powers, threshold
//
// Exactly that many words, every value in range; anything else yields no leaf.

// KernelPayloadMagic is word 0 of a Midnight kernel payload item.
const KernelPayloadMagic = "CERTEN-MN-PAYLOAD"

// KernelPayloadVersion is word 1.
const KernelPayloadVersion = 1

// Kernel leg kinds (the index's).
const (
	KindExecute = 1
	KindControl = 2
)

// recordWords is the length of a verifier record in the payload.
const recordWords = 2*Slots + Slots + 1

// KernelPayload is a decoded payload item.
type KernelPayload struct {
	Address [32]byte
	Kind    uint8
	// EXECUTE.
	Payment *Payment
	// CONTROL.
	Control *ControlBody
	Added   VerifierRecord // the empty record unless Control.Ops[0] adds
}

// ErrKernelPayload: the payload item is not a Midnight kernel payload the leg may carry.
var ErrKernelPayload = errors.New("midnight kernel payload")

func payloadErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrKernelPayload, fmt.Sprintf(format, a...))
}

// DecodeKernelPayload decodes item for a leg of kind kind on network whose index kernel word is kernel20. It checks
// everything the kernel would refuse in the payload itself: the payment (Payment.Check), and for a control list one
// encoding per list, ops 1 or 2 with non-zero distinct ids, an add only as the first op, the added record valid
// (VerifierRecord.Check) and its id the op's.
func DecodeKernelPayload(item []byte, kind uint8, kernel20 [20]byte, network uint64) (*KernelPayload, error) {
	if len(item)%32 != 0 || len(item) < 4*32 {
		return nil, payloadErr("%d bytes is not a whole number of words, at least 4", len(item))
	}
	w := func(i int) []byte { return item[32*i : 32*i+32] }
	n := len(item) / 32
	var magic [32]byte
	copy(magic[:], KernelPayloadMagic)
	if [32]byte(w(0)) != magic {
		return nil, payloadErr("word 0 is not the magic")
	}
	if v, ok := small(w(1), 8); !ok || v != KernelPayloadVersion {
		return nil, payloadErr("version is not %d", KernelPayloadVersion)
	}
	p := &KernelPayload{Address: [32]byte(w(2)), Added: EmptyRecord()}
	if [20]byte(p.Address[12:]) != kernel20 {
		return nil, payloadErr("the kernel address does not end in the leg's kernel word")
	}
	k, ok := small(w(3), 1)
	if !ok || k != uint64(kind) || (k != KindExecute && k != KindControl) {
		return nil, payloadErr("kind is not the leg's (%d)", kind)
	}
	p.Kind = uint8(k)
	if p.Kind == KindExecute {
		if n != 11 {
			return nil, payloadErr("an EXECUTE payload is 11 words, not %d", n)
		}
		tag, ok := small(w(4), 1)
		if !ok {
			return nil, payloadErr("tag out of range")
		}
		amt := w(6)
		if !allZero(amt[:16]) {
			return nil, payloadErr("amount past 128 bits")
		}
		rk, ok := small(w(7), 1)
		if !ok || rk > 1 {
			return nil, payloadErr("recipient kind out of range")
		}
		pay := &Payment{Tag: uint8(tag), Color: [32]byte(w(5)), Amount: new(big.Int).SetBytes(amt[16:]),
			Recipient: Recipient{Contract: rk == 1, Address: [32]byte(w(8))}, CoinKey: [32]byte(w(9)), EncKey: [32]byte(w(10))}
		if pay.Tag == PaymentShielded && pay.Recipient.Contract {
			return nil, payloadErr("a shielded payment names no recipient kind")
		}
		// Midnight credits a contract's unshielded balance only when that contract's own circuit receives the tokens
		// in the same transaction, which a kernel call alone never does: the ledger refuses every such execute
		// (midnight repo deploy/account-e2e.mjs; the account lane refuses them at admission the same way).
		if pay.Recipient.Contract {
			return nil, payloadErr("an unshielded payment to a contract cannot execute on Midnight")
		}
		if err := pay.Check(); err != nil {
			return nil, payloadErr("%v", err)
		}
		p.Payment = pay
		return p, nil
	}
	if n < 6 {
		return nil, payloadErr("a CONTROL payload is at least 6 words")
	}
	m, ok := small(w(5), 1)
	if !ok || m > KernelOps {
		return nil, payloadErr("op count out of range")
	}
	cb := &ControlBody{Salt: [32]byte(w(4))}
	want := 6 + 2*int(m)
	if n < want { // before the ops are read: anybody can write such a payload
		return nil, payloadErr("a CONTROL payload with %d ops is at least %d words, not %d", m, want, n)
	}
	seen := map[[32]byte]bool{}
	for i := 0; i < int(m); i++ {
		op, ok := small(w(6+2*i), 1)
		if !ok || (uint8(op) != OpAdd && uint8(op) != OpRemove) {
			return nil, payloadErr("op %d is neither add nor remove", i)
		}
		if uint8(op) == OpAdd && i != 0 {
			return nil, payloadErr("only the first op may add")
		}
		id := [32]byte(w(7 + 2*i))
		if id == ([32]byte{}) || seen[id] {
			return nil, payloadErr("op %d names a zero or repeated id", i)
		}
		seen[id] = true
		cb.Ops[i] = OpID{Op: uint8(op), ID: id}
	}
	adds := m > 0 && cb.Ops[0].Op == OpAdd
	if adds {
		want += recordWords
	}
	if n != want {
		return nil, payloadErr("this CONTROL payload is %d words, not %d", want, n)
	}
	if adds {
		base := 6 + 2*int(m)
		var r VerifierRecord
		for i := 0; i < Slots; i++ {
			x, err := fieldWord(w(base + 2*i))
			if err != nil {
				return nil, err
			}
			y, err := fieldWord(w(base + 2*i + 1))
			if err != nil {
				return nil, err
			}
			r.Keys[i] = mnjubjub.Point{X: x, Y: y}
			pw, ok := small(w(base+2*Slots+i), 2)
			if !ok {
				return nil, payloadErr("power %d out of range", i)
			}
			r.Powers[i] = uint16(pw)
		}
		t, ok := small(w(base+3*Slots), 4)
		if !ok {
			return nil, payloadErr("threshold out of range")
		}
		r.Threshold = uint32(t)
		if err := r.Check(); err != nil {
			return nil, payloadErr("%v", err)
		}
		if r.ID(network) != cb.Ops[0].ID {
			return nil, payloadErr("the added record's id is not the op's")
		}
		p.Added = r
	}
	p.Control = cb
	return p, nil
}

// Body is the leaf's body: paymentBodyOf or controlBodyOf.
func (p *KernelPayload) Body() [32]byte {
	if p.Kind == KindExecute {
		return p.Payment.body()
	}
	return p.Control.Body()
}

// Check is the kernel's assertValidRecord, plus every key on the curve: every slot with power has a key other than
// (0, 0); the threshold is positive, at most the total power and at least two thirds of it.
func (r *VerifierRecord) Check() error {
	total := uint64(0)
	for i := 0; i < Slots; i++ {
		if !r.Keys[i].IsOnCurve() {
			return fmt.Errorf("key %d is not a JubJub point", i)
		}
		if r.Powers[i] != 0 && r.Keys[i].X.IsZero() && r.Keys[i].Y.IsZero() {
			return fmt.Errorf("slot %d has power and no key", i)
		}
		total += uint64(r.Powers[i])
	}
	t := uint64(r.Threshold)
	switch {
	case t == 0:
		return errors.New("threshold must be positive")
	case t > total:
		return errors.New("threshold exceeds the record's power")
	case 3*t < 2*total:
		return errors.New("threshold below two thirds of the record's power")
	}
	return nil
}

// SignedPower is the power of the slots whose signature verifies on leaf (the kernel's signedPower).
func (r *VerifierRecord) SignedPower(leaf [32]byte, sigs [Slots]*mnjubjub.Signature) uint64 {
	msg := Message(leaf)
	total := uint64(0)
	for i, s := range sigs {
		if s != nil && r.Powers[i] != 0 && mnjubjub.Verify(&r.Keys[i], msg, s) {
			total += uint64(r.Powers[i])
		}
	}
	return total
}

// small reads a big-endian word whose value fits in size bytes.
func small(word []byte, size int) (uint64, bool) {
	if !allZero(word[:32-size]) {
		return 0, false
	}
	v := uint64(0)
	for _, b := range word[32-size:] {
		v = v<<8 | uint64(b)
	}
	return v, true
}

// fieldWord reads a canonical big-endian field element.
func fieldWord(word []byte) (fr.Element, error) {
	var e fr.Element
	if err := e.SetBytesCanonical(word); err != nil {
		return e, payloadErr("a key coordinate is not a canonical field element")
	}
	return e, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// Encode is the payload item's bytes (the inverse of DecodeKernelPayload). A control payload carries the added record
// only when its first op adds.
func (p *KernelPayload) Encode() []byte {
	var out []byte
	word := func(b []byte) {
		var w [32]byte
		copy(w[32-len(b):], b)
		out = append(out, w[:]...)
	}
	num := func(v uint64) { word(new(big.Int).SetUint64(v).Bytes()) }
	var magic [32]byte
	copy(magic[:], KernelPayloadMagic)
	out = append(out, magic[:]...)
	num(KernelPayloadVersion)
	word(p.Address[:])
	num(uint64(p.Kind))
	if p.Kind == KindExecute {
		pay := p.Payment
		num(uint64(pay.Tag))
		word(pay.Color[:])
		word(pay.Amount.Bytes())
		if pay.Recipient.Contract {
			num(1)
		} else {
			num(0)
		}
		word(pay.Recipient.Address[:])
		word(pay.CoinKey[:])
		word(pay.EncKey[:])
		return out
	}
	word(p.Control.Salt[:])
	m := 0
	for m < KernelOps && p.Control.Ops[m].Op != OpNone {
		m++
	}
	num(uint64(m))
	for i := 0; i < m; i++ {
		num(uint64(p.Control.Ops[i].Op))
		word(p.Control.Ops[i].ID[:])
	}
	if m > 0 && p.Control.Ops[0].Op == OpAdd {
		for i := 0; i < Slots; i++ {
			x, y := p.Added.Keys[i].X.Bytes(), p.Added.Keys[i].Y.Bytes()
			word(x[:])
			word(y[:])
		}
		for i := 0; i < Slots; i++ {
			num(uint64(p.Added.Powers[i]))
		}
		num(uint64(p.Added.Threshold))
	}
	return out
}
