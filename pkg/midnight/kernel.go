// Copyright 2026 Certen Protocol

package midnight

// This file computes the hashes of the CERTEN kernel on Midnight (midnight/contracts/certen_kernel.compact,
// docs/design/MIDNIGHT-KERNEL.md) exactly as its pure circuits do: the leaf (kernelLeafOf), a payment's body
// (paymentBodyOf), a control payload's body (controlBodyOf), a verifier record's id (recordIdOf), the key of its used map
// (usedKeyOf) and the epoch step (epochStepOf). Each is Compact's persistentHash, encoded as digest.go describes; a
// Maybe<T> is { is_some: Boolean, value: T }, a JubjubPoint its x then y as Fields, an Either { is_left, left, right }.
// testdata/kernel-vectors.json, made by the compiled contract's own pure circuits, pins every byte.

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"math/big"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// Domain tags of the kernel's hashes.
const (
	KernelLeafDomain     = "certen:kernel:mn:v1"
	VerifierRecordDomain = "certen:mn:verifier:v1"
)

// Kernel limits (MIDNIGHT-KERNEL 1.9).
const (
	KernelVerifiers = 4
	KernelOps       = 4
)

// Payment tags and control operations.
const (
	PaymentUnshielded uint8 = 1
	PaymentShielded   uint8 = 2
	OpNone            uint8 = 0
	OpAdd             uint8 = 1
	OpRemove          uint8 = 2
)

// VerifierRecord is a kernel verifier: up to eight JubJub keys with their powers, and a threshold. An unused slot has
// the identity key and power zero.
type VerifierRecord struct {
	Keys      [Slots]mnjubjub.Point
	Powers    [Slots]uint16
	Threshold uint32
}

// EmptyRecord is Compact's default<VerifierRecord>: identity keys (0, 1), no power, threshold 0.
func EmptyRecord() VerifierRecord {
	var r VerifierRecord
	for i := range r.Keys {
		r.Keys[i] = identityPoint()
	}
	return r
}

func identityPoint() mnjubjub.Point {
	var p mnjubjub.Point
	p.X.SetZero()
	p.Y.SetOne()
	return p
}

// ID is the record's id on the network (recordIdOf).
func (r *VerifierRecord) ID(network uint64) [32]byte {
	h := sha256.New()
	h.Write(domain(VerifierRecordDomain))
	h.Write(u64(network))
	for i := range r.Keys {
		h.Write(fieldLE(&r.Keys[i].X))
	}
	for i := range r.Keys {
		h.Write(fieldLE(&r.Keys[i].Y))
	}
	writeRecordTail(h, r)
	return sum(h)
}

func writeRecordTail(h hash.Hash, r *VerifierRecord) {
	for _, p := range r.Powers {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], p)
		h.Write(b[:])
	}
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], r.Threshold)
	h.Write(t[:])
}

// Payment is the one payment a kernel execute makes (MIDNIGHT-KERNEL 1.5).
type Payment struct {
	Tag       uint8    // PaymentUnshielded or PaymentShielded
	Color     [32]byte // token type
	Amount    *big.Int // Uint<128>, > 0
	Recipient Recipient
	CoinKey   [32]byte // shielded only
	EncKey    [32]byte // shielded only
}

var errPayment = errors.New("midnight kernel: malformed payment")

// Check refuses what the kernel's execute refuses before it reads a signature.
func (p *Payment) Check() error {
	var zero [32]byte
	switch {
	case p.Amount == nil || p.Amount.Sign() <= 0 || p.Amount.BitLen() > 128:
		return errAmount
	case p.Tag == PaymentUnshielded:
		if p.CoinKey != zero || p.EncKey != zero {
			return errPayment
		}
	case p.Tag == PaymentShielded:
		if p.CoinKey == zero || p.EncKey == zero || p.Recipient != (Recipient{}) {
			return errPayment
		}
	default:
		return errPayment
	}
	return nil
}

// Body is the payment's body (paymentBodyOf).
func (p *Payment) Body() ([32]byte, error) {
	if err := p.Check(); err != nil {
		return [32]byte{}, err
	}
	return p.body(), nil
}

// body hashes the payment as the contract's paymentBodyOf does, without Check (the pure circuit hashes any value).
func (p *Payment) body() [32]byte {
	h := sha256.New()
	h.Write([]byte{p.Tag})
	h.Write(p.Color[:])
	h.Write(u128(p.Amount))
	writeRecipient(h, p.Recipient)
	h.Write(p.CoinKey[:])
	h.Write(p.EncKey[:])
	return sum(h)
}

// writeRecipient writes Either<ContractAddress, UserAddress> as { is_left, left, right }.
func writeRecipient(h hash.Hash, r Recipient) {
	var zero [32]byte
	if r.Contract {
		h.Write([]byte{1})
		h.Write(r.Address[:])
		h.Write(zero[:])
	} else {
		h.Write([]byte{0})
		h.Write(zero[:])
		h.Write(r.Address[:])
	}
}

// OpID is one control operation: OpAdd adds the verifier whose record id is ID (its record travels beside the
// operations and is bound through the id), OpRemove removes the verifier with that id, OpNone is empty (ID zero).
// Only the first operation may add.
type OpID struct {
	Op uint8
	ID [32]byte
}

// ControlBody is what a control intent's leaf binds: its operations, padded with OpNone to KernelOps, and its salt.
type ControlBody struct {
	Ops  [KernelOps]OpID
	Salt [32]byte
}

// Body is the control payload's body (controlBodyOf).
func (c *ControlBody) Body() [32]byte {
	h := sha256.New()
	for i := range c.Ops {
		h.Write([]byte{c.Ops[i].Op})
		h.Write(c.Ops[i].ID[:])
	}
	h.Write(c.Salt[:])
	return sum(h)
}

// UsedKey is the kernel's used-map key for (kind, txHash) (usedKeyOf).
func UsedKey(kind uint8, txHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte{kind})
	h.Write(txHash[:])
	return sum(h)
}

// EpochStep is the epoch after a control intent (epochStepOf).
func EpochStep(epoch, salt, txHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write(epoch[:])
	h.Write(salt[:])
	h.Write(txHash[:])
	return sum(h)
}

// KernelLeaf is every field the kernel's leaf binds (MIDNIGHT-KERNEL 1.3).
type KernelLeaf struct {
	DerivationVersion uint32
	ChainID           uint64
	Kernel            [32]byte // the kernel's full address
	SourceHash        [32]byte // principalHash (EXECUTE) or controlHash (CONTROL)
	Kind              uint8
	PayloadHash       [32]byte // keccak256 of the payload item
	TxHash            [32]byte
	Epoch             [32]byte
	NotBefore         uint64
	NotAfter          uint64
	AfterTx           [32]byte
	Body              [32]byte // PaymentBody or ControlBody
}

// Leaf is the kernel's leaf (kernelLeafOf).
func (l *KernelLeaf) Leaf() [32]byte {
	h := sha256.New()
	h.Write(domain(KernelLeafDomain))
	var dv [4]byte
	binary.LittleEndian.PutUint32(dv[:], l.DerivationVersion)
	h.Write(dv[:])
	h.Write(u64(l.ChainID))
	h.Write(l.Kernel[:])
	h.Write(l.SourceHash[:])
	h.Write([]byte{l.Kind})
	h.Write(l.PayloadHash[:])
	h.Write(l.TxHash[:])
	h.Write(l.Epoch[:])
	h.Write(u64(l.NotBefore))
	h.Write(u64(l.NotAfter))
	h.Write(l.AfterTx[:])
	h.Write(l.Body[:])
	return sum(h)
}

func sum(h hash.Hash) [32]byte {
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
