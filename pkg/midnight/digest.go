// Copyright 2026 Certen Protocol

// Package midnight is CERTEN's execution layer for Midnight: what the validators sign for a CERTEN account on Midnight
// (the contract midnight/contracts/certen_account.compact), the keys they sign with, and how they observe and verify what
// the chain did.
//
// This file computes the account's two digests exactly as the contract does: a transfer's leaf (transferLeafOf) and a
// validator-set rotation's digest (rotationDigestOf). Both are Compact's persistentHash: SHA-256 over the value's
// field-aligned binary encoding, in which a Bytes<n> is its n bytes, a Uint<k> its k/8 little-endian bytes, a Boolean
// one byte, a Field its 32 little-endian bytes, and a struct its fields in order (midnight-ledger transient-crypto
// fab.rs binary_repr_unchecked). Validators sign a digest as the one-field message [degradeToTransient(digest)]
// (mnjubjub.DegradeToTransient). testdata/account-vectors.json, made by the compiled contract's own pure circuits,
// pins every byte.
package midnight

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// Domain tags, each the first 32 bytes of the struct it opens (Compact pad(32, ...): the tag, then zeros).
const (
	TransferDomain         = "certen:mn:transfer:v1"
	ShieldedTransferDomain = "certen:mn:shielded:v1"
	RotationDomain         = "certen:mn:rotate:v1"
)

// Slots is the number of validator slots a CERTEN account holds.
const Slots = 8

// Recipient is an unshielded recipient: a user address, or a contract address when Contract is set.
type Recipient struct {
	Contract bool
	Address  [32]byte
}

// Transfer is one transfer a CERTEN account on Midnight may execute, every field the leaf binds.
type Transfer struct {
	ChainID       uint64   // CERTEN's numeric id for the Midnight network
	Account       [32]byte // the account contract's address
	ADIHash       [32]byte // keccak256 of the ADI's canonical URL
	OperationID   [32]byte // the Accumulate 4-blob intent hash
	AuthorityBook [32]byte // keccak256 of the authorizing key book's canonical URL
	AuthorityPage uint64
	Color         [32]byte // the token type: unshielded (all zero: NIGHT), or shielded when Shielded is set
	Amount        *big.Int // Uint<128>
	Recipient     Recipient
	NotBefore     uint64 // block time, seconds
	NotAfter      uint64
	// Shielded, when set, makes this a shielded transfer (Phase B, a version 2 account's executeShielded): a shielded
	// coin of Color paid to this shielded address. Recipient is then unused and must be zero.
	Shielded *ShieldedRecipient
}

var errAmount = errors.New("midnight: amount must be in [1, 2^128)")

// Entry points of the account contract that settle a transfer.
const (
	EntryPointExecute         = "execute"
	EntryPointExecuteShielded = "executeShielded"
)

// EntryPoint is the account circuit that executes the transfer, and the only one that can consume its leaf.
func (t *Transfer) EntryPoint() string {
	if t.Shielded != nil {
		return EntryPointExecuteShielded
	}
	return EntryPointExecute
}

// Kind is the transfer's recipient kind as an intent states it: TargetKindUser, TargetKindContract or TargetKindShielded.
func (t *Transfer) Kind() string {
	switch {
	case t.Shielded != nil:
		return TargetKindShielded
	case t.Recipient.Contract:
		return TargetKindContract
	}
	return TargetKindUser
}

// Shield is the shielded transfer t is, when it is one.
func (t *Transfer) Shield() (*ShieldedTransfer, error) {
	if t.Shielded == nil {
		return nil, errors.New("midnight: not a shielded transfer")
	}
	if t.Recipient != (Recipient{}) {
		return nil, errors.New("midnight: a shielded transfer names no unshielded recipient")
	}
	return &ShieldedTransfer{ChainID: t.ChainID, Account: t.Account, ADIHash: t.ADIHash, OperationID: t.OperationID,
		AuthorityBook: t.AuthorityBook, AuthorityPage: t.AuthorityPage, Color: t.Color, Amount: t.Amount, Recipient: *t.Shielded,
		NotBefore: t.NotBefore, NotAfter: t.NotAfter}, nil
}

// Leaf is the transfer's leaf: what the account reconstructs and consumes, and what the validators sign. A shielded
// transfer's is the shielded leaf (certen:mn:shielded:v1), which no unshielded execute can consume.
func (t *Transfer) Leaf() ([32]byte, error) {
	if t.Shielded != nil {
		s, err := t.Shield()
		if err != nil {
			return [32]byte{}, err
		}
		return s.Leaf()
	}
	if t.Amount == nil || t.Amount.Sign() <= 0 || t.Amount.BitLen() > 128 {
		return [32]byte{}, errAmount
	}
	h := sha256.New()
	h.Write(domain(TransferDomain))
	h.Write(u64(t.ChainID))
	h.Write(t.Account[:])
	h.Write(t.ADIHash[:])
	h.Write(t.OperationID[:])
	h.Write(t.AuthorityBook[:])
	h.Write(u64(t.AuthorityPage))
	h.Write(t.Color[:])
	h.Write(u128(t.Amount))
	// Either<ContractAddress, UserAddress> is { is_left: Boolean, left: ContractAddress, right: UserAddress }.
	var zero [32]byte
	if t.Recipient.Contract {
		h.Write([]byte{1})
		h.Write(t.Recipient.Address[:])
		h.Write(zero[:])
	} else {
		h.Write([]byte{0})
		h.Write(zero[:])
		h.Write(t.Recipient.Address[:])
	}
	h.Write(u64(t.NotBefore))
	h.Write(u64(t.NotAfter))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ShieldedTransfer is one shielded transfer a version 2 account may execute (executeShielded): a shielded coin of Color
// paid to a user's shielded address. Every field the shielded leaf binds.
type ShieldedTransfer struct {
	ChainID       uint64
	Account       [32]byte
	ADIHash       [32]byte
	OperationID   [32]byte
	AuthorityBook [32]byte
	AuthorityPage uint64
	Color         [32]byte // the shielded token type
	Amount        *big.Int // Uint<128>
	Recipient     ShieldedRecipient
	NotBefore     uint64
	NotAfter      uint64
}

// ShieldedRecipient is a user's shielded address: the coin public key that owns the coin, and the encryption public key
// the payment is encrypted to so the user's wallet finds it.
type ShieldedRecipient struct {
	CoinKey       [32]byte
	EncryptionKey [32]byte
}

var errShieldedRecipient = errors.New("midnight: a shielded recipient needs a coin key and an encryption key")

// Leaf is the shielded transfer's leaf (shieldedTransferLeafOf): domain certen:mn:shielded:v1, then the fields in the
// struct's order, the recipient as its coin key then its encryption key.
func (t *ShieldedTransfer) Leaf() ([32]byte, error) {
	if t.Amount == nil || t.Amount.Sign() <= 0 || t.Amount.BitLen() > 128 {
		return [32]byte{}, errAmount
	}
	var zero [32]byte
	if t.Recipient.CoinKey == zero || t.Recipient.EncryptionKey == zero {
		return [32]byte{}, errShieldedRecipient
	}
	h := sha256.New()
	h.Write(domain(ShieldedTransferDomain))
	h.Write(u64(t.ChainID))
	h.Write(t.Account[:])
	h.Write(t.ADIHash[:])
	h.Write(t.OperationID[:])
	h.Write(t.AuthorityBook[:])
	h.Write(u64(t.AuthorityPage))
	h.Write(t.Color[:])
	h.Write(u128(t.Amount))
	h.Write(t.Recipient.CoinKey[:])
	h.Write(t.Recipient.EncryptionKey[:])
	h.Write(u64(t.NotBefore))
	h.Write(u64(t.NotAfter))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// Rotation is the next validator set of every CERTEN account on a Midnight network.
type Rotation struct {
	ChainID   uint64
	Epoch     uint32 // the epoch the set takes effect at: the accounts' current epoch + 1
	Keys      [Slots]mnjubjub.Point
	Powers    [Slots]uint16
	Threshold uint32
}

// Digest is what the current quorum signs to move the accounts to this set.
func (r *Rotation) Digest() [32]byte {
	h := sha256.New()
	h.Write(domain(RotationDomain))
	h.Write(u64(r.ChainID))
	var e [4]byte
	binary.LittleEndian.PutUint32(e[:], r.Epoch)
	h.Write(e[:])
	for i := range r.Keys {
		h.Write(fieldLE(&r.Keys[i].X))
	}
	for i := range r.Keys {
		h.Write(fieldLE(&r.Keys[i].Y))
	}
	for _, p := range r.Powers {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], p)
		h.Write(b[:])
	}
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], r.Threshold)
	h.Write(t[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Message is the one-field message a validator signs for a digest.
func Message(digest [32]byte) []fr.Element {
	return []fr.Element{mnjubjub.DegradeToTransient(digest)}
}

func domain(tag string) []byte {
	b := make([]byte, 32)
	copy(b, tag)
	return b
}

func u64(v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return b[:]
}

func u128(v *big.Int) []byte {
	be := v.FillBytes(make([]byte, 16))
	le := make([]byte, 16)
	for i := range be {
		le[i] = be[15-i]
	}
	return le
}

func fieldLE(e *fr.Element) []byte {
	be := e.Bytes()
	le := make([]byte, 32)
	for i := range be {
		le[i] = be[31-i]
	}
	return le
}
