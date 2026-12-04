// Copyright 2026 Certen Protocol

package midnight

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
)

// CommitmentDomain tags a Midnight leg's execution commitment.
const CommitmentDomain = "certen:mn:commit:v1"

// Recipient kinds, as a leg's executionPayload.targetKind names them and as the commitment encodes them.
const (
	TargetKindUser     = "user"
	TargetKindContract = "contract"
	// TargetKindShielded is a user's shielded address (Phase B): target is its coin key and targetEncryptionKey its
	// encryption key, each 32 bytes of hex; the token is a shielded token type and is required.
	TargetKindShielded = "shielded"
)

// NativeToken is NIGHT's unshielded token type: 32 zero bytes. A leg whose executionPayload.token is empty moves NIGHT.
var NativeToken [32]byte

// ExecutionCommitment is what the user signs, in a Midnight leg's executionPayload.executionCommitment, for the transfer
// the leg asks for (the bridge computes the same, api-bridge computeMidnightExecutionPayload):
//
//	SHA-256( "certen:mn:commit:v1" ‖ chainId (8 bytes, big-endian) ‖ kind (1 byte: 0x01 user, 0x02 contract)
//	         ‖ recipient (32 bytes) ‖ token (32 bytes) ‖ amount (16 bytes, big-endian) )
//
// Every field has a fixed width, so the encoding is unambiguous. The amount must be in [1, 2^128).
func ExecutionCommitment(chainID uint64, to Recipient, token [32]byte, amount *big.Int) ([32]byte, error) {
	if err := checkAmount(amount); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(CommitmentDomain))
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], chainID)
	h.Write(u[:])
	if to.Contract {
		h.Write([]byte{2})
	} else {
		h.Write([]byte{1})
	}
	h.Write(to.Address[:])
	h.Write(token[:])
	var a [16]byte
	amount.FillBytes(a[:])
	h.Write(a[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ShieldedExecutionCommitment is the commitment of a shielded leg: the same layout and domain as ExecutionCommitment,
// kind 0x03, the coin key as the recipient, then the encryption key appended. The kind byte fixes the length, so the
// encoding stays unambiguous:
//
//	SHA-256( "certen:mn:commit:v1" ‖ chainId (8 BE) ‖ 0x03 ‖ coinKey (32) ‖ token (32) ‖ amount (16 BE) ‖ encryptionKey (32) )
func ShieldedExecutionCommitment(chainID uint64, to ShieldedRecipient, token [32]byte, amount *big.Int) ([32]byte, error) {
	if err := checkAmount(amount); err != nil {
		return [32]byte{}, err
	}
	var zero [32]byte
	if to.CoinKey == zero || to.EncryptionKey == zero {
		return [32]byte{}, errShieldedRecipient
	}
	h := sha256.New()
	h.Write([]byte(CommitmentDomain))
	var u [8]byte
	binary.BigEndian.PutUint64(u[:], chainID)
	h.Write(u[:])
	h.Write([]byte{3})
	h.Write(to.CoinKey[:])
	h.Write(token[:])
	var a [16]byte
	amount.FillBytes(a[:])
	h.Write(a[:])
	h.Write(to.EncryptionKey[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ParseShieldedRecipient reads a shielded leg's target (coin key) and targetEncryptionKey.
func ParseShieldedRecipient(target, encryptionKey string) (ShieldedRecipient, error) {
	var r ShieldedRecipient
	var err error
	if r.CoinKey, err = ParseHex32(target); err != nil {
		return r, fmt.Errorf("target: %w", err)
	}
	if r.EncryptionKey, err = ParseHex32(encryptionKey); err != nil {
		return r, fmt.Errorf("targetEncryptionKey: %w", err)
	}
	var zero [32]byte
	if r.CoinKey == zero || r.EncryptionKey == zero {
		return r, errShieldedRecipient
	}
	return r, nil
}

// ParseShieldedToken reads a shielded leg's token, which is required: there is no shielded NIGHT on ledger 9.
func ParseShieldedToken(s string) ([32]byte, error) {
	if strings.TrimSpace(s) == "" {
		return [32]byte{}, fmt.Errorf("token: a shielded transfer names its shielded token type (there is no shielded NIGHT)")
	}
	t, err := ParseHex32(s)
	if err != nil {
		return t, fmt.Errorf("token: %w", err)
	}
	if t == NativeToken {
		return t, fmt.Errorf("token: a shielded token type is never all zero")
	}
	return t, nil
}

func checkAmount(amount *big.Int) error {
	if amount == nil || amount.Sign() <= 0 || amount.BitLen() > 128 {
		return errAmount
	}
	return nil
}

// ParseHex32 reads 32 bytes written as 64 hex digits, with or without 0x, either case.
func ParseHex32(s string) ([32]byte, error) {
	var out [32]byte
	t := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	b, err := hex.DecodeString(t)
	if err != nil || len(b) != 32 {
		return out, fmt.Errorf("%q is not 32 bytes of hex", s)
	}
	copy(out[:], b)
	return out, nil
}

// ParseRecipient reads a leg's target and targetKind.
func ParseRecipient(target, kind string) (Recipient, error) {
	addr, err := ParseHex32(target)
	if err != nil {
		return Recipient{}, fmt.Errorf("target: %w", err)
	}
	switch kind {
	case TargetKindUser:
		return Recipient{Address: addr}, nil
	case TargetKindContract:
		return Recipient{Contract: true, Address: addr}, nil
	default:
		return Recipient{}, fmt.Errorf("targetKind %q is neither %q nor %q", kind, TargetKindUser, TargetKindContract)
	}
}

// ParseToken reads a leg's token: empty is NIGHT.
func ParseToken(s string) ([32]byte, error) {
	if strings.TrimSpace(s) == "" {
		return NativeToken, nil
	}
	t, err := ParseHex32(s)
	if err != nil {
		return t, fmt.Errorf("token: %w", err)
	}
	return t, nil
}
