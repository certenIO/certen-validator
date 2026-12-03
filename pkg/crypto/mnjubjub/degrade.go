// Copyright 2026 Certen Protocol

package mnjubjub

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// DegradeToTransient returns the field element Compact's degradeToTransient derives from a 32-byte
// persistentHash (SHA-256) digest: the little-endian integer of the digest's first 31 bytes; the last byte is
// dropped (midnight-ledger transient-crypto degrade_to_transient, which takes the second field element of the
// digest's field representation). 31 bytes are always below the field modulus, so no reduction occurs.
//
// To sign a digest for a contract that checks jubjubSchnorrVerify over [degradeToTransient(d)], sign
// []fr.Element{DegradeToTransient(d)}. Two digests that differ only in their last byte map to the same element:
// the contract, not this function, decides whether that 248-bit binding is sufficient.
func DegradeToTransient(digest [32]byte) fr.Element {
	var le [31]byte
	for i := 0; i < 31; i++ {
		le[i] = digest[30-i] // reverse to big-endian for SetBytes
	}
	var e fr.Element
	e.SetBigInt(new(big.Int).SetBytes(le[:]))
	return e
}
