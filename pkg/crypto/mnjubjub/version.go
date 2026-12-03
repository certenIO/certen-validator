// Copyright 2026 Certen Protocol

// Package mnjubjub signs and verifies Schnorr signatures over JubJub exactly as Midnight does, so a CERTEN
// validator can produce attestations a Midnight (Compact) contract checks in-circuit with the standard library's
// jubjubSchnorrVerify.
//
//	R = r·G,  c = Poseidon(R.x, R.y, pk.x, pk.y, msg...) mod n,  s = r + c·sk mod n;   valid iff s·G == R + c·pk
//
// It has three parts, each checked against Midnight's own implementation (testdata/vectors.json, generated from
// the Midnight runtime named by MidnightRuntime):
//
//   - Poseidon: Midnight's instance over the BLS12-381 scalar field (Compact's transientHash), with the constants
//     of the midnight-circuits crate named by MidnightCircuits (poseidon_constants.go, generated).
//   - JubJub: gnark-crypto's bls12-381 twisted Edwards curve, with Midnight's generator (Compact's
//     ecMulGenerator(1)), which is not gnark's base point.
//   - DegradeToTransient: Compact's conversion of a 32-byte persistentHash (SHA-256) digest to a field element,
//     for signing a digest.
//
// Compact documents transientHash (Poseidon) as NOT guaranteed stable across Midnight upgrades, while a deployed
// contract's verifier key is fixed. A signer built from this package therefore matches the Midnight release named
// below; before a contract compiled with a newer Midnight toolchain is relied on, regenerate the vectors from that
// release (testdata/gen) and bump these constants. TestVectorsComeFromThePinnedRuntime refuses vectors from any
// other release until they are bumped.
package mnjubjub

const (
	// MidnightRuntime is the Midnight runtime the conformance vectors were generated from.
	MidnightRuntime = "@midnight-ntwrk/compact-runtime 0.21.0"
	// MidnightCircuits is the crate whose Poseidon constants poseidon_constants.go was generated from.
	MidnightCircuits = "midnight-circuits@7.3.0"
)

//go:generate go run ./internal/genconstants -src $MIDNIGHT_CIRCUITS_SRC/src/hash/poseidon/constants/blstrs.rs -crate midnight-circuits@7.3.0 -out poseidon_constants.go
