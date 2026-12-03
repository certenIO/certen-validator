// Copyright 2026 Certen Protocol

package mnjubjub

import (
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Midnight's Poseidon over the BLS12-381 scalar field (midnight-circuits 7.3.0, src/hash/poseidon): width 3,
// rate 2, 8 full rounds and 60 partial rounds, S-box x^5. Compact's transientHash and the challenge of
// jubjubSchnorrVerify are this function over a fixed-length input.
const (
	width           = 3
	rate            = 2
	nbFullRounds    = 8
	nbPartialRounds = 60
	nbRounds        = nbFullRounds + nbPartialRounds
)

var (
	poseidonRC  [nbRounds][width]fr.Element
	poseidonMDS [width][width]fr.Element
)

func init() {
	for r := 0; r < nbRounds; r++ {
		for i := 0; i < width; i++ {
			poseidonRC[r][i] = mustField(poseidonRoundConstantsHex[r][i])
		}
	}
	for r := 0; r < width; r++ {
		for i := 0; i < width; i++ {
			poseidonMDS[r][i] = mustField(poseidonMDSHex[r][i])
		}
	}
}

// mustField parses a canonical big-endian hex field element; a value at or above the modulus is a build defect.
func mustField(h string) fr.Element {
	v, ok := new(big.Int).SetString(h, 16)
	if !ok || v.Cmp(fr.Modulus()) >= 0 {
		panic("mnjubjub: invalid Poseidon constant " + h)
	}
	var e fr.Element
	e.SetBigInt(v)
	return e
}

func sbox(x *fr.Element) {
	var x2, x4 fr.Element
	x2.Square(x)
	x4.Square(&x2)
	x.Mul(&x4, x)
}

// linear applies the linear layer after the S-boxes: state = next + MDS * state, where next is the following
// round's constants (zero after the last round), matching midnight-circuits' shifted-constant layout.
func linear(state *[width]fr.Element, round int) {
	var next [width]fr.Element
	if round < nbRounds-1 {
		next = poseidonRC[round+1]
	}
	for i := 0; i < width; i++ {
		for j := 0; j < width; j++ {
			var t fr.Element
			t.Mul(&poseidonMDS[i][j], &state[j])
			next[i].Add(&next[i], &t)
		}
	}
	*state = next
}

// permute is the Poseidon permutation (midnight-circuits permutation_cpu_raw, the reference without round skips).
func permute(state *[width]fr.Element) {
	for i := 0; i < width; i++ {
		state[i].Add(&state[i], &poseidonRC[0][i])
	}
	round := 0
	for ; round < nbFullRounds/2; round++ {
		for i := 0; i < width; i++ {
			sbox(&state[i])
		}
		linear(state, round)
	}
	for ; round < nbFullRounds/2+nbPartialRounds; round++ {
		sbox(&state[width-1])
		linear(state, round)
	}
	for ; round < nbRounds; round++ {
		for i := 0; i < width; i++ {
			sbox(&state[i])
		}
		linear(state, round)
	}
}

// Poseidon hashes a fixed-length input the way Compact's transientHash does (midnight-circuits HashCPU::hash):
// the capacity element starts as the input length, the input is absorbed rate elements at a time with a
// permutation after each chunk, and the first state element is the output. An empty input permutes nothing and
// hashes to zero, as in the reference.
func Poseidon(inputs []fr.Element) fr.Element {
	var state [width]fr.Element
	state[rate].SetUint64(uint64(len(inputs)))
	for off := 0; off < len(inputs); off += rate {
		for i := 0; i < rate && off+i < len(inputs); i++ {
			state[i].Add(&state[i], &inputs[off+i])
		}
		permute(&state)
	}
	return state[0]
}
