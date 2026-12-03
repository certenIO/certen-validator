// Copyright 2026 Certen Protocol

package mnjubjub

import (
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	tw "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

// Point is an affine JubJub point (Compact's JubjubPoint: x, y in the BLS12-381 scalar field).
type Point = tw.PointAffine

// Signature is Compact's JubjubSchnorrSignature.
type Signature struct {
	Announcement Point    // R
	Response     *big.Int // s, in [0, n)
}

var (
	curve = tw.GetEdwardsCurve()
	// order is n, the prime order of JubJub's subgroup (the JubJub scalar field).
	order = new(big.Int).Set(&curve.Order)
	// generator is Midnight's JubJub generator: Compact's ecMulGenerator(1).
	generator = mustPoint(
		"3ea5c4673a121ca35ed37ee3b172f5ee04315c657fbe375f512dfea318d56fe5",
		"57137b83ea6edb4f78f7d30d3f616cb3b9aa6e8e40808413c10cea38d50c55cb",
	)
)

const nonceDomain = "certen:mnjubjub:nonce:v1"

func mustPoint(x, y string) Point {
	var p Point
	p.X = mustField(x)
	p.Y = mustField(y)
	if !InSubgroup(&p) || p.IsZero() {
		panic("mnjubjub: generator is not a non-identity subgroup point")
	}
	return p
}

// Generator returns Midnight's JubJub generator.
func Generator() Point { return generator }

// Order returns n, the order of the JubJub prime-order subgroup.
func Order() *big.Int { return new(big.Int).Set(order) }

// InSubgroup reports whether p is on the curve and in the prime-order subgroup (the only points a Compact
// JubjubPoint can hold).
func InSubgroup(p *Point) bool {
	if !p.IsOnCurve() {
		return false
	}
	var q Point
	q.ScalarMultiplication(p, order)
	return q.IsZero()
}

// MulGenerator returns k·G (Compact's ecMulGenerator).
func MulGenerator(k *big.Int) Point {
	var p Point
	p.ScalarMultiplication(&generator, new(big.Int).Mod(k, order))
	return p
}

// Mul returns k·p (Compact's ecMul). k is any non-negative integer; p is a subgroup point, so k reduces mod n.
func Mul(p *Point, k *big.Int) Point {
	var q Point
	q.ScalarMultiplication(p, new(big.Int).Mod(k, order))
	return q
}

// PublicKey returns sk·G (the Compact runtime's jubjubSchnorrVerifyingKey).
func PublicKey(sk *big.Int) (Point, error) {
	if err := checkSecret(sk); err != nil {
		return Point{}, err
	}
	return MulGenerator(sk), nil
}

func checkSecret(sk *big.Int) error {
	if sk == nil || sk.Sign() <= 0 || sk.Cmp(order) >= 0 {
		return errors.New("mnjubjub: secret key must be in [1, n)")
	}
	return nil
}

// GenerateKey samples a secret key uniformly from [1, n).
func GenerateKey(rand io.Reader) (*big.Int, error) {
	for {
		var b [64]byte
		if _, err := io.ReadFull(rand, b[:]); err != nil {
			return nil, fmt.Errorf("mnjubjub: reading randomness: %w", err)
		}
		sk := new(big.Int).Mod(new(big.Int).SetBytes(b[:]), order)
		if sk.Sign() != 0 {
			return sk, nil
		}
	}
}

// Challenge returns c = Poseidon(R.x, R.y, pk.x, pk.y, msg...) reduced mod n, as jubjubSchnorrVerify computes it.
func Challenge(announcement, pk *Point, msg []fr.Element) *big.Int {
	in := make([]fr.Element, 0, 4+len(msg))
	in = append(in, announcement.X, announcement.Y, pk.X, pk.Y)
	in = append(in, msg...)
	h := Poseidon(in)
	var c big.Int
	h.BigInt(&c)
	return c.Mod(&c, order)
}

// Sign signs msg (Compact Vector<N, Field>) with sk. The nonce is hedged: derived from the secret key, the message
// and fresh randomness, so it neither repeats when the randomness source fails nor is predictable when it works.
func Sign(rand io.Reader, sk *big.Int, msg []fr.Element) (Signature, error) {
	if err := checkSecret(sk); err != nil {
		return Signature{}, err
	}
	pk := MulGenerator(sk)
	var fresh [32]byte
	if _, err := io.ReadFull(rand, fresh[:]); err != nil {
		return Signature{}, fmt.Errorf("mnjubjub: reading randomness: %w", err)
	}
	for ctr := byte(0); ; ctr++ {
		h := sha512.New()
		h.Write([]byte(nonceDomain))
		h.Write(sk.FillBytes(make([]byte, 32)))
		for i := range msg {
			b := msg[i].Bytes()
			h.Write(b[:])
		}
		h.Write(fresh[:])
		h.Write([]byte{ctr})
		r := new(big.Int).Mod(new(big.Int).SetBytes(h.Sum(nil)), order)
		if r.Sign() == 0 {
			continue
		}
		R := MulGenerator(r)
		c := Challenge(&R, &pk, msg)
		s := new(big.Int).Mul(c, sk)
		s.Add(s, r).Mod(s, order)
		return Signature{Announcement: R, Response: s}, nil
	}
}

// Verify reports whether sig is a valid signature by pk over msg, as jubjubSchnorrVerify decides it, and in
// addition refuses inputs a Compact circuit cannot hold or would accept only by accident: points off the
// subgroup, the identity public key (which jubjubSchnorrVerify asserts against) and a response outside [0, n).
func Verify(pk *Point, msg []fr.Element, sig *Signature) bool {
	if sig == nil || sig.Response == nil || sig.Response.Sign() < 0 || sig.Response.Cmp(order) >= 0 {
		return false
	}
	if pk.IsZero() || !InSubgroup(pk) || !InSubgroup(&sig.Announcement) {
		return false
	}
	c := Challenge(&sig.Announcement, pk, msg)
	lhs := MulGenerator(sig.Response)
	cpk := Mul(pk, c)
	var rhs Point
	rhs.Add(&sig.Announcement, &cpk)
	return lhs.Equal(&rhs)
}
