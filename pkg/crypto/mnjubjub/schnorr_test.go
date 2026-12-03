// Copyright 2026 Certen Protocol

package mnjubjub

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math/big"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestSignVerifyRoundTrip(t *testing.T) {
	for i := 0; i < 100; i++ {
		sk, err := GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pk, err := PublicKey(sk)
		if err != nil {
			t.Fatal(err)
		}
		msg := randomMessage(t, i%6) // includes the empty message
		sig, err := Sign(rand.Reader, sk, msg)
		if err != nil {
			t.Fatal(err)
		}
		if !Verify(&pk, msg, &sig) {
			t.Fatalf("signature %d does not verify", i)
		}
		if len(msg) > 0 {
			other := append([]fr.Element(nil), msg...)
			var one fr.Element
			one.SetOne()
			other[len(other)-1].Add(&other[len(other)-1], &one)
			if Verify(&pk, other, &sig) {
				t.Fatalf("signature %d verifies for a different message", i)
			}
		}
		if Verify(&pk, append(append([]fr.Element(nil), msg...), fr.Element{}), &sig) {
			t.Fatalf("signature %d verifies for a longer message", i)
		}
		otherSk, _ := GenerateKey(rand.Reader)
		otherPk, _ := PublicKey(otherSk)
		if Verify(&otherPk, msg, &sig) {
			t.Fatalf("signature %d verifies under another key", i)
		}
	}
}

func TestNoncesDoNotRepeat(t *testing.T) {
	sk, _ := GenerateKey(rand.Reader)
	msg := randomMessage(t, 2)
	a, _ := Sign(rand.Reader, sk, msg)
	b, _ := Sign(rand.Reader, sk, msg)
	if a.Announcement.Equal(&b.Announcement) {
		t.Fatal("two signatures of one message share a nonce")
	}
}

// With a randomness source that returns a constant, the nonce still depends on the message (it is hedged on the
// secret key and the message), so signing two messages never reuses a nonce, which would reveal the key.
func TestNonceIsHedgedOnTheMessage(t *testing.T) {
	sk, _ := GenerateKey(rand.Reader)
	zero := func() *bytes.Reader { return bytes.NewReader(make([]byte, 64)) }
	a, err := Sign(zero(), sk, randomMessage(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Sign(zero(), sk, randomMessage(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	if a.Announcement.Equal(&b.Announcement) {
		t.Fatal("constant randomness made two messages share a nonce")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("no entropy") }

func TestRandomnessFailureIsAnError(t *testing.T) {
	sk, _ := GenerateKey(rand.Reader)
	if _, err := Sign(failingReader{}, sk, randomMessage(t, 1)); err == nil {
		t.Fatal("Sign succeeded without randomness")
	}
	if _, err := GenerateKey(failingReader{}); err == nil {
		t.Fatal("GenerateKey succeeded without randomness")
	}
}

func TestSecretKeyRange(t *testing.T) {
	msg := randomMessage(t, 1)
	for _, sk := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1), Order(), new(big.Int).Add(Order(), big.NewInt(1))} {
		if _, err := Sign(rand.Reader, sk, msg); err == nil {
			t.Fatalf("Sign accepted secret key %v", sk)
		}
		if _, err := PublicKey(sk); err == nil {
			t.Fatalf("PublicKey accepted secret key %v", sk)
		}
	}
}

func TestVerifyRefusesMalformed(t *testing.T) {
	sk, _ := GenerateKey(rand.Reader)
	pk, _ := PublicKey(sk)
	msg := randomMessage(t, 1)
	sig, _ := Sign(rand.Reader, sk, msg)

	var identity Point
	identity.Y.SetOne()
	if Verify(&identity, msg, &sig) {
		t.Fatal("identity public key accepted")
	}
	if Verify(&pk, msg, &Signature{Announcement: sig.Announcement, Response: new(big.Int).Add(sig.Response, Order())}) {
		t.Fatal("response >= n accepted")
	}
	if Verify(&pk, msg, &Signature{Announcement: sig.Announcement, Response: big.NewInt(-1)}) {
		t.Fatal("negative response accepted")
	}
	if Verify(&pk, msg, &Signature{Announcement: sig.Announcement}) || Verify(&pk, msg, nil) {
		t.Fatal("missing response accepted")
	}
	// (0, -1) is on the curve with order 2, outside the prime-order subgroup.
	var low Point
	low.Y.SetOne()
	low.Y.Neg(&low.Y)
	if !low.IsOnCurve() || InSubgroup(&low) {
		t.Fatal("test point should be on the curve and outside the subgroup")
	}
	var lowR Point
	lowR.Add(&sig.Announcement, &low)
	if Verify(&pk, msg, &Signature{Announcement: lowR, Response: sig.Response}) {
		t.Fatal("announcement outside the subgroup accepted")
	}
	var lowPk Point
	lowPk.Add(&pk, &low)
	if Verify(&lowPk, msg, &sig) {
		t.Fatal("public key outside the subgroup accepted")
	}
	var off Point
	off.X.SetUint64(1)
	off.Y.SetUint64(1)
	if off.IsOnCurve() || Verify(&off, msg, &sig) {
		t.Fatal("public key off the curve accepted")
	}
}

func TestDegradeToTransientDropsOnlyTheLastByte(t *testing.T) {
	var d [32]byte
	d[0] = 1
	if got := DegradeToTransient(d); !got.IsOne() {
		t.Fatalf("first byte should be the least significant: got %s", got.Text(16))
	}
	var e [32]byte
	e[31] = 0xff
	if got := DegradeToTransient(e); !got.IsZero() {
		t.Fatal("the last byte should be dropped")
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	f.Add([]byte{1, 2, 3}, []byte{4, 5, 6}, []byte{7})
	f.Fuzz(func(t *testing.T, a, b, c []byte) {
		var pk, R Point
		pk.X.SetBytes(a)
		pk.Y.SetBytes(b)
		R.X.SetBytes(b)
		R.Y.SetBytes(a)
		var m fr.Element
		m.SetBytes(c)
		_ = Verify(&pk, []fr.Element{m}, &Signature{Announcement: R, Response: new(big.Int).SetBytes(c)})
	})
}

func BenchmarkSign(b *testing.B) {
	sk, _ := GenerateKey(rand.Reader)
	msg := randomMessage(b, 1)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := Sign(rand.Reader, sk, msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	sk, _ := GenerateKey(rand.Reader)
	pk, _ := PublicKey(sk)
	msg := randomMessage(b, 1)
	sig, _ := Sign(rand.Reader, sk, msg)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(&pk, msg, &sig) {
			b.Fatal("invalid")
		}
	}
}
