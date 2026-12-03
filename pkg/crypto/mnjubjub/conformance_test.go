// Copyright 2026 Certen Protocol

package mnjubjub

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// The conformance vectors are computed by Midnight's own runtime (testdata/gen/gen-vectors.mjs); every check here
// is this package reproducing Midnight's answer exactly.

type hexPoint struct{ X, Y string }

type vectors struct {
	Source        string
	FieldModulus  string
	ScalarModulus string
	Generator     hexPoint
	Poseidon      []struct {
		Input  []string
		Output string
	}
	GenMul []struct {
		K string
		P hexPoint
	}
	PointMul []struct {
		Base hexPoint
		K    string
		P    hexPoint
	}
	Schnorr []struct {
		Sk           string
		Pk           hexPoint
		Msg          []string
		Announcement hexPoint
		Response     string
		Challenge    string
		Valid        bool
	}
	Degrade []struct {
		Digest string
		Field  string
	}
}

func loadVectors(t *testing.T) *vectors {
	t.Helper()
	b, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return &v
}

func bi(t *testing.T, h string) *big.Int {
	t.Helper()
	v, ok := new(big.Int).SetString(h, 16)
	if !ok {
		t.Fatalf("bad hex %q", h)
	}
	return v
}

func fe(t *testing.T, h string) fr.Element {
	t.Helper()
	v := bi(t, h)
	if v.Cmp(fr.Modulus()) >= 0 {
		t.Fatalf("field value out of range %q", h)
	}
	var e fr.Element
	e.SetBigInt(v)
	return e
}

func fes(t *testing.T, hs []string) []fr.Element {
	t.Helper()
	out := make([]fr.Element, len(hs))
	for i, h := range hs {
		out[i] = fe(t, h)
	}
	return out
}

func pt(t *testing.T, p hexPoint) Point {
	t.Helper()
	var q Point
	q.X = fe(t, p.X)
	q.Y = fe(t, p.Y)
	return q
}

func TestVectorsComeFromThePinnedRuntime(t *testing.T) {
	if v := loadVectors(t); v.Source != MidnightRuntime {
		t.Fatalf("vectors come from %q but the package is pinned to %q: bump MidnightRuntime deliberately", v.Source, MidnightRuntime)
	}
}

func TestModuliAndGeneratorMatchMidnight(t *testing.T) {
	v := loadVectors(t)
	if bi(t, v.FieldModulus).Cmp(fr.Modulus()) != 0 {
		t.Fatal("field modulus differs from Midnight's")
	}
	if bi(t, v.ScalarModulus).Cmp(order) != 0 {
		t.Fatal("JubJub scalar modulus differs from Midnight's")
	}
	g := pt(t, v.Generator)
	if gen := Generator(); !g.Equal(&gen) {
		t.Fatal("generator differs from Midnight's ecMulGenerator(1)")
	}
}

func TestPoseidonMatchesMidnight(t *testing.T) {
	v := loadVectors(t)
	lengths := map[int]bool{}
	for i, c := range v.Poseidon {
		got := Poseidon(fes(t, c.Input))
		want := fe(t, c.Output)
		if !got.Equal(&want) {
			t.Fatalf("poseidon vector %d (length %d): got %s, Midnight %s", i, len(c.Input), got.Text(16), c.Output)
		}
		lengths[len(c.Input)] = true
	}
	if len(v.Poseidon) < 100 || len(lengths) < 13 {
		t.Fatalf("too few Poseidon vectors: %d over %d lengths", len(v.Poseidon), len(lengths))
	}
}

func TestScalarMultiplicationMatchesMidnight(t *testing.T) {
	v := loadVectors(t)
	for i, c := range v.GenMul {
		got := MulGenerator(bi(t, c.K))
		want := pt(t, c.P)
		if !got.Equal(&want) {
			t.Fatalf("ecMulGenerator vector %d differs", i)
		}
	}
	for i, c := range v.PointMul {
		base := pt(t, c.Base)
		got := Mul(&base, bi(t, c.K))
		want := pt(t, c.P)
		if !got.Equal(&want) {
			t.Fatalf("ecMul vector %d differs", i)
		}
	}
}

func TestSchnorrMatchesMidnight(t *testing.T) {
	v := loadVectors(t)
	valid, invalid := 0, 0
	for i, c := range v.Schnorr {
		pk := pt(t, c.Pk)
		msg := fes(t, c.Msg)
		sig := Signature{Announcement: pt(t, c.Announcement), Response: bi(t, c.Response)}
		if c.Valid {
			gotPk, err := PublicKey(bi(t, c.Sk))
			if err != nil || !gotPk.Equal(&pk) {
				t.Fatalf("schnorr vector %d: public key differs from jubjubSchnorrVerifyingKey", i)
			}
			if got := Challenge(&sig.Announcement, &pk, msg); got.Cmp(bi(t, c.Challenge)) != 0 {
				t.Fatalf("schnorr vector %d: challenge differs", i)
			}
			valid++
		} else {
			invalid++
		}
		if got := Verify(&pk, msg, &sig); got != c.Valid {
			t.Fatalf("schnorr vector %d: Verify = %v, Midnight says %v", i, got, c.Valid)
		}
	}
	if valid < 100 || invalid < 30 {
		t.Fatalf("too few Schnorr vectors: %d valid, %d tampered", valid, invalid)
	}
}

func TestDegradeToTransientMatchesMidnight(t *testing.T) {
	v := loadVectors(t)
	if len(v.Degrade) < 50 {
		t.Fatalf("too few degradeToTransient vectors: %d", len(v.Degrade))
	}
	for i, c := range v.Degrade {
		raw, err := hex.DecodeString(c.Digest)
		if err != nil || len(raw) != 32 {
			t.Fatalf("degrade vector %d: bad digest", i)
		}
		var d [32]byte
		copy(d[:], raw)
		got := DegradeToTransient(d)
		want := fe(t, c.Field)
		if !got.Equal(&want) {
			t.Fatalf("degrade vector %d: got %s, Midnight %s", i, got.Text(16), c.Field)
		}
	}
}

// TestExportGoSignedForMidnight writes signatures made by this package for Midnight to check: its runtime
// (jubjubSchnorrVerify) and a real contract circuit on a local Midnight network. It runs only when
// MNJUBJUB_EXPORT names the output file; the checker is midnight/scratch/jjconf/check-go-signed.mjs.
func TestExportGoSignedForMidnight(t *testing.T) {
	path := os.Getenv("MNJUBJUB_EXPORT")
	if path == "" {
		t.Skip("set MNJUBJUB_EXPORT=<file> to export Go-made signatures for Midnight to verify")
	}
	type out struct {
		Pk           hexPoint
		Msg          []string
		Announcement hexPoint
		Response     string
	}
	enc := func(pk Point, msg []fr.Element, sig Signature) out {
		hm := make([]string, len(msg))
		for j := range msg {
			hm[j] = msg[j].Text(16)
		}
		return out{
			Pk:           hexPoint{pk.X.Text(16), pk.Y.Text(16)},
			Msg:          hm,
			Announcement: hexPoint{sig.Announcement.X.Text(16), sig.Announcement.Y.Text(16)},
			Response:     sig.Response.Text(16),
		}
	}
	var sigs []out
	for i := 0; i < 200; i++ {
		sk, err := GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pk, _ := PublicKey(sk)
		msg := randomMessage(t, 1+i%4)
		sig, err := Sign(rand.Reader, sk, msg)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, enc(pk, msg, sig))
	}
	// A quorum: five validator keys sign one single-field message.
	qmsg := randomMessage(t, 1)
	var quorum []out
	for i := 0; i < 5; i++ {
		sk, _ := GenerateKey(rand.Reader)
		pk, _ := PublicKey(sk)
		sig, err := Sign(rand.Reader, sk, qmsg)
		if err != nil {
			t.Fatal(err)
		}
		quorum = append(quorum, enc(pk, qmsg, sig))
	}
	b, _ := json.MarshalIndent(map[string]any{"source": "mnjubjub", "signatures": sigs, "quorum": quorum}, "", " ")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func randomMessage(t testing.TB, n int) []fr.Element {
	t.Helper()
	msg := make([]fr.Element, n)
	for j := range msg {
		if _, err := msg[j].SetRandom(); err != nil {
			t.Fatal(err)
		}
	}
	return msg
}
