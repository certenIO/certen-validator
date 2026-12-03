// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

var secret = bytes.Repeat([]byte{0x5a}, 32)

func TestDerivedKeyIsDeterministicPerValidatorAndSecret(t *testing.T) {
	a, err := DeriveKey("validator-1", secret)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := DeriveKey("validator-1", secret)
	if !a.pk.Equal(&b.pk) {
		t.Fatal("same validator and secret gave different keys")
	}
	c, _ := DeriveKey("validator-2", secret)
	d, _ := DeriveKey("validator-1", bytes.Repeat([]byte{0x5b}, 32))
	if a.pk.Equal(&c.pk) || a.pk.Equal(&d.pk) {
		t.Fatal("a different validator or secret gave the same key")
	}
	if _, err := DeriveKey("validator-1", secret[:31]); err == nil {
		t.Fatal("a short secret was accepted")
	}
	if _, err := DeriveKey("", secret); err == nil {
		t.Fatal("an empty validator id was accepted")
	}
}

func TestInitializeDerivesSavesThenLoadsTheSameKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "mn_key.hex")
	k1, err := InitializeValidatorKey("validator-1", path, secret)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("key file missing or readable by others: %v", err)
	}
	// A key file wins over the secret: the file is the key from then on.
	k2, err := InitializeValidatorKey("validator-1", path, bytes.Repeat([]byte{0x01}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !k1.pk.Equal(&k2.pk) {
		t.Fatal("loaded key differs from the saved one")
	}
	if err := k1.SaveKey(path); err == nil {
		t.Fatal("SaveKey overwrote an existing key file")
	}
	if _, err := InitializeValidatorKey("validator-1", "", secret); err == nil {
		t.Fatal("an empty key path was accepted")
	}
}

func TestLoadRefusesMalformedKeyFiles(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"short": "abcd", "nothex": "zz", "zero": "0000000000000000000000000000000000000000000000000000000000000000",
		"order": mnjubjub.Order().Text(16),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadKey(p); err == nil {
			t.Fatalf("key file %q accepted", name)
		}
	}
}

func TestSignaturesVerifyAsTheAccountChecksThem(t *testing.T) {
	k, _ := DeriveKey("validator-1", secret)
	var leaf [32]byte
	rand.Read(leaf[:])
	sig, err := k.Sign(rand.Reader, leaf)
	if err != nil {
		t.Fatal(err)
	}
	pk := k.PublicKey()
	if !mnjubjub.Verify(&pk, Message(leaf), &sig) {
		t.Fatal("signature does not verify over the leaf's message")
	}
	leaf[0] ^= 1
	if mnjubjub.Verify(&pk, Message(leaf), &sig) {
		t.Fatal("signature verifies for another leaf")
	}
}

func TestPossessionBindsNetworkValidatorAndKey(t *testing.T) {
	k, _ := DeriveKey("validator-1", secret)
	other, _ := DeriveKey("validator-2", secret)
	proof, err := k.ProvePossession(rand.Reader, "certen-kermit", "validator-1")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPossession("certen-kermit", "validator-1", k.PublicKey(), &proof) {
		t.Fatal("possession proof does not verify")
	}
	if VerifyPossession("certen-other", "validator-1", k.PublicKey(), &proof) ||
		VerifyPossession("certen-kermit", "validator-2", k.PublicKey(), &proof) ||
		VerifyPossession("certen-kermit", "validator-1", other.PublicKey(), &proof) {
		t.Fatal("possession proof verifies for another network, validator or key")
	}
	// The length prefixes keep ("ab","c") and ("a","bc") apart.
	if PossessionDigest("ab", "c", k.PublicKey()) == PossessionDigest("a", "bc", k.PublicKey()) {
		t.Fatal("network and validator id are not separated")
	}
}

func TestPointHexRoundTripAndRefusals(t *testing.T) {
	k, _ := DeriveKey("validator-1", secret)
	p, err := ParsePointHex(PointHex(k.PublicKey()))
	if err != nil || !p.Equal(&k.pk) {
		t.Fatalf("round trip: %v", err)
	}
	var identity mnjubjub.Point
	identity.Y.SetOne()
	var low mnjubjub.Point // (0, -1): on the curve, order 2
	low.Y.SetOne()
	low.Y.Neg(&low.Y)
	for name, s := range map[string]string{
		"identity": PointHex(identity), "low order": PointHex(low), "short": "00",
		"off curve": "00000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001",
	} {
		if _, err := ParsePointHex(s); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}
