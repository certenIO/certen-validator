// Copyright 2026 Certen Protocol

package midnight

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// A validator's Midnight key is a JubJub Schnorr key (pkg/crypto/mnjubjub), held the way its BLS key is (pkg/crypto/bls
// InitializeValidatorBLSKey): a key file, and when there is none, a key derived deterministically from the validator's
// secret and saved, so a validator whose data volume is wiped re-derives the same key from its environment. The
// derivation has its own domain, so the Midnight key reveals nothing about the secret or the BLS key derived from the
// same secret, and no other protocol derives the same value.
//
// The key file is the 32-byte secret scalar, big-endian hex, mode 0600.

// KeyDerivationDomain separates this derivation from every other use of the validator's secret.
const KeyDerivationDomain = "certen:mn-jubjub-key:v1:"

// Key is a validator's Midnight signing key.
type Key struct {
	sk *big.Int
	pk mnjubjub.Point
}

// PublicKey is the key's JubJub public key, as the account contracts store it.
func (k *Key) PublicKey() mnjubjub.Point { return k.pk }

// Sign signs a digest (a transfer leaf or a rotation digest) as the accounts check it.
func (k *Key) Sign(rand io.Reader, digest [32]byte) (mnjubjub.Signature, error) {
	return mnjubjub.Sign(rand, k.sk, Message(digest))
}

func newKey(sk *big.Int) (*Key, error) {
	pk, err := mnjubjub.PublicKey(sk)
	if err != nil {
		return nil, err
	}
	return &Key{sk: sk, pk: pk}, nil
}

// DeriveKey is the validator's Midnight key derived from secret: HMAC-SHA512 keyed by the secret over the domain and
// the validator id, reduced modulo the JubJub group order (64 bytes, so the reduction is uniform). The secret must be at
// least 32 bytes.
func DeriveKey(validatorID string, secret []byte) (*Key, error) {
	if validatorID == "" {
		return nil, errors.New("midnight key: validator id required")
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("midnight key secret for %s is %d bytes; at least 32 are required", validatorID, len(secret))
	}
	mac := hmac.New(sha512.New, secret)
	mac.Write([]byte(KeyDerivationDomain + validatorID))
	sk := new(big.Int).Mod(new(big.Int).SetBytes(mac.Sum(nil)), mnjubjub.Order())
	if sk.Sign() == 0 {
		return nil, errors.New("midnight key: derived the zero scalar") // probability 2^-252
	}
	return newKey(sk)
}

// LoadKey reads a key file.
func LoadKey(path string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("midnight key file %s: want 32 bytes of hex", path)
	}
	k, err := newKey(new(big.Int).SetBytes(b))
	if err != nil {
		return nil, fmt.Errorf("midnight key file %s: %w", path, err)
	}
	return k, nil
}

// SaveKey writes the key file, refusing to overwrite one.
func (k *Key) SaveKey(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(hex.EncodeToString(k.sk.FillBytes(make([]byte, 32)))); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// InitializeValidatorKey loads the validator's Midnight key from keyPath, or derives it from secret and saves it there.
func InitializeValidatorKey(validatorID, keyPath string, secret []byte) (*Key, error) {
	if keyPath == "" {
		return nil, fmt.Errorf("no Midnight key path configured for %s", validatorID)
	}
	if _, err := os.Stat(keyPath); err == nil {
		return LoadKey(keyPath)
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat Midnight key %s: %w", keyPath, err)
	}
	k, err := DeriveKey(validatorID, secret)
	if err != nil {
		return nil, err
	}
	if err := k.SaveKey(keyPath); err != nil {
		return nil, fmt.Errorf("save Midnight key: %w", err)
	}
	log.Printf("🔑 [midnight] %s had no Midnight key file; derived its key from its secret and saved it to %s (public key %s)",
		validatorID, keyPath, PointHex(k.pk))
	return k, nil
}

// PossessionDomain opens the digest a validator signs to prove it holds the key it registers.
const PossessionDomain = "certen:mn:possession:v1"

// PossessionDigest binds a key to the validator registering it, on one CERTEN network: SHA-256 over the domain, the
// length-prefixed network and validator id, and the key's coordinates.
func PossessionDigest(network, validatorID string, pk mnjubjub.Point) [32]byte {
	h := sha256.New()
	h.Write([]byte(PossessionDomain))
	for _, s := range []string{network, validatorID} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	h.Write(fieldLE(&pk.X))
	h.Write(fieldLE(&pk.Y))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ProvePossession signs the key's possession digest.
func (k *Key) ProvePossession(rand io.Reader, network, validatorID string) (mnjubjub.Signature, error) {
	return k.Sign(rand, PossessionDigest(network, validatorID, k.pk))
}

// VerifyPossession checks a possession proof.
func VerifyPossession(network, validatorID string, pk mnjubjub.Point, sig *mnjubjub.Signature) bool {
	return mnjubjub.Verify(&pk, Message(PossessionDigest(network, validatorID, pk)), sig)
}

// PointHex is a point as 128 hex characters: x then y, each 32 bytes big-endian.
func PointHex(p mnjubjub.Point) string {
	x, y := p.X.Bytes(), p.Y.Bytes()
	return hex.EncodeToString(x[:]) + hex.EncodeToString(y[:])
}

// ParsePointHex parses PointHex's form and refuses anything that is not a usable public key: off the curve, outside the
// prime-order subgroup, or the identity.
func ParsePointHex(s string) (mnjubjub.Point, error) {
	var p mnjubjub.Point
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil || len(b) != 64 {
		return p, errors.New("midnight key: want 64 bytes of hex (x then y)")
	}
	for i, dst := range []*fr.Element{&p.X, &p.Y} {
		v := new(big.Int).SetBytes(b[32*i : 32*i+32])
		if v.Cmp(fr.Modulus()) >= 0 {
			return p, errors.New("midnight key: coordinate out of range")
		}
		dst.SetBigInt(v)
	}
	if !p.IsOnCurve() || !mnjubjub.InSubgroup(&p) || (p.X.IsZero() && p.Y.IsOne()) {
		return p, errors.New("midnight key: not a usable JubJub public key")
	}
	return p, nil
}

// SignatureHex is a signature as 192 hex characters: the announcement (PointHex), then the response (32 bytes,
// big-endian).
func SignatureHex(sig mnjubjub.Signature) string {
	var s [32]byte
	sig.Response.FillBytes(s[:])
	return PointHex(sig.Announcement) + hex.EncodeToString(s[:])
}

// ParseSignatureHex parses SignatureHex's form. It refuses an announcement off the curve or outside the subgroup and a
// response that is not below the group order; whether the signature verifies is Verify's to say.
func ParseSignatureHex(s string) (mnjubjub.Signature, error) {
	var sig mnjubjub.Signature
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil || len(b) != 96 {
		return sig, errors.New("midnight signature: want 96 bytes of hex (announcement x, y, response)")
	}
	for i, dst := range []*fr.Element{&sig.Announcement.X, &sig.Announcement.Y} {
		v := new(big.Int).SetBytes(b[32*i : 32*i+32])
		if v.Cmp(fr.Modulus()) >= 0 {
			return sig, errors.New("midnight signature: coordinate out of range")
		}
		dst.SetBigInt(v)
	}
	if !sig.Announcement.IsOnCurve() || !mnjubjub.InSubgroup(&sig.Announcement) {
		return sig, errors.New("midnight signature: announcement is not in the JubJub subgroup")
	}
	sig.Response = new(big.Int).SetBytes(b[64:])
	if sig.Response.Cmp(mnjubjub.Order()) >= 0 {
		return sig, errors.New("midnight signature: response is not below the group order")
	}
	return sig, nil
}
