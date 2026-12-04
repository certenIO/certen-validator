// Copied from certen-contracts/kernel-spec/validator-kit/kernelsign/kernelsign.go (kernel-spec draft of 2026-12-04).
// Byte-identical to the source below this header; do not edit here, change the source and re-copy.

// Package kernelsign is the validator side of VerifierV1 (kernel-spec/src/VerifierV1.sol): the message, RFC 9380
// hash to G1 under the verifier's domain tag, BLS signing and aggregation, proofs of possession, and the
// EIP-2537 encodings the contract reads. Draft, unaudited.
package kernelsign

import (
	"errors"
	"math/big"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"golang.org/x/crypto/sha3"
)

const (
	// DstSig and DstPop must equal VerifierV1.DST_SIG and DST_POP.
	DstSig = "CERTEN-KERNEL-LEAF-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"
	DstPop = "CERTEN-KERNEL-POP-V1_BLS12381G1_XMD:SHA-256_SSWU_RO_"
)

// Tag must equal VerifierV1.TAG: bytes32("certen:bls:kernel-leaf:v1").
var Tag = func() (t [32]byte) { copy(t[:], "certen:bls:kernel-leaf:v1"); return }()

func keccak(b ...[]byte) (o [32]byte) {
	h := sha3.NewLegacyKeccak256()
	for _, x := range b {
		h.Write(x)
	}
	copy(o[:], h.Sum(nil))
	return
}

func addrWord(a [20]byte) []byte { w := make([]byte, 32); copy(w[12:], a[:]); return w }

// MessageFor equals VerifierV1.messageFor: keccak256(abi.encode(TAG, chainid, verifier, network, kernel, leaf)).
func MessageFor(chainID *big.Int, verifier [20]byte, network [32]byte, kernel [20]byte, leaf [32]byte) [32]byte {
	c := make([]byte, 32)
	chainID.FillBytes(c)
	return keccak(Tag[:], c, addrWord(verifier), network[:], addrWord(kernel), leaf[:])
}

// SecretKey is a validator's BLS scalar.
type SecretKey struct{ s big.Int }

// SecretKeyFromBytes reduces 32 bytes modulo the group order; zero is refused.
func SecretKeyFromBytes(b []byte) (*SecretKey, error) {
	var e fr.Element
	e.SetBytes(b)
	if e.IsZero() {
		return nil, errors.New("kernelsign: zero key")
	}
	k := &SecretKey{}
	e.BigInt(&k.s)
	return k, nil
}

// PublicKey is s·G2.
func (k *SecretKey) PublicKey() bls.G2Affine {
	_, _, _, g2 := bls.Generators()
	var p bls.G2Affine
	p.ScalarMultiplication(&g2, &k.s)
	return p
}

func (k *SecretKey) sign(msg []byte, dst string) (bls.G1Affine, error) {
	h, err := bls.HashToG1(msg, []byte(dst))
	if err != nil {
		return bls.G1Affine{}, err
	}
	var s bls.G1Affine
	s.ScalarMultiplication(&h, &k.s)
	return s, nil
}

// Sign signs the 32-byte kernel message.
func (k *SecretKey) Sign(msg [32]byte) (bls.G1Affine, error) { return k.sign(msg[:], DstSig) }

// ProofOfPossession is the key holder's signature over its own public key in EIP-2537 encoding, under DstPop.
func (k *SecretKey) ProofOfPossession() (bls.G1Affine, error) {
	pk := k.PublicKey()
	return k.sign(EncodeG2(pk), DstPop)
}

// Aggregate adds signatures.
func Aggregate(sigs []bls.G1Affine) bls.G1Affine {
	var acc bls.G1Jac
	for i := range sigs {
		var j bls.G1Jac
		j.FromAffine(&sigs[i])
		if i == 0 {
			acc = j
		} else {
			acc.AddAssign(&j)
		}
	}
	var a bls.G1Affine
	a.FromJacobian(&acc)
	return a
}

// Verify checks sig against the sum of keys over msg, as the contract does (for tests and for peers).
func Verify(keys []bls.G2Affine, msg [32]byte, sig bls.G1Affine) bool {
	if len(keys) == 0 || sig.IsInfinity() || !sig.IsInSubGroup() {
		return false
	}
	var agg bls.G2Jac
	for i := range keys {
		if !keys[i].IsInSubGroup() || keys[i].IsInfinity() {
			return false
		}
		var j bls.G2Jac
		j.FromAffine(&keys[i])
		if i == 0 {
			agg = j
		} else {
			agg.AddAssign(&j)
		}
	}
	var ak bls.G2Affine
	ak.FromJacobian(&agg)
	h, err := bls.HashToG1(msg[:], []byte(DstSig))
	if err != nil {
		return false
	}
	_, _, _, g2 := bls.Generators()
	var ng2 bls.G2Affine
	ng2.Neg(&g2)
	ok, err := bls.PairingCheck([]bls.G1Affine{sig, h}, []bls.G2Affine{ng2, ak})
	return err == nil && ok
}

func fpBytes(e fp.Element) []byte {
	b := e.Bytes()
	o := make([]byte, 64)
	copy(o[16:], b[:])
	return o
}

// EncodeG1 is the EIP-2537 encoding (128 bytes).
func EncodeG1(p bls.G1Affine) []byte { return append(fpBytes(p.X), fpBytes(p.Y)...) }

// EncodeG2 is the EIP-2537 encoding (256 bytes).
func EncodeG2(p bls.G2Affine) []byte {
	o := append(fpBytes(p.X.A0), fpBytes(p.X.A1)...)
	o = append(o, fpBytes(p.Y.A0)...)
	return append(o, fpBytes(p.Y.A1)...)
}

// Evidence is what the relayer hands the kernel for VerifierV1: the 32-byte signer bitmap (bit i = validator i
// in the verifier's order) then the 128-byte aggregate signature.
func Evidence(signers []int, aggregate bls.G1Affine) ([]byte, error) {
	var bm big.Int
	for _, i := range signers {
		if i < 0 || i >= 64 || bm.Bit(i) == 1 {
			return nil, errors.New("kernelsign: bad or repeated signer index")
		}
		bm.SetBit(&bm, i, 1)
	}
	w := make([]byte, 32)
	bm.FillBytes(w)
	return append(w, EncodeG1(aggregate)...), nil
}
