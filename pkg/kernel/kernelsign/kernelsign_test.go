// Copied from certen-contracts/kernel-spec/validator-kit/kernelsign/kernelsign_test.go (kernel-spec draft of 2026-12-04).
// Byte-identical to the source below this header; do not edit here, change the source and re-copy. Only change: the vector file path now reads testdata/ (copied from kernel-spec unchanged).

package kernelsign

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"regexp"
	"testing"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// The Solidity tests (test/VerifierV1.t.sol) verify, through the EVM's own BLS precompiles, the keys, proofs of
// possession and aggregates in test/BlsVectors.sol. These tests show this package produces exactly those bytes,
// so what it signs is what VerifierV1 accepts.

func testKey(t *testing.T, i int) *SecretKey {
	h := sha256.Sum256([]byte(fmt.Sprint("certen-kernel-test-key:", i)))
	k, err := SecretKeyFromBytes(h[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func vectorsFile(t *testing.T) string {
	b, err := os.ReadFile("testdata/BlsVectors.sol")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func find(t *testing.T, src, pattern string) string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("not found: %s", pattern)
	}
	return m[1]
}

func TestKeysAndProofsMatchTheContractVectors(t *testing.T) {
	src := vectorsFile(t)
	for i := 0; i < 7; i++ {
		k := testKey(t, i)
		if hex.EncodeToString(EncodeG2(k.PublicKey())) != find(t, src, fmt.Sprintf(`if \(i == %d\) return hex"([0-9a-f]{512})"`, i)) {
			t.Errorf("key %d differs", i)
		}
		pop, err := k.ProofOfPossession()
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(EncodeG1(pop)) != find(t, src, fmt.Sprintf(`function pop[\s\S]*?if \(i == %d\) return hex"([0-9a-f]{256})"`, i)) {
			t.Errorf("pop %d differs", i)
		}
	}
}

func TestAggregatesMatchTheContractVectors(t *testing.T) {
	src := vectorsFile(t)
	re := regexp.MustCompile(`if \(m == 0x([0-9a-f]{64}) && bitmap == (\d+)\) return hex"([0-9a-f]{256})"`)
	all := re.FindAllStringSubmatch(src, -1)
	if len(all) < 12 {
		t.Fatalf("expected at least 12 aggregate vectors, found %d", len(all))
	}
	for _, v := range all {
		var m [32]byte
		mb, _ := hex.DecodeString(v[1])
		copy(m[:], mb)
		var bm int
		fmt.Sscan(v[2], &bm)
		var sigs []bls.G1Affine
		var keys []bls.G2Affine
		var signers []int
		for i := 0; i < 7; i++ {
			if bm>>i&1 == 1 {
				k := testKey(t, i)
				s, err := k.Sign(m)
				if err != nil {
					t.Fatal(err)
				}
				sigs = append(sigs, s)
				keys = append(keys, k.PublicKey())
				signers = append(signers, i)
			}
		}
		agg := Aggregate(sigs)
		if hex.EncodeToString(EncodeG1(agg)) != v[3] {
			t.Errorf("aggregate m=%s bitmap=%d differs", v[1][:8], bm)
		}
		if !Verify(keys, m, agg) {
			t.Errorf("own verify failed m=%s bitmap=%d", v[1][:8], bm)
		}
		ev, err := Evidence(signers, agg)
		if err != nil || len(ev) != 160 || new(big.Int).SetBytes(ev[:32]).Int64() != int64(bm) {
			t.Errorf("evidence layout m=%s bitmap=%d", v[1][:8], bm)
		}
	}
}

func TestHashToCurveMatchesTheContractVectors(t *testing.T) {
	src := vectorsFile(t)
	re := regexp.MustCompile(`if \(i == \d\) return \(0x([0-9a-f]{64}), hex"([0-9a-f]{256})"\)`)
	all := re.FindAllStringSubmatch(src, -1)
	if len(all) != 4 {
		t.Fatalf("expected 4 hash-to-curve vectors, found %d", len(all))
	}
	for _, v := range all {
		m, _ := hex.DecodeString(v[1])
		p, err := bls.HashToG1(m, []byte(DstSig))
		if err != nil || hex.EncodeToString(EncodeG1(p)) != v[2] {
			t.Errorf("h2c %s differs", v[1][:8])
		}
	}
}

func TestVerifyRefuses(t *testing.T) {
	var m [32]byte
	m[0] = 1
	k0, k1 := testKey(t, 0), testKey(t, 1)
	s0, _ := k0.Sign(m)
	if Verify([]bls.G2Affine{k1.PublicKey()}, m, s0) {
		t.Error("wrong key accepted")
	}
	m2 := m
	m2[31] = 9
	if Verify([]bls.G2Affine{k0.PublicKey()}, m2, s0) {
		t.Error("wrong message accepted")
	}
	pop, _ := k0.ProofOfPossession()
	if Verify([]bls.G2Affine{k0.PublicKey()}, m, pop) {
		t.Error("proof of possession accepted as a signature")
	}
	if _, err := Evidence([]int{1, 1}, s0); err == nil {
		t.Error("repeated signer accepted")
	}
}

func TestMessageForLayout(t *testing.T) {
	// abi.encode of six 32-byte words: changing any input changes the message.
	var v, k [20]byte
	var n, l [32]byte
	base := MessageFor(big.NewInt(1), v, n, k, l)
	v[19] = 1
	if MessageFor(big.NewInt(1), v, n, k, l) == base || MessageFor(big.NewInt(2), [20]byte{}, n, k, l) == base {
		t.Error("message does not bind its inputs")
	}
}

// The message VerifierV1.messageFor returned in test/VerifierV1.t.sol (verifier and kernel addresses as Foundry
// deploys them, chain 31337, network keccak256("kermit")); the aggregates for it are verified on chain.
func TestMessageForEqualsTheContract(t *testing.T) {
	addr := func(s string) (a [20]byte) { b, _ := hex.DecodeString(s); copy(a[:], b); return }
	var leaf [32]byte
	lb, _ := hex.DecodeString("c5d8f137f4d2356f123cd4c8b3149971ecd2815f05be1a9841f0b314618e616f")
	copy(leaf[:], lb)
	net := keccak([]byte("kermit"))
	m := MessageFor(big.NewInt(31337), addr("5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f"), net, addr("F62849F9A0B5Bf2913b396098F7c7019b51A820a"), leaf)
	if hex.EncodeToString(m[:]) != "e5c0d44e1a2df1b0d8d283295f00246c82d831959d343355ffb2bb3165bb0c3d" {
		t.Fatalf("message differs: %x", m)
	}
}
