// Package v1settest builds kernel V1 sets from deterministic throwaway keys, for tests only. The keys are derived
// from public seeds and must never be used outside tests.
package v1settest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
)

// Chain is the test chain id and its verifier.
const (
	ChainID  = "11155111"
	Verifier = "0x00000000000000000000000000000000000000a1"
	Kernel   = "0x00000000000000000000000000000000000000b2"
	Network  = "0x63657274656e2d746573742d6e6574776f726b00000000000000000000000000"

	Principal = "acc://kernel-test.acme/intents"
	Control   = "acc://kernel-test.acme/control"
	NetName   = "TestNet"
)

// Keys makes n deterministic test keys.
func Keys(n int) []*v1set.Key {
	out := make([]*v1set.Key, n)
	for i := range out {
		seed := sha256.Sum256([]byte(fmt.Sprintf("kernel-v1-test-key-%d", i)))
		k, err := v1set.NewKeyFromBytes(seed[:])
		if err != nil {
			panic(err)
		}
		out[i] = k
	}
	return out
}

// File is the set file for keys with the given powers (len(powers) keys).
func File(powers []uint64) (v1set.File, []*v1set.Key) {
	keys := Keys(len(powers))
	f := v1set.File{
		Network:               Network,
		AccumulateNetworkName: NetName,
		Chains:                []v1set.FileChain{{ChainID: ChainID, Verifier: Verifier, RPCEnv: "KERNEL_TEST_RPC"}},
		Kernels:               []v1set.FileKernel{{ChainID: ChainID, Kernel: Kernel, Principal: Principal, Control: Control}},
	}
	for i, k := range keys {
		pop, err := k.ProofOfPossession()
		if err != nil {
			panic(err)
		}
		f.Validators = append(f.Validators, v1set.FileValidator{
			ID:                fmt.Sprintf("validator-%d", i+1),
			PublicKey:         "0x" + hex.EncodeToString(kernelsign.EncodeG2(k.PublicKey())),
			ProofOfPossession: "0x" + hex.EncodeToString(kernelsign.EncodeG1(pop)),
			Power:             powers[i],
		})
	}
	return f, keys
}

// Set loads File(powers) through the production parser.
func Set(powers []uint64) (*v1set.Set, []*v1set.Key) {
	f, keys := File(powers)
	raw, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	s, err := v1set.Parse(raw)
	if err != nil {
		panic(err)
	}
	return s, keys
}
