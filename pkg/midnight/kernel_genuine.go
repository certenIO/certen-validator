// Copyright 2026 Certen Protocol

package midnight

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// KernelVerifierKeys pins the kernel release (midnight/contracts/certen_kernel.compact, draft 2: the shielded branch of execute sends 0 on an unshielded payment): SHA-256 of each
// operation's tagged verifier key as `compact compile` 0.36.0 writes it (midnight/scripts/compile-kernel.sh,
// contracts/managed/certen_kernel/keys/<op>.verifier, copied to testdata/kernel-keys). deposit is the account's own
// deposit circuit, byte for byte.
var KernelVerifierKeys = map[string]string{
	"control":         "ce5d64b9556511a16ef01e19c879ad85ea2a75a8355ac1de39ac43bad0c4737b",
	"deposit":         "f22102ffe64fee908f6fdeafeea611f984897ded404884093acc222520ca16f4",
	"depositShielded": "d398ad2cc84f5675a13237d0a83fc9ebf00d92705b4a39a30aae451f32ea3e8d",
	"execute":         "b537f2280b1379dc667cabc048f205d7f5751d37bd0a7ba09db93f2b387cb15b",
}

// CheckGenuineKernel refuses a contract unless it is the pinned kernel release (exactly its operations and verifier
// keys), immutable (an empty maintenance committee), with a kernel ledger, on this network (MIDNIGHT-KERNEL 5). The
// checks that depend on the intent (the principal's account id, the verifier record the set file lists) are the
// caller's.
func CheckGenuineKernel(cs *mnstate.ContractState, network uint64) (*mnstate.Kernel, error) {
	if len(cs.Operations) != len(KernelVerifierKeys) {
		names := make([]string, 0, len(cs.Operations))
		for _, op := range cs.Operations {
			names = append(names, op.Name)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("%w: its operations are %v, the kernel's are %d", ErrNotGenuine, names, len(KernelVerifierKeys))
	}
	for name, want := range KernelVerifierKeys {
		op, ok := cs.Operation(name)
		if !ok {
			return nil, fmt.Errorf("%w: it has no %s operation", ErrNotGenuine, name)
		}
		got := sha256.Sum256(op.TaggedVerifierKey())
		if hex.EncodeToString(got[:]) != want {
			return nil, fmt.Errorf("%w: its %s verifier key is %x, the kernel's is %s", ErrNotGenuine, name, got, want)
		}
	}
	if len(cs.Maintenance.Committee) != 0 {
		return nil, fmt.Errorf("%w: it is upgradable (a maintenance committee of %d keys)", ErrNotGenuine, len(cs.Maintenance.Committee))
	}
	k, err := mnstate.KernelFromState(cs)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotGenuine, err)
	}
	if k.ChainID != network {
		return nil, fmt.Errorf("%w: it is bound to network %d, not %d", ErrNotGenuine, k.ChainID, network)
	}
	return k, nil
}

// DecodeGenuineKernel decodes a serialized contract state and checks it with CheckGenuineKernel.
func DecodeGenuineKernel(state []byte, network uint64) (*mnstate.ContractState, *mnstate.Kernel, error) {
	cs, err := mnstate.Decode(state)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: its state does not decode: %v", ErrNotGenuine, err)
	}
	k, err := CheckGenuineKernel(cs, network)
	return cs, k, err
}
