// Copyright 2026 Certen Protocol

package midnight

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// AccountVerifierKeys pins the account contract: SHA-256 of each operation's tagged verifier key
// ("midnight:verifier-key[v7]:" ‖ key) as `compact compile` 0.36.0 writes it for midnight/contracts/certen_account.compact
// (contracts/managed/certen_account/keys/<op>.verifier), and as a deployed account holds it (read from the local network,
// account a733746d…, 2026-12-03). A contract whose operations are not exactly these is not a CERTEN account, whatever its
// state says: only these circuits check the validators' quorum.
var AccountVerifierKeys = map[string]string{
	"deposit": "f22102ffe64fee908f6fdeafeea611f984897ded404884093acc222520ca16f4",
	"execute": "1413b1e48974f983c0a51a1666a725d5fb760af85a826ebc88c3ebb98cb105d9",
	"rotate":  "937090231f890b2cb230f7011ccf8e47b9e5499e019bdddf2596ed367a1017ae",
}

// ErrNotGenuine: the contract is not a genuine, immutable CERTEN account for the member. Funds sent to it are not
// protected by the validators' quorum, so nothing is ever signed for it.
var ErrNotGenuine = errors.New("not a genuine CERTEN account")

// CheckGenuine decodes a contract's finalized state and refuses it unless it is a CERTEN account contract (pinned
// verifier keys, exactly the account's operations) that no one can change (an empty maintenance committee: the
// deployment replaced its authority, and no key can ever replace an operation).
func CheckGenuine(state []byte) (*mnstate.ContractState, *mnstate.Account, error) {
	cs, err := mnstate.Decode(state)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: its state does not decode: %v", ErrNotGenuine, err)
	}
	if len(cs.Operations) != len(AccountVerifierKeys) {
		names := make([]string, 0, len(cs.Operations))
		for _, op := range cs.Operations {
			names = append(names, op.Name)
		}
		sort.Strings(names)
		return nil, nil, fmt.Errorf("%w: its operations are %v", ErrNotGenuine, names)
	}
	for name, want := range AccountVerifierKeys {
		op, ok := cs.Operation(name)
		if !ok {
			return nil, nil, fmt.Errorf("%w: it has no %s operation", ErrNotGenuine, name)
		}
		got := sha256.Sum256(op.TaggedVerifierKey())
		if hex.EncodeToString(got[:]) != want {
			return nil, nil, fmt.Errorf("%w: its %s verifier key is %x, the account contract's is %s", ErrNotGenuine, name, got, want)
		}
	}
	if len(cs.Maintenance.Committee) != 0 {
		return nil, nil, fmt.Errorf("%w: it is upgradable (a maintenance committee of %d keys)", ErrNotGenuine, len(cs.Maintenance.Committee))
	}
	a, err := mnstate.AccountFromState(cs)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrNotGenuine, err)
	}
	return cs, a, nil
}
