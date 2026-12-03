// Copyright 2026 Certen Protocol

package midnightlane

import (
	"fmt"

	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// The account contract's pin and genuineness check live in pkg/midnight (genuine.go), where the offline proof verifier
// can use them too; these names keep the lane's.
var (
	AccountVerifierKeys = midnight.AccountVerifierKeys
	ErrNotGenuine       = midnight.ErrNotGenuine
)

// CheckGenuine is midnight.CheckGenuine.
func CheckGenuine(state []byte) (*mnstate.ContractState, *mnstate.Account, error) {
	return midnight.CheckGenuine(state)
}

// CheckForMember refuses a genuine account that is not the member's: another network, another ADI, or a governing
// book other than the one the member's certified authority names (the account would refuse the execute itself).
func CheckForMember(a *mnstate.Account, chainID int64, adiHash, authorityBook [32]byte) error {
	if a.ChainID != uint64(chainID) {
		return fmt.Errorf("%w: it is for chain %d, the member is on %d", ErrNotGenuine, a.ChainID, chainID)
	}
	if a.ADIHash != adiHash {
		return fmt.Errorf("%w: it belongs to ADI hash %x, the member's ADI hashes to %x", ErrNotGenuine, a.ADIHash, adiHash)
	}
	if a.GoverningBook != authorityBook {
		return fmt.Errorf("the certified key book %x is not the account's governing book %x", authorityBook, a.GoverningBook)
	}
	return nil
}

// SetOf is an account's validator set as pkg/midnight states it.
func SetOf(a *mnstate.Account) midnight.ValidatorSet {
	var s midnight.ValidatorSet
	for i := 0; i < midnight.Slots; i++ {
		s.Keys[i], s.Powers[i] = a.Validators[i], a.Powers[i]
	}
	s.Threshold = a.Threshold
	return s
}
