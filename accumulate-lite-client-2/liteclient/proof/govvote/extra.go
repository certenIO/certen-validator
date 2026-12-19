// Copyright 2026 Certen Protocol

package govvote

import (
	"fmt"
	"sort"

	"gitlab.com/accumulatenetwork/accumulate/pkg/url"
	"gitlab.com/accumulatenetwork/accumulate/protocol"
)

// RequiredByTransaction is what a transaction itself requires of the vote, beyond its principal's authority set:
// the extra authorities that must each approve it (canonical spelling, sorted, no repeats), and whether disabled
// authorities are still required (Body.Type().RequireAuthorization()).
type RequiredByTransaction struct {
	Extra          []string
	IgnoreDisabled bool
}

// DeriveRequired derives RequiredByTransaction from the transaction alone, by the rules of the CLI
// (consolidated_governance-proof extraAuthoritiesFromTransaction), which mirror the executor (SPEC-C C-3.43, C-3.46):
//
//   - every Header.Authorities entry;
//   - the authorities a creation body names (createIdentity, createTokenAccount, createDataAccount, createToken,
//     createKeyBook);
//   - updateKeyPage: the delegate of each added entry, and the delegate of each updated entry's NEW entry;
//   - updateAccountAuth: each added authority.
//
// An operation it does not know is an error, never "requires nothing": assuming nothing would understate the vote.
// VerifyEvidence derives these instead of reading them from the evidence (SPEC-C D-2).
func DeriveRequired(txn *protocol.Transaction) (RequiredByTransaction, error) {
	var out RequiredByTransaction
	if txn == nil || txn.Body == nil {
		return out, fmt.Errorf("the transaction has no body")
	}
	var found []*url.URL
	found = append(found, txn.Header.Authorities...)

	switch body := txn.Body.(type) {
	case *protocol.CreateIdentity:
		found = append(found, body.Authorities...)
	case *protocol.CreateTokenAccount:
		found = append(found, body.Authorities...)
	case *protocol.CreateDataAccount:
		found = append(found, body.Authorities...)
	case *protocol.CreateToken:
		found = append(found, body.Authorities...)
	case *protocol.CreateKeyBook:
		found = append(found, body.Authorities...)
	case *protocol.UpdateKeyPage:
		for _, op := range body.Operation {
			switch op := op.(type) {
			case *protocol.AddKeyOperation:
				if op.Entry.Delegate != nil {
					found = append(found, op.Entry.Delegate)
				}
			case *protocol.UpdateKeyOperation:
				// The executor treats the NEW entry's delegate as new: the old entry can match on the key hash alone.
				if op.NewEntry.Delegate != nil {
					found = append(found, op.NewEntry.Delegate)
				}
			case *protocol.RemoveKeyOperation, *protocol.SetThresholdKeyPageOperation,
				*protocol.UpdateAllowedKeyPageOperation, *protocol.SetRejectThresholdKeyPageOperation,
				*protocol.SetResponseThresholdKeyPageOperation:
			default:
				return out, fmt.Errorf("a key page operation %v: whether it requires another authority cannot be "+
					"told, and assuming it does not would understate the vote", op.Type())
			}
		}
	case *protocol.UpdateAccountAuth:
		for _, op := range body.Operations {
			switch op := op.(type) {
			case *protocol.AddAccountAuthorityOperation:
				if op.Authority != nil {
					found = append(found, op.Authority)
				}
			case *protocol.EnableAccountAuthOperation, *protocol.DisableAccountAuthOperation,
				*protocol.RemoveAccountAuthorityOperation:
			default:
				return out, fmt.Errorf("an account auth operation %v: whether it requires another authority cannot "+
					"be told, and assuming it does not would understate the vote", op.Type())
			}
		}
	}

	out.IgnoreDisabled = txn.Body.Type().RequireAuthorization()
	seen := map[string]bool{}
	for _, u := range found {
		if u == nil {
			continue
		}
		n := normalizeAccURL(u.String())
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out.Extra = append(out.Extra, n)
	}
	sort.Strings(out.Extra)
	return out, nil
}
