// Package mnstate decodes a serialized Midnight ContractState: the bytes the Midnight indexer returns as
// `contractAction { state }` (tag "midnight:contract-state[v8]:"). It is a port of the deserialization in
// midnight-ledger (branch ledger-9, commit b3a2d07): the storage DAG (serialize, storage-core), the Merkle Patricia
// tries behind HashMap and Array (storage), StateValue and ContractState (onchain-state), field-aligned values
// (base-crypto fab) and bounded Merkle trees (transient-crypto). Anything the Rust decoder refuses is refused here, and
// nothing is skipped: an unknown tag, version, discriminant or encoding is an error. See README.md.
package mnstate

import (
	"errors"
	"fmt"
)

// Errors returned by Decode and DecodeAccount. Every error wraps exactly one of these.
var (
	// ErrTag: the input does not start with the tag of a Midnight contract state.
	ErrTag = errors.New("mnstate: input is not a tagged Midnight contract state")
	// ErrVersion: the input is a contract state of a version this package does not decode.
	ErrVersion = errors.New("mnstate: unsupported contract state version")
	// ErrTruncated: the input ends inside a value.
	ErrTruncated = errors.New("mnstate: truncated input")
	// ErrTrailing: bytes follow the contract state.
	ErrTrailing = errors.New("mnstate: trailing bytes after the contract state")
	// ErrMalformed: the input is not a valid encoding (the Rust decoder refuses it too).
	ErrMalformed = errors.New("mnstate: malformed contract state")
	// ErrUnsupported: valid Midnight content this package deliberately does not decode (a legacy v2 verifier key).
	ErrUnsupported = errors.New("mnstate: unsupported contract state content")
	// ErrNotAccount: a valid contract state whose public ledger is not the CERTEN account's ledger.
	ErrNotAccount = errors.New("mnstate: not a CERTEN account ledger")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

func truncated(what string) error {
	return fmt.Errorf("%w: reading %s", ErrTruncated, what)
}

func notAccount(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotAccount, fmt.Sprintf(format, args...))
}
