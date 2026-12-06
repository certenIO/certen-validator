// Copyright 2026 Certen Protocol

// Package kformat recognises a kernel-format intent (certen-contracts kernel-spec/derivation/DERIVATION_V1.md
// sections 2 and 4) in a transaction as Accumulate's v3 API renders it, and builds its legs' kernel leaves.
//
// A kernel intent is a WriteData whose DoubleHash entry is [index, payload_1, ..., payload_n]: item 0 begins with
// the index magic ("CERTEN-KERNEL-INDEX" then 13 zero bytes) followed by the derivation version word. A CERTEN
// four-blob intent's items are JSON objects (they begin with '{'), so no item 0 can be both. Recognition here is
// by the index layout only; it proves nothing. Whether the intent is genuine (executed, own authority, D-7) is the
// kernel observer's business (pkg/kernel/intents), which re-reads every fact from the validator's own node.
//
// Pure: no network, no state. Leaves come from pkg/kernel/derivation (a byte-identical copy of the kernel-spec
// validator-kit), so a leaf here is the one CertenKernel.leafOf computes.
package kformat

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

// Memo is the optional discovery hint a kernel intent's header carries (DERIVATION_V1 section 9). Not required:
// the gateway's write_data sets no memo.
const Memo = "CERTEN_KERNEL_V1"

// Intent is one kernel-format WriteData as the v3 API rendered it. Nothing in it is trusted.
type Intent struct {
	TxHash    [32]byte // the main-chain entry (transaction hash); zero when the record does not state one
	Principal string   // the header's principal as written
	Memo      string   // the header's memo, if any
	// OnMainChain is false when the record names a chain other than "main" (the transaction as executed lives on
	// the principal's main chain; other records are copies and are not intents of their own).
	OnMainChain bool
	Items       [][]byte
	// Version is word 1 of the index when it fits 64 bits; derivation.Version (1) is the only one defined.
	Version uint64
	// WellFormed is true when the index passes DERIVATION_V1 section 4 and D-4..D-6 and the entry has exactly one
	// payload item per leg; Legs is set only then. Problem says why not, otherwise.
	WellFormed bool
	Legs       []derivation.Leg
	Problem    string
}

// TxHashHex is the transaction hash as lower-case hex, "" when unknown.
func (in *Intent) TxHashHex() string {
	if in.TxHash == ([32]byte{}) {
		return ""
	}
	return hex.EncodeToString(in.TxHash[:])
}

// HasIndexMagic reports whether b begins with word 0 of a kernel index.
func HasIndexMagic(b []byte) bool {
	return len(b) >= 32 && bytes.Equal(b[:32], derivation.Magic[:])
}

// ClassifyItems reads a DoubleHash entry's items. ok is false when item 0 is not a kernel index at all (no magic):
// such an entry is not a kernel intent. When ok, the returned Intent carries the version and, if the index is well
// formed for this entry, its legs.
func ClassifyItems(items [][]byte) (*Intent, bool) {
	if len(items) == 0 || !HasIndexMagic(items[0]) {
		return nil, false
	}
	in := &Intent{Items: items}
	if len(items[0]) >= 64 {
		v := new(big.Int).SetBytes(items[0][32:64])
		if v.IsUint64() {
			in.Version = v.Uint64()
		}
	}
	switch {
	case in.Version != derivation.Version:
		in.Problem = fmt.Sprintf("index version %d is not derivation version %d", in.Version, derivation.Version)
	default:
		legs, err := derivation.ParseIndex(items[0])
		switch {
		case err != nil:
			in.Problem = "index is ill formed (DERIVATION_V1 section 4, D-4..D-6)"
		case len(items) != len(legs)+1:
			in.Problem = fmt.Sprintf("entry has %d items, the index names %d legs (D-3)", len(items), len(legs))
		default:
			in.WellFormed, in.Legs = true, legs
		}
	}
	return in, true
}

// ClassifyRecord reads a v3 record: a chain-entry record ({name, type, entry, value: {message: {transaction}}}), a
// message ({transaction}) or a bare transaction ({header, body}). ok is true only for a WriteData whose entry is
// DoubleHash and whose item 0 begins with the index magic.
func ClassifyRecord(d map[string]interface{}) (*Intent, bool) {
	if d == nil {
		return nil, false
	}
	tx, value := findTransaction(d)
	if tx == nil {
		return nil, false
	}
	header, _ := tx["header"].(map[string]interface{})
	body, _ := tx["body"].(map[string]interface{})
	if t, _ := body["type"].(string); !strings.EqualFold(t, "writeData") {
		return nil, false
	}
	entry, _ := body["entry"].(map[string]interface{})
	if t, _ := entry["type"].(string); !strings.EqualFold(t, "doubleHash") {
		return nil, false
	}
	raw, _ := entry["data"].([]interface{})
	if len(raw) == 0 {
		return nil, false
	}
	first, _ := raw[0].(string)
	b0, err := decodeHex(first)
	if err != nil || !HasIndexMagic(b0) {
		return nil, false
	}
	items := make([][]byte, len(raw))
	items[0] = b0
	for i := 1; i < len(raw); i++ {
		s, _ := raw[i].(string)
		if items[i], err = decodeHex(s); err != nil {
			items[i] = nil
		}
	}
	in, _ := ClassifyItems(items)
	if err != nil && in.Problem == "" {
		in.WellFormed, in.Legs, in.Problem = false, nil, "an entry item is not hex"
	}
	in.Principal, _ = header["principal"].(string)
	in.Memo, _ = header["memo"].(string)
	in.OnMainChain = true
	if name, ok := d["name"].(string); ok && name != "main" {
		in.OnMainChain = false
	}
	in.TxHash, _ = recordHash(d, value, tx)
	return in, true
}

// findTransaction locates the transaction in the record shapes the v3 API returns.
func findTransaction(d map[string]interface{}) (tx, value map[string]interface{}) {
	value, _ = d["value"].(map[string]interface{})
	if value != nil {
		if msg, ok := value["message"].(map[string]interface{}); ok {
			if mt, ok := msg["type"].(string); ok && mt != "transaction" {
				return nil, value
			}
			if t, ok := msg["transaction"].(map[string]interface{}); ok {
				return t, value
			}
		}
		if t, ok := value["transaction"].(map[string]interface{}); ok {
			return t, value
		}
	}
	if msg, ok := d["message"].(map[string]interface{}); ok {
		if mt, ok := msg["type"].(string); ok && mt != "transaction" {
			return nil, value
		}
		if t, ok := msg["transaction"].(map[string]interface{}); ok {
			return t, value
		}
	}
	if t, ok := d["transaction"].(map[string]interface{}); ok {
		return t, value
	}
	if _, ok := d["body"].(map[string]interface{}); ok {
		return d, value
	}
	return nil, value
}

// recordHash is the main-chain entry (the transaction hash). When the record also names the message id, the two
// must agree; otherwise no hash is stated.
func recordHash(d, value, tx map[string]interface{}) ([32]byte, bool) {
	var out [32]byte
	s, _ := d["entry"].(string)
	idh := ""
	if value != nil {
		if id, ok := value["id"].(string); ok {
			idh = idHash(id)
		}
	} else if id, ok := d["id"].(string); ok {
		idh = idHash(id) // a message record ({recordType: message, id, message})
	}
	switch {
	case s == "" && idh != "":
		s = idh
	case s != "" && idh != "" && !strings.EqualFold(strings.TrimPrefix(s, "0x"), idh):
		return out, false
	case s == "":
		s, _ = tx["hash"].(string)
	}
	b, err := decodeHex(s)
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// idHash reads the hash of a message id, "acc://<hash>@<account>" or "acc://<hash>".
func idHash(id string) string {
	id = strings.TrimPrefix(id, "acc://")
	if i := strings.IndexByte(id, '@'); i == 64 {
		return strings.ToLower(id[:64])
	}
	if len(id) == 64 {
		if _, err := hex.DecodeString(id); err == nil {
			return strings.ToLower(id)
		}
	}
	return ""
}

func decodeHex(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if s == "" {
		return nil, errors.New("empty")
	}
	return hex.DecodeString(s)
}

// ErrNoLeg is returned by LeafFor when the intent has no leg for the asked (chain, kernel).
var ErrNoLeg = errors.New("kformat: the index has no leg for this chain and kernel")

// LeafFor is the kernel leaf of the leg for (chainID, kernel), exactly as CertenKernel.leafOf(kind, fields,
// payloadHash) computes it on that chain at that kernel address with sourceHash = accountID (the principal's id for
// EXECUTE, the control account's for CONTROL): derivation.Derive over the index and the payload items. It also
// applies D-11: the leg's payload hash must be keccak256 of its item, so the leaf names the bytes a relayer hands
// the kernel.
func (in *Intent) LeafFor(txHash, accountID [32]byte, kernel [20]byte, chainID *big.Int) ([32]byte, error) {
	var zero [32]byte
	if !in.WellFormed {
		return zero, fmt.Errorf("kformat: not a well-formed kernel intent: %s", in.Problem)
	}
	others := make([][32]byte, len(in.Items)-1)
	for i := 1; i < len(in.Items); i++ {
		others[i-1] = derivation.Sha256(in.Items[i])
	}
	ok, leaf, _, _ := derivation.Derive(in.Items[0], others, txHash, accountID, kernel, chainID)
	if !ok {
		return zero, ErrNoLeg
	}
	for i, g := range in.Legs {
		if g.ChainID.Cmp(chainID) == 0 && g.Kernel == kernel {
			if derivation.Keccak(in.Items[i+1]) != g.PayloadHash {
				return zero, fmt.Errorf("kformat: leg %d: payload hash is not keccak256 of item %d (D-11)", i+1, i+1)
			}
		}
	}
	return leaf, nil
}

// EntryHash is the DoubleHash entry hash of the items (the intent commitment ZKLC P_intent proves).
func (in *Intent) EntryHash() [32]byte { return derivation.EntryHash(in.Items) }

// AccountID is Accumulate's account id of a kernel URL (sha256 of host and path, no scheme), with the kernel's URL
// grammar applied (lower case, at least one path segment, no trailing slash).
func AccountID(url string) ([32]byte, error) { return derivation.PrincipalAccountID(url) }
