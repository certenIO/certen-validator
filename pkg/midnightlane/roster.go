// Copyright 2026 Certen Protocol

// Package midnightlane settles CERTEN members on Midnight networks.
//
// A Midnight member is one unshielded transfer from an ADI's account contract (midnight/contracts/certen_account.compact),
// which executes it only with a quorum of the validators' JubJub Schnorr signatures over the member's leaf
// (pkg/midnight). Every validator queues the member from its own committed round (consensus enqueueMidnight); the
// member's leader collects the quorum's signatures from its peers, each of which rebuilds the member from its own queue
// and signs only an identical leaf; the leader relays the signed transfer through its submitter sidecar, reads the
// outcome from its own indexer and node, and hands it to Phase 7-9 like any other member. Nothing the submitter or a
// peer reports is relied on unchecked: the account contract checks every signature, and the outcome is read from
// finalized chain state.
package midnightlane

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
	"github.com/certen/independant-validator/pkg/midnight"
)

// RosterEnv lists the validators that sign for Midnight accounts, in slot order: "id:pubkey:power,..." with pubkey as
// midnight.PointHex (x then y, 128 hex characters) and power in [1, 65535]. At most midnight.Slots entries. It must be
// identical on every validator (read from the shared environment), and it is the set new accounts are deployed with: a
// validator signs for an account only when the account's finalized set is exactly this roster.
const RosterEnv = "CERTEN_MIDNIGHT_VALIDATORS"

// RosterEntry is one validator's slot.
type RosterEntry struct {
	ID    string
	Key   mnjubjub.Point
	Power uint16
}

// Roster is the Midnight validator set.
type Roster struct {
	Entries   []RosterEntry
	Threshold uint32
}

// ParseRoster reads a RosterEnv value. The threshold is the least power that is at least two thirds of the total
// (the account contract's own rule: 3·t ≥ 2·total).
func ParseRoster(raw string) (*Roster, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%s is not set", RosterEnv)
	}
	r := &Roster{}
	ids := map[string]bool{}
	keys := map[string]bool{}
	var total uint64
	for _, part := range strings.Split(raw, ",") {
		f := strings.Split(strings.TrimSpace(part), ":")
		if len(f) != 3 {
			return nil, fmt.Errorf("%s: %q is not id:pubkey:power", RosterEnv, part)
		}
		id := strings.TrimSpace(f[0])
		if id == "" || ids[id] {
			return nil, fmt.Errorf("%s: validator id %q is empty or repeated", RosterEnv, id)
		}
		pk, err := midnight.ParsePointHex(f[1])
		if err != nil {
			return nil, fmt.Errorf("%s: validator %s: %w", RosterEnv, id, err)
		}
		if keys[midnight.PointHex(pk)] {
			return nil, fmt.Errorf("%s: validator %s repeats another validator's key", RosterEnv, id)
		}
		p, err := strconv.ParseUint(strings.TrimSpace(f[2]), 10, 16)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("%s: validator %s power %q is not in [1, 65535]", RosterEnv, id, f[2])
		}
		ids[id], keys[midnight.PointHex(pk)] = true, true
		r.Entries = append(r.Entries, RosterEntry{ID: id, Key: pk, Power: uint16(p)})
		total += p
	}
	if len(r.Entries) > midnight.Slots {
		return nil, fmt.Errorf("%s lists %d validators; an account has %d slots", RosterEnv, len(r.Entries), midnight.Slots)
	}
	r.Threshold = uint32((2*total + 2) / 3)
	return r, nil
}

// RosterFromEnv reads RosterEnv.
func RosterFromEnv() (*Roster, error) { return ParseRoster(os.Getenv(RosterEnv)) }

// Set is the roster as an account's validator set: entry i in slot i, the rest the identity point with power 0.
func (r *Roster) Set() midnight.ValidatorSet {
	var s midnight.ValidatorSet
	for i := 0; i < midnight.Slots; i++ {
		s.Keys[i] = identity()
	}
	for i, e := range r.Entries {
		s.Keys[i], s.Powers[i] = e.Key, e.Power
	}
	s.Threshold = r.Threshold
	return s
}

// Entry is the validator with that id.
func (r *Roster) Entry(id string) (int, RosterEntry, bool) {
	for i, e := range r.Entries {
		if e.ID == id {
			return i, e, true
		}
	}
	return -1, RosterEntry{}, false
}

// CheckOwnKey refuses a roster that does not list this validator under its own key: it would sign with a key no
// account accepts, or under another validator's slot.
func (r *Roster) CheckOwnKey(validatorID string, key *midnight.Key) error {
	_, e, ok := r.Entry(validatorID)
	if !ok {
		return fmt.Errorf("%s does not list this validator (%s)", RosterEnv, validatorID)
	}
	pk := key.PublicKey()
	if !e.Key.Equal(&pk) {
		return fmt.Errorf("%s lists validator %s with key %s, but its Midnight key is %s", RosterEnv, validatorID,
			midnight.PointHex(e.Key), midnight.PointHex(pk))
	}
	return nil
}

// ErrSetDiffers: an account's set is not the roster (it awaits a rotation, or was deployed with another set).
var ErrSetDiffers = errors.New("the account's validator set is not the roster")

// SameSet reports whether an account's set is exactly the roster's, slot by slot.
func (r *Roster) SameSet(s midnight.ValidatorSet) error {
	want := r.Set()
	if s.Threshold != want.Threshold {
		return fmt.Errorf("%w: threshold %d, roster %d", ErrSetDiffers, s.Threshold, want.Threshold)
	}
	for i := 0; i < midnight.Slots; i++ {
		if s.Powers[i] != want.Powers[i] || !s.Keys[i].Equal(&want.Keys[i]) {
			return fmt.Errorf("%w: slot %d differs", ErrSetDiffers, i)
		}
	}
	return nil
}

func identity() mnjubjub.Point {
	var p mnjubjub.Point
	p.X.SetZero()
	p.Y.SetOne()
	return p
}
