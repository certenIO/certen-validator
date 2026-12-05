// Copyright 2026 Certen Protocol

package midnightlane

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/midnight"
)

// entry is one queued member as the lane keeps it, in memory and on disk.
type entry struct {
	member       *consensus.MidnightMember
	attestation  interface{}
	commitHeight uint64
	queuedAt     time.Time

	// txHash is the execute this validator submitted for the member and when, while it is in flight.
	txHash      string
	submittedAt time.Time

	// decided is the member's outcome as this validator knows it: "" while open, "settled" or "failed".
	decided   string
	reason    string
	decidedAt time.Time
	// settledTx is the transaction whose execute consumed the member's leaf (settled only).
	settledTx string
	// attested: this validator ran the member's proof cycle, or verified a peer's (NoteAttested); done.
	attested bool
	// peerCycle: a peer asked this validator to verify the member's proof cycle, so it is being run.
	peerCycle bool
}

func key(intentID string, chainID int64) string {
	return intentID + "/" + strconv.FormatInt(chainID, 10)
}

// persisted is an entry on disk. Every value is text, so the file reads without this package's types.
type persisted struct {
	IntentID      string `json:"intent_id"`
	ADIURL        string `json:"adi_url"`
	ChainID       int64  `json:"chain_id"`
	LegID         string `json:"leg_id"`
	Account       string `json:"account"`
	ADIHash       string `json:"adi_hash"`
	OperationID   string `json:"operation_id"`
	RecipientKind string `json:"recipient_kind"` // user, contract or shielded
	Recipient     string `json:"recipient"`      // a shielded recipient's coin key
	// RecipientEncryptionKey is a shielded recipient's encryption key; empty for the other kinds.
	RecipientEncryptionKey string          `json:"recipient_encryption_key,omitempty"`
	Token                  string          `json:"token"`
	Amount                 string          `json:"amount"`
	NotBefore              uint64          `json:"not_before"`
	NotAfter               uint64          `json:"not_after"`
	CommitHeight           uint64          `json:"commit_height"`
	Attestation            json.RawMessage `json:"attestation,omitempty"`
	QueuedAt               time.Time       `json:"queued_at"`
	TxHash                 string          `json:"tx_hash,omitempty"`
	SubmittedAt            time.Time       `json:"submitted_at,omitempty"`
	Decided                string          `json:"decided,omitempty"`
	Reason                 string          `json:"reason,omitempty"`
	DecidedAt              time.Time       `json:"decided_at,omitempty"`
	SettledTx              string          `json:"settled_tx,omitempty"`
	Attested               bool            `json:"attested,omitempty"`
	PeerCycle              bool            `json:"peer_cycle,omitempty"`
}

// AttestationCodec converts the opaque Phase 7-9 snapshot to and from JSON (the wiring supplies the batch path's).
type AttestationCodec interface {
	Encode(interface{}) (json.RawMessage, error)
	Decode(json.RawMessage) (interface{}, error)
}

func (e *entry) toDisk(codec AttestationCodec) (persisted, error) {
	m := e.member
	kind, recipient, encKey := midnight.TargetKindUser, m.Recipient.Address, ""
	switch {
	case m.Shielded != nil:
		kind, recipient, encKey = midnight.TargetKindShielded, m.Shielded.CoinKey, hex.EncodeToString(m.Shielded.EncryptionKey[:])
	case m.Recipient.Contract:
		kind = midnight.TargetKindContract
	}
	p := persisted{
		IntentID: m.IntentID, ADIURL: m.ADIURL, ChainID: m.ChainID, LegID: m.LegID,
		Account: hex.EncodeToString(m.Account[:]), ADIHash: hex.EncodeToString(m.ADIHash[:]),
		OperationID: hex.EncodeToString(m.OperationID[:]), RecipientKind: kind,
		Recipient: hex.EncodeToString(recipient[:]), RecipientEncryptionKey: encKey, Token: hex.EncodeToString(m.Token[:]),
		Amount:    m.Amount.String(),
		NotBefore: m.NotBefore, NotAfter: m.NotAfter, CommitHeight: e.commitHeight, QueuedAt: e.queuedAt,
		TxHash: e.txHash, SubmittedAt: e.submittedAt, Decided: e.decided, Reason: e.reason, DecidedAt: e.decidedAt,
		SettledTx: e.settledTx, Attested: e.attested, PeerCycle: e.peerCycle,
	}
	if e.attestation != nil {
		if codec == nil {
			return p, fmt.Errorf("intent %s: no codec to persist its proof-cycle snapshot", m.IntentID)
		}
		raw, err := codec.Encode(e.attestation)
		if err != nil {
			return p, fmt.Errorf("intent %s: encoding its snapshot: %w", m.IntentID, err)
		}
		p.Attestation = raw
	}
	return p, nil
}

func fromDisk(p persisted, codec AttestationCodec) (*entry, error) {
	m := &consensus.MidnightMember{IntentID: p.IntentID, ADIURL: p.ADIURL, ChainID: p.ChainID, LegID: p.LegID,
		NotBefore: p.NotBefore, NotAfter: p.NotAfter}
	var err error
	for _, f := range []struct {
		dst *[32]byte
		src string
	}{{&m.Account, p.Account}, {&m.ADIHash, p.ADIHash}, {&m.OperationID, p.OperationID}, {&m.Token, p.Token}} {
		if *f.dst, err = midnight.ParseHex32(f.src); err != nil {
			return nil, fmt.Errorf("intent %s: %w", p.IntentID, err)
		}
	}
	if p.RecipientKind == midnight.TargetKindShielded {
		r, err := midnight.ParseShieldedRecipient(p.Recipient, p.RecipientEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("intent %s: %w", p.IntentID, err)
		}
		m.Shielded = &r
	} else {
		if p.RecipientEncryptionKey != "" {
			return nil, fmt.Errorf("intent %s: an encryption key for a %q recipient", p.IntentID, p.RecipientKind)
		}
		if m.Recipient, err = midnight.ParseRecipient(p.Recipient, p.RecipientKind); err != nil {
			return nil, fmt.Errorf("intent %s: %w", p.IntentID, err)
		}
	}
	amount, ok := new(big.Int).SetString(p.Amount, 10)
	if !ok || amount.Sign() <= 0 || amount.BitLen() > 128 {
		return nil, fmt.Errorf("intent %s: amount %q", p.IntentID, p.Amount)
	}
	m.Amount = amount
	e := &entry{member: m, commitHeight: p.CommitHeight, queuedAt: p.QueuedAt, txHash: p.TxHash, submittedAt: p.SubmittedAt,
		decided: p.Decided, reason: p.Reason, decidedAt: p.DecidedAt, settledTx: p.SettledTx, attested: p.Attested, peerCycle: p.PeerCycle}
	if len(p.Attestation) > 0 {
		if codec == nil {
			return nil, fmt.Errorf("intent %s: no codec to restore its proof-cycle snapshot", p.IntentID)
		}
		if e.attestation, err = codec.Decode(p.Attestation); err != nil {
			return nil, fmt.Errorf("intent %s: decoding its snapshot: %w", p.IntentID, err)
		}
	}
	return e, nil
}

// save writes every entry to path, through a temporary file renamed over it: a crash mid-write leaves the previous
// file whole.
func save(path string, entries map[string]*entry, codec AttestationCodec) error {
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]persisted, 0, len(keys))
	for _, k := range keys {
		p, err := entries[k].toDisk(codec)
		if err != nil {
			return err
		}
		out = append(out, p)
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// load reads path; a missing file is an empty lane. An entry that does not restore stops the load: dropping it would
// forget a member this validator signed for.
func load(path string, codec AttestationCodec) (map[string]*entry, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]*entry{}, nil
	}
	if err != nil {
		return nil, err
	}
	var in []persisted
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("midnight lane store %s: %w", path, err)
	}
	out := make(map[string]*entry, len(in))
	for _, p := range in {
		e, err := fromDisk(p, codec)
		if err != nil {
			return nil, fmt.Errorf("midnight lane store %s: %w", path, err)
		}
		out[key(p.IntentID, p.ChainID)] = e
	}
	return out, nil
}
