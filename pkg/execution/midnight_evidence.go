// Copyright 2026 Certen Protocol

package execution

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/proof"
)

// =============================================================================
// Midnight evidence: the chain-execution row and the bundle's component 5
// =============================================================================

// midnightPlatformRecord is a Midnight chain-execution row's platform_data: the observation as this validator's own
// indexer and node reported it, every contract call with the contract's serialized state after it (hex), and the
// unshielded outputs. result_hash is the observation's (midnight.Observation.ResultHash), the row's result_hash.
type midnightPlatformRecord struct {
	Platform        string                 `json:"platform"`
	TxHash          string                 `json:"tx_hash"`
	BlockHeight     uint64                 `json:"block_height"`
	BlockHash       string                 `json:"block_hash"`
	BlockTime       int64                  `json:"block_time"` // milliseconds
	Status          string                 `json:"status"`
	Calls           []proof.MidnightCall   `json:"calls"`
	Outputs         []proof.MidnightOutput `json:"outputs"`
	FinalizedHeight uint64                 `json:"finalized_height"`
	ResultHash      string                 `json:"result_hash"`
}

// midnightPlatformData encodes a Midnight observation as its chain-execution row's platform_data.
func midnightPlatformData(obs *midnight.Observation) (json.RawMessage, error) {
	if obs == nil {
		return nil, errors.New("no Midnight observation")
	}
	rec := midnightPlatformRecord{
		Platform: "midnight", TxHash: obs.TxHash, BlockHeight: obs.Height, BlockHash: obs.BlockHash, BlockTime: obs.BlockTimeMillis,
		Status: obs.Status, Calls: make([]proof.MidnightCall, 0, len(obs.Calls)), Outputs: make([]proof.MidnightOutput, 0, len(obs.Outputs)),
		FinalizedHeight: obs.FinalizedHeight,
	}
	for _, c := range obs.Calls {
		rec.Calls = append(rec.Calls, proof.MidnightCall{Address: hex.EncodeToString(c.Address[:]), EntryPoint: c.EntryPoint,
			State: hex.EncodeToString(c.State)})
	}
	for _, o := range obs.Outputs {
		if o.Value == nil {
			return nil, fmt.Errorf("an output of %s has no value", obs.TxHash)
		}
		rec.Outputs = append(rec.Outputs, proof.MidnightOutput{Owner: hex.EncodeToString(o.Owner[:]), Token: hex.EncodeToString(o.Token[:]),
			Value: o.Value.String()})
	}
	rh := obs.ResultHash()
	rec.ResultHash = hex.EncodeToString(rh[:])
	return json.Marshal(rec)
}

// midnightExecutionProof is the bundle's component 5 for a Midnight settlement: built from what the Phase 7 gate
// proved (the member's transfer and the account state that consumed its leaf) and this validator's observation of the
// settlement transaction, and verified offline before it is returned (proof.NewMidnightExecutionProof).
func midnightExecutionProof(ms *MidnightSettlement, obs *midnight.Observation, verifiedBy string, verifiedAt time.Time) (*proof.MidnightExecutionProof, error) {
	if ms == nil || obs == nil {
		return nil, errors.New("a Midnight component 5 needs the gate's settlement and the observation of it")
	}
	if !strings.EqualFold(strings.TrimPrefix(ms.TxHash, "0x"), strings.TrimPrefix(obs.TxHash, "0x")) || ms.Height != obs.Height {
		return nil, fmt.Errorf("the gate proved settlement %s at block %d, the observation is %s at block %d", ms.TxHash, ms.Height, obs.TxHash, obs.Height)
	}
	p, err := proof.NewMidnightExecutionProof(&ms.Transfer, obs, ms.State, verifiedBy, verifiedAt)
	if err != nil {
		return nil, err
	}
	if p.Leaf != hex.EncodeToString(ms.Leaf[:]) {
		return nil, fmt.Errorf("the gate proved leaf %x, the transfer's leaf is %s", ms.Leaf, p.Leaf)
	}
	return p, nil
}
