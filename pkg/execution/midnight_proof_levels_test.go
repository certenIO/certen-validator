// Copyright 2026 Certen Protocol

package execution

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	attestation "github.com/certen/independant-validator/pkg/attestation/strategy"
	chain "github.com/certen/independant-validator/pkg/chain/strategy"
)

// Level 3 of a Midnight member is its leaf: the one the quorum signed and the account consumed, proven to commit the
// operation by its verified component 5. Every refusal names why.
func TestMidnightLevel3IsTheConsumedLeafOfTheSignedOperation(t *testing.T) {
	c, ms, _ := midnightSettledCycle(t)
	settled := attestedSettlement(c, c.Result)
	op := ms.Transfer.OperationID
	leaf, err := level3CommitsMidnightOperation(ms, settled, "validator-1", op)
	if err != nil || leaf != ms.Leaf {
		t.Fatalf("level 3 of the gate's settlement: %x, %v; want leaf %x", leaf, err, ms.Leaf)
	}

	refused := func(name, want string, ms *MidnightSettlement, settled *chain.ObservationResult, op [32]byte) {
		t.Helper()
		if _, err := level3CommitsMidnightOperation(ms, settled, "validator-1", op); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err=%v; want one naming %q", name, err, want)
		}
	}
	refused("another operation", "commits operation", ms, settled, [32]byte{9})
	refused("no settlement", "no Midnight settlement", nil, settled, op)
	refused("an EVM observation", "not a Midnight observation", ms, &chain.ObservationResult{TxHash: settled.TxHash, IsFinalized: true}, op)

	signedOther := *settled
	signedOther.ResultHash = [32]byte{1}
	refused("a result the quorum did not sign", "the quorum signed", ms, &signedOther, op)

	notConsumed := *ms
	notConsumed.Leaf = [32]byte{2}
	refused("a leaf the account did not consume", "does not verify", &notConsumed, settled, op)
}

// The live cycle of 2026-12-04 (intent b6db83ae on Midnight Preview) wrote back and was left incomplete: "lacks [L3]",
// because level 3 was only ever an anchored batch root. A Midnight cycle now records its leaf as level 3, completes,
// and is bound when the quorum signed its operation and result.
func TestAMidnightProofCycleCompletesWithItsLeafAsLevel3(t *testing.T) {
	ctx := context.Background()
	run := func(t *testing.T, signedOp func(op [32]byte) [32]byte) (leaf [32]byte, complete, bound, level3 bool) {
		t.Helper()
		f := newLevelFixture(t)
		c, ms, _ := midnightSettledCycle(t)
		op := ms.Transfer.OperationID
		c.CycleID = f.cycle.CycleID
		c.Request.IntentID, c.Request.AccumulateTxHash, c.Request.GovernanceRoot = f.cycle.Request.IntentID, f.cycle.Request.AccumulateTxHash, f.govRoot
		c.Request.OperationCommitment = signedOp(op)
		obs := c.Result.ObservationResults[0]
		message := &attestation.AttestationMessage{IntentID: c.Request.IntentID, ResultHash: obs.ResultHash, OperationCommitment: c.Request.OperationCommitment}
		c.Result.ThresholdMet = true
		c.Result.ChainExecutionIDs = []uuid.UUID{f.execID}
		c.Result.Attestations = []*attestation.Attestation{
			{ValidatorID: "levels-validator", Message: message, MessageHash: levelHash("m")},
			{ValidatorID: "peer-2", Message: message, MessageHash: levelHash("m")},
		}
		f.inputs.MerkleRoot, f.inputs.LeafHash = nil, nil // a Midnight member has no placement in a batch tree
		f.orch.recordProofLevels(ctx, c, f.inputs, nil, nil)
		f.orch.completeProofCycles(ctx, c.CycleID, c.Completions, c.Result, c.Request.OperationCommitment, "writeback-tx")
		record, err := f.repos.ProofArtifacts.GetProofCycleCompletionByProof(ctx, f.artifact.ProofID)
		if err != nil || record == nil {
			t.Fatalf("level record: %+v, %v", record, err)
		}
		copy(leaf[:], record.Level3Hash)
		if record.Level3Complete && leaf != ms.Leaf {
			t.Fatalf("level 3 is %x, not the member's leaf %x", record.Level3Hash, ms.Leaf)
		}
		return ms.Leaf, record.AllLevelsComplete, record.BindingsValid, record.Level3Complete
	}

	t.Run("the quorum signed the member's operation", func(t *testing.T) {
		if _, complete, bound, level3 := run(t, func(op [32]byte) [32]byte { return op }); !level3 || !complete || !bound {
			t.Fatalf("level 3 %v, complete %v, bound %v; want all three", level3, complete, bound)
		}
	})
	t.Run("the quorum signed another operation", func(t *testing.T) {
		if _, complete, bound, level3 := run(t, func([32]byte) [32]byte { return [32]byte{9} }); level3 || complete || bound {
			t.Fatalf("level 3 %v, complete %v, bound %v for a leaf of another operation; want none", level3, complete, bound)
		}
	})
}
