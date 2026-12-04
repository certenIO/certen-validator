// Copyright 2025 Certen Protocol
//
// The four proof levels of a proof cycle, recorded as they are established, and the four-component
// Certen anchor proof built from them.
//
//	Level 1  the chained Accumulate proof (L1-L3)       hash: sha256 of the chained proof
//	Level 2  governance                                  hash: the governance commitment
//	Level 3  the anchor: where the root was published    hash: the anchored root
//	         on Midnight, the member's leaf its account consumed (no anchor, no batch root: level3CommitsMidnightOperation)
//	Level 4  the external execution result               hash: the observed result hash
//
// A level is recorded only when its evidence exists. A cycle is completed only when all four are, and
// its cycle hash binds the four level hashes and the write-back transaction together.

package execution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	chain "github.com/certen/independant-validator/pkg/chain/strategy"
	"github.com/certen/independant-validator/pkg/database"
)

// proofLevelInputs is what one proof artifact contributes to its levels. The unified on-demand path and
// the per-transaction batch path fill it from different sources; recordProofLevels treats them alike.
type proofLevelInputs struct {
	Artifact      *database.ProofArtifact
	IntentID      string
	AccumTxHash   string
	AccountURL    string
	TransactionID int64

	// Transaction inclusion
	MerkleRoot []byte
	LeafHash   []byte
	LeafIndex  int
	MerklePath []database.MerklePathNode

	// Level 1: the chained proof, canonical JSON
	ChainedProof     json.RawMessage
	AccumBlockHeight int64
	AccumBVN         string

	// Level 2: the governance commitment and the governance proof it commits to
	GovCommitment []byte
	GovLevel      database.GovernanceLevel
	GovProof      json.RawMessage
	GovValid      bool
}

// recordProofLevels creates the proof's level-tracking row, records every level whose evidence exists,
// and builds the Certen anchor proof when the anchor is known. Failures are logged and never fail the
// cycle: the proof artifact already exists, and a missing level reads as incomplete, which is true.
func (o *UnifiedOrchestrator) recordProofLevels(ctx context.Context, cycle *activeCycle, in proofLevelInputs, anchor *Layer5, anchorBatch *database.Layer5Binding) {
	if o.config.Repos == nil || o.config.Repos.ProofArtifacts == nil || in.Artifact == nil {
		return
	}
	repo := o.config.Repos.ProofArtifacts
	proofID := in.Artifact.ProofID
	completion, err := repo.SaveProofCycleCompletion(ctx, &database.NewProofCycleCompletion{ProofID: proofID, CycleID: cycle.CycleID})
	if err != nil {
		logfPrintf("⚠️ [PROOF-LEVELS] proof %s: could not create its level record: %v", proofID, err)
		return
	}
	cycle.Completions = append(cycle.Completions, completion.CompletionID)

	if len(in.ChainedProof) > 0 && string(in.ChainedProof) != "null" {
		sum := sha256.Sum256(in.ChainedProof)
		logLevelError(proofID, 1, repo.UpdateProofCycleLevel1(ctx, completion.CompletionID, proofID, sum[:]))
	}
	if len(in.GovCommitment) > 0 && !bytes.Equal(in.GovCommitment, make([]byte, len(in.GovCommitment))) {
		logLevelError(proofID, 2, repo.UpdateProofCycleLevel2(ctx, completion.CompletionID, proofID, in.GovCommitment))
	}
	result := cycle.Result
	// Whether this record's level-3 root commits the operation the cycle's quorum signs; the cycle's completion reads
	// it for bindings_valid (RB5-F18).
	var operation [32]byte
	if cycle.Request != nil {
		operation = cycle.Request.OperationCommitment
	}
	if result.level3 == nil {
		result.level3 = map[uuid.UUID]error{}
	}
	var anchoredRoot []byte
	if anchor == nil && cycle.MidnightSettlement != nil {
		// A Midnight member settles by itself: no batch root is published, so level 3 is the member's leaf - the one the
		// quorum signed and the account consumed - recorded only once it is proven to commit this operation.
		leaf, err := level3CommitsMidnightOperation(cycle.MidnightSettlement, attestedSettlement(cycle, result), o.config.ValidatorID, operation)
		result.level3[completion.CompletionID] = err
		if err == nil {
			logLevelError(proofID, 3, repo.UpdateProofCycleLevel3(ctx, completion.CompletionID, proofID, leaf[:]))
		}
	} else {
		if anchor != nil {
			if root, err := hex.DecodeString(anchor.BatchRoot); err == nil && len(root) == 32 {
				anchoredRoot = root
				logLevelError(proofID, 3, repo.UpdateProofCycleLevel3(ctx, completion.CompletionID, proofID, root))
			}
		}
		result.level3[completion.CompletionID] = level3CommitsOperation(anchor, operation)
	}
	if len(result.ObservationResults) > 0 && len(result.ChainExecutionIDs) == len(result.ObservationResults) {
		obs := result.ObservationResults[0]
		if obs.IsFinalized {
			logLevelError(proofID, 4, repo.UpdateProofCycleLevel4(ctx, completion.CompletionID, result.ChainExecutionIDs[0], obs.ResultHash[:]))
		}
	}

	if cycle.MidnightSettlement != nil && anchor == nil {
		logfPrintf("ℹ️ [CERTEN-PROOF] proof %s: a Midnight member has no anchor, so no four-component anchor proof; its component 5 "+
			"(5_execution_proof_midnight) proves the settlement", proofID)
		return
	}
	if anchor == nil || anchoredRoot == nil {
		logfPrintf("ℹ️ [CERTEN-PROOF] proof %s: no anchor binding, so no four-component proof; level 3 stays open", proofID)
		return
	}
	o.recordCertenAnchorProof(ctx, cycle, in, anchor, anchorBatch, anchoredRoot)
}

func logLevelError(proofID uuid.UUID, level int, err error) {
	if err != nil {
		logfPrintf("⚠️ [PROOF-LEVELS] proof %s: level %d not recorded: %v", proofID, level, err)
	}
}

// certenProofContext is what the orchestrator running the cycle knows about it that the proof records.
type certenProofContext struct {
	ValidatorID      string
	CycleID          string
	ThresholdMet     bool
	AttestationCount int
	SnapshotID       *uuid.UUID

	// The transaction the cycle observed, which is the anchor only when the hashes match.
	ObservedTx            string
	ObservedConfirmations int
	ObservedBlockHash     string

	// Sign signs the proof hash with the validator's key; SignatureScheme names the key.
	Sign            func(proofHash []byte) []byte
	SignatureScheme string
}

// recordCertenAnchorProof stores the four-component proof for a unified cycle, signed with the validator's
// Ed25519 key.
func (o *UnifiedOrchestrator) recordCertenAnchorProof(ctx context.Context, cycle *activeCycle, in proofLevelInputs, anchor *Layer5, anchorBatch *database.Layer5Binding, anchoredRoot []byte) {
	result := cycle.Result
	pc := certenProofContext{
		ValidatorID:      o.config.ValidatorID,
		CycleID:          cycle.CycleID,
		ThresholdMet:     result.ThresholdMet,
		AttestationCount: len(result.Attestations),
		SnapshotID:       cycle.SnapshotID,
	}
	if len(result.ObservationResults) > 0 {
		obs := result.ObservationResults[0]
		pc.ObservedTx, pc.ObservedConfirmations, pc.ObservedBlockHash = obs.TxHash, obs.Confirmations, obs.BlockHash
	}
	if key := o.config.Ed25519Key; len(key) == ed25519.PrivateKeySize {
		pc.Sign = func(proofHash []byte) []byte { return ed25519.Sign(ed25519.PrivateKey(key), proofHash) }
		pc.SignatureScheme = "ed25519"
	}
	storeCertenAnchorProof(ctx, o.config.Repos, pc, in, anchor, anchorBatch, anchoredRoot)
}

// storeCertenAnchorProof stores the whitepaper's four-component proof for one artifact: inclusion in the
// anchored root, the anchor reference (the transaction that published the root, never the settlement),
// the chained state proof and the authority proof. It is signed with the validator's key and marked
// verified only when the quorum was met, the stored hash covers the stored proof, and the anchor binding
// verifies offline.
func storeCertenAnchorProof(ctx context.Context, repos *database.Repositories, pc certenProofContext, in proofLevelInputs, anchor *Layer5, anchorBatch *database.Layer5Binding, anchoredRoot []byte) {
	if repos == nil || repos.Proofs == nil {
		logfPrintf("⚠️ [CERTEN-PROOF] proof %s: no proof repository configured", in.Artifact.ProofID)
		return
	}
	proofs := repos.Proofs
	var batchID uuid.UUID
	anchorChain := anchor.Network
	if anchorBatch != nil {
		batchID = anchorBatch.BatchID
		// The canonical row names the chain; the observation's name is empty when its strategy set none.
		if anchorBatch.TargetChain != "" {
			anchorChain = anchorBatch.TargetChain
		}
	}
	leaf, path, leafIndex := in.LeafHash, in.MerklePath, in.LeafIndex
	if decoded, err := hex.DecodeString(anchor.LeafHash); err == nil && len(decoded) == 32 {
		// The anchor binding's leaf and path are the ones that verify against the anchored root.
		leaf, leafIndex = decoded, int(anchor.LeafIndex)
		path = make([]database.MerklePathNode, 0, len(anchor.Path))
		for _, step := range anchor.Path {
			path = append(path, database.MerklePathNode{Hash: step.Hash, Position: step.Position})
		}
	}
	accountURL := in.AccountURL
	if accountURL == "" {
		accountURL = in.Artifact.AccountURL
	}
	stored, err := proofs.CreateProof(ctx, &database.NewCertenAnchorProof{
		ProofArtifactID:   in.Artifact.ProofID,
		BatchID:           batchID,
		TransactionID:     in.TransactionID,
		AccumTxHash:       in.AccumTxHash,
		AccountURL:        accountURL,
		MerkleRoot:        anchoredRoot,
		MerkleInclusion:   path,
		LeafHash:          leaf,
		LeafIndex:         leafIndex,
		AnchorChain:       database.TargetChain(anchorChain),
		AnchorTxHash:      anchor.AnchorTx,
		AnchorBlockNumber: int64(anchor.BlockNumber),
		AnchorBlockHash:   anchor.BlockHash,
		AccumStateProof:   in.ChainedProof,
		AccumBlockHeight:  in.AccumBlockHeight,
		AccumBVN:          in.AccumBVN,
		GovProof:          in.GovProof,
		GovLevel:          in.GovLevel,
		GovValid:          in.GovValid,
		ValidatorID:       pc.ValidatorID,
	})
	if err != nil {
		logfPrintf("⚠️ [CERTEN-PROOF] proof %s: four-component proof not stored: %v", in.Artifact.ProofID, err)
		return
	}

	// Confirmations come from an observation of the anchor transaction itself: the layer's, when the
	// anchor was read back, or the cycle's, when the anchor is the transaction the cycle observed.
	confirmations, blockHash := anchor.Confirmations, anchor.BlockHash
	if confirmations == 0 && pc.ObservedTx != "" && strings.EqualFold(pc.ObservedTx, anchor.AnchorTx) {
		confirmations, blockHash = pc.ObservedConfirmations, pc.ObservedBlockHash
	}
	if confirmations > 0 {
		if err := proofs.UpdateAnchorConfirmations(ctx, stored.ProofID, confirmations, blockHash); err != nil {
			logfPrintf("⚠️ [CERTEN-PROOF] proof %s: confirmations not recorded: %v", in.Artifact.ProofID, err)
		}
	}

	if pc.Sign != nil {
		if signature := pc.Sign(stored.ProofHash); len(signature) > 0 {
			if err := proofs.UpdateValidatorSignature(ctx, stored.ProofID, signature); err != nil {
				logfPrintf("⚠️ [CERTEN-PROOF] proof %s: validator signature not recorded: %v", in.Artifact.ProofID, err)
			}
		}
	}

	anchorErr := anchor.VerifyOffline()
	hashOK := stored.VerifyProofHash()
	verified := pc.ThresholdMet && hashOK && anchorErr == nil
	details := map[string]interface{}{
		"threshold_met":           pc.ThresholdMet,
		"attestation_count":       pc.AttestationCount,
		"proof_hash_verified":     hashOK,
		"anchor_offline_verified": anchorErr == nil,
		"verified_by":             pc.ValidatorID,
		"cycle_id":                pc.CycleID,
	}
	if pc.SignatureScheme != "" {
		details["signature_scheme"] = pc.SignatureScheme
	}
	if anchorErr != nil {
		details["anchor_error"] = anchorErr.Error()
	}
	if pc.SnapshotID != nil {
		details["validator_set_snapshot_id"] = pc.SnapshotID.String()
	}
	detailsJSON, _ := json.Marshal(details)
	if err := proofs.UpdateVerification(ctx, stored.ProofID, verified, detailsJSON); err != nil {
		logfPrintf("⚠️ [CERTEN-PROOF] proof %s: verification not recorded: %v", in.Artifact.ProofID, err)
	}
	logfPrintf("📜 [CERTEN-PROOF] proof %s: four-component proof %s stored (verified=%v, anchor tx %s)",
		in.Artifact.ProofID, stored.ProofID, verified, anchor.AnchorTx)
}

// A level record's bindings_valid states that its levels are bound to one another: the quorum signed this
// cycle's level-4 result together with the operation, and the level-3 root commits that operation. The quorum's
// message names the result and the operation commitment, not the root (its wire key "merkle_root" is historical,
// RB3-F106); the root is bound to the operation by the anchor itself - level3CommitsOperation. It used to be stated
// on the attestations alone, while saying they named the level-3 root (RB5-F18).

// levelsBoundByAttestations reports whether the quorum signed this cycle's level-4 result and the operation
// commitment: every attestation's message names both, and they all signed the same message. A quorum over a
// different result or operation binds nothing.
func levelsBoundByAttestations(result *UnifiedProofCycleResult, operationCommitment [32]byte) bool {
	if result == nil || !result.ThresholdMet || len(result.Attestations) == 0 || len(result.ObservationResults) == 0 {
		return false
	}
	resultHash := result.ObservationResults[0].ResultHash
	hashes := make([][]byte, 0, len(result.Attestations))
	for _, att := range result.Attestations {
		if att == nil || att.Message == nil {
			return false
		}
		if att.Message.ResultHash != resultHash || att.Message.OperationCommitment != operationCommitment {
			return false
		}
		hashes = append(hashes, att.MessageHash[:])
	}
	return attestationMessagesAgree(hashes)
}

// level3CommitsOperation establishes that a level record's level-3 root - its layer 5's batch root - commits the
// operation the quorum signed: layer 5 verifies offline (the member's leaf is under the root; the batch operation id
// recomputes from the batch's members, this operation among them; the anchor committed that id together with this
// root in the bundle id and message its quorum signed), and the member it proves is this operation. nil when it does,
// and why not otherwise: no layer 5, a layer 5 that states no members (a row rebuilt from the chain or written before
// RB4-F66) or no anchor commitment (written before migration 00018), one that does not verify, or another operation.
func level3CommitsOperation(l5 *Layer5, operation [32]byte) error {
	switch {
	case l5 == nil:
		return errors.New("no layer 5: the level-3 root is not established")
	case l5.Governance == nil:
		return fmt.Errorf("layer 5 states no members of its batch, so no operation is proven under root %s", short16(l5.BatchRoot))
	case l5.Commitment == nil:
		return fmt.Errorf("layer 5 states no anchor commitment, so its batch operation id is not proven anchored with root %s", short16(l5.BatchRoot))
	}
	if err := l5.VerifyOffline(); err != nil {
		return fmt.Errorf("layer 5 does not verify: %w", err)
	}
	if want := hex.EncodeToString(operation[:]); !strings.EqualFold(strings.TrimPrefix(l5.Governance.OperationID, "0x"), want) {
		return fmt.Errorf("layer 5 proves operation %s under root %s; the quorum signed operation %s",
			l5.Governance.OperationID, short16(l5.BatchRoot), want)
	}
	return nil
}

// level3CommitsMidnightOperation is level3CommitsOperation for a Midnight member, which has no layer 5: the settlement
// the gate proved, rebuilt as the bundle's component 5 from the attested observation and verified offline (the leaf
// recomputes from the transfer, the account state is a genuine account with the leaf consumed, the outputs pay the
// transfer, the result hash recomputes - proof.VerifyMidnightExecutionProof), and the transfer it proves is this
// operation, observed with the result hash the quorum signed. It returns the leaf: level 3's hash.
func level3CommitsMidnightOperation(ms *MidnightSettlement, settled *chain.ObservationResult, verifiedBy string, operation [32]byte) ([32]byte, error) {
	switch {
	case ms == nil:
		return [32]byte{}, errors.New("no Midnight settlement was proven by the gate")
	case settled == nil || settled.Midnight == nil:
		return [32]byte{}, errors.New("the attested observation is not a Midnight observation, so the settlement is not the one the quorum signed")
	}
	p, err := midnightExecutionProof(ms, settled.Midnight, verifiedBy, settled.ObservedAt)
	if err != nil {
		return [32]byte{}, fmt.Errorf("the Midnight execution proof does not verify: %w", err)
	}
	if rh := settled.Midnight.ResultHash(); p.ResultHash != hex.EncodeToString(rh[:]) || rh != settled.ResultHash {
		return [32]byte{}, fmt.Errorf("the Midnight execution proof states result %s; the quorum signed %x", p.ResultHash, settled.ResultHash)
	}
	if ms.Transfer.OperationID != operation {
		return [32]byte{}, fmt.Errorf("the Midnight leaf %x commits operation %x; the quorum signed operation %x", ms.Leaf[:8], ms.Transfer.OperationID, operation)
	}
	return ms.Leaf, nil
}

// proofCycleHash binds the four level hashes and the write-back transaction.
func proofCycleHash(record *database.ProofCycleCompletionRecord, writeBackTx string) []byte {
	h := sha256.New()
	h.Write([]byte("CERTEN_PROOF_CYCLE_V1"))
	for _, part := range [][]byte{record.Level1Hash, record.Level2Hash, record.Level3Hash, record.Level4Hash} {
		h.Write(part)
	}
	h.Write([]byte(writeBackTx))
	return h.Sum(nil)
}

// completeProofCycles closes the level records of a cycle once its write-back is done. A record missing a
// level is not completed; it is reported with the levels it lacks and stays in the incomplete list. A
// record the store could not read or close goes to the completion outbox, and the reconciler closes it once
// the store answers (RB3-F123) - one failed call no longer leaves a complete proof marked incomplete.
func (o *UnifiedOrchestrator) completeProofCycles(ctx context.Context, cycleID string, completions []uuid.UUID, result *UnifiedProofCycleResult, merkleRoot [32]byte, writeBackTx string) {
	if o.config.Repos == nil || o.config.Repos.ProofArtifacts == nil {
		return
	}
	repo := o.config.Repos.ProofArtifacts
	signed := levelsBoundByAttestations(result, merkleRoot)
	for _, completionID := range completions {
		// The quorum's binding of levels 4 and 2's operation, and this record's level-3 root committing that
		// operation; a record whose level 3 was never judged is not bound.
		bindings := signed
		if result == nil || result.level3 == nil {
			bindings = false
			logfPrintf("⚠️ [PROOF-LEVELS] cycle %s level record %s: its level-3 binding was never established; bindings_valid=false", cycleID, completionID)
		} else if l3, judged := result.level3[completionID]; !judged || l3 != nil {
			bindings = false
			why := "never established"
			if l3 != nil {
				why = l3.Error()
			}
			logfPrintf("⚠️ [PROOF-LEVELS] cycle %s level record %s: level 3 does not commit the signed operation (%s); bindings_valid=false", cycleID, completionID, why)
		}
		c := ProofCompletion{CompletionID: completionID, CycleID: cycleID, WriteBackTx: writeBackTx, BindingsValid: bindings}
		err := closeProofCompletion(ctx, repo, c)
		var unclosable *errCompletionUnclosable
		switch {
		case err == nil:
			logfPrintf("✅ [PROOF-LEVELS] cycle %s level record %s: all four levels complete (bindings_valid=%v)", cycleID, completionID, bindings)
		case asUnclosable(err, &unclosable):
			logfPrintf("⚠️ [PROOF-LEVELS] cycle %s wrote back but %s; its cycle stays incomplete", cycleID, unclosable.reason)
		case o.config.ProofCompletions == nil:
			logfPrintf("❌ [PROOF-LEVELS] cycle %s level record %s: completion not recorded (%v) and no outbox to keep it", cycleID, completionID, err)
		default:
			if qErr := o.config.ProofCompletions.Put(c); qErr != nil {
				logfPrintf("❌ [PROOF-LEVELS] cycle %s level record %s: completion not recorded (%v) and the outbox could not keep it: %v",
					cycleID, completionID, err, qErr)
				continue
			}
			logfPrintf("⚠️ [PROOF-LEVELS] cycle %s level record %s: completion queued for the store (%v)", cycleID, completionID, err)
		}
	}
}
