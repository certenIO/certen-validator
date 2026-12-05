// Copyright 2026 Certen Protocol

package consensus

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/entitlement"
	"github.com/certen/independant-validator/pkg/ledger"
)

// bridgeMidnightIntents are the intents the api-bridge wrote for three Midnight transfers (one shielded) (testdata/bridge-midnight-intents.json),
// with the account each names.
func bridgeMidnightIntents(t *testing.T) (account string, intents []*CertenIntent) {
	t.Helper()
	t.Setenv("CERTEN_MIDNIGHT_CHAINS", "6436099")
	raw, err := os.ReadFile("testdata/bridge-midnight-intents.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		ADI     string `json:"adi"`
		Account string `json:"account"`
		Intents []struct {
			Name  string            `json:"name"`
			Blobs []json.RawMessage `json:"blobs"`
		} `json:"intents"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	for _, in := range fx.Intents {
		var cc struct {
			Legs []struct {
				Deadline int64 `json:"deadline_timestamp"`
			} `json:"legs"`
		}
		if err := json.Unmarshal(in.Blobs[1], &cc); err != nil || len(cc.Legs) != 1 {
			t.Fatalf("%s: cross-chain blob: %v", in.Name, err)
		}
		intents = append(intents, &CertenIntent{IntentID: in.Name, OrganizationADI: fx.ADI, AccountURL: fx.ADI + "/data",
			IntentData: in.Blobs[0], CrossChainData: in.Blobs[1], GovernanceData: in.Blobs[2], ReplayData: in.Blobs[3],
			BlockTime: time.Unix(cc.Legs[0].Deadline-600, 0)})
	}
	return fx.Account, intents
}

// A Midnight intent is built into a ValidatorBlock every validator accepts: its one chain target is the intent's CERTEN
// account (it has no anchor and no selector), the block's invariants hold, and the v14 anchor rule passes it under an
// anchor set that commits anchors for the EVM chains only. The live run of 2026-12-04 (intent e44697cd on Midnight
// Preview) stopped here: "leg 0: chain 6436001: the leg declares no anchor address".
func TestAMidnightIntentBuildsAValidatorBlockConsensusAccepts(t *testing.T) {
	account, intents := bridgeMidnightIntents(t)
	set := &ledger.AnchorSetRecord{Version: 3, Anchors: []ledger.AnchorSetEntry{{ChainID: 84532, Anchor: testAnchor(84532).Hex()}}}
	// One signer, as the G1 proof of a single-key ADI yields it (authorizationLeavesFromG1).
	leaves := []AuthorizationLeaf{{KeyPage: "acc://alice.acme/book/1", KeyHash: "0x" + strings.Repeat("11", 32), Role: "initiator",
		Signature: strings.Repeat("22", 64)}}
	for _, ci := range intents {
		vb, err := NewValidatorBlockBuilder(BuilderConfig{ValidatorID: "validator-1", BLSValidatorSetPubKey: "aa"}).BuildFromIntent(BuilderInputs{
			Intent:     ci,
			Governance: GovernanceInputs{BLSAggregateSignature: "bb", GovernanceLevel: "G2", Leaves: leaves},
			Execution:  ExecutionInputs{Stage: ExecutionStagePre, ProofClass: "on_demand", ValidatorSignatures: []string{"cc"}},
			AnchorRef: AccumulateAnchorReference{BlockHash: strings.Repeat("ab", 32), BlockHeight: 1234, TxHash: strings.Repeat("cd", 32),
				AccountURL: ci.AccountURL},
			BlockHeight: 7,
		})
		if err != nil {
			t.Fatalf("%s: the block was not built: %v", ci.IntentID, err)
		}
		targets := vb.CrossChainProof.ChainTargets
		if len(targets) != 1 || targets[0].ChainID != 6436099 || targets[0].Chain != "midnight-local" ||
			targets[0].ContractAddress != account || targets[0].FunctionSelector != "" || targets[0].Commitment == "" || targets[0].Expiry == "" {
			t.Fatalf("%s: chain targets %+v; want the one target naming account %s", ci.IntentID, targets, account)
		}
		if err := VerifyValidatorBlockInvariants(vb); err != nil {
			t.Fatalf("%s: invariants: %v", ci.IntentID, err)
		}
		if err := CheckChainTargetAnchors(vb, set); err != nil {
			t.Fatalf("%s: the anchor rule refused the Midnight block: %v", ci.IntentID, err)
		}
		// The block commits to what it carries: the same intent builds the same commitments on every validator.
		again, err := NewValidatorBlockBuilder(BuilderConfig{ValidatorID: "validator-2", BLSValidatorSetPubKey: "aa"}).BuildFromIntent(BuilderInputs{
			Intent:     ci,
			Governance: GovernanceInputs{BLSAggregateSignature: "bb", GovernanceLevel: "G2", Leaves: leaves},
			Execution:  ExecutionInputs{Stage: ExecutionStagePre, ProofClass: "on_demand", ValidatorSignatures: []string{"cc"}},
			AnchorRef: AccumulateAnchorReference{BlockHash: strings.Repeat("ab", 32), BlockHeight: 1234, TxHash: strings.Repeat("cd", 32),
				AccountURL: ci.AccountURL},
			BlockHeight: 7,
		})
		if err != nil || again.CrossChainProof.CrossChainCommitment != vb.CrossChainProof.CrossChainCommitment ||
			again.CrossChainProof.ChainTargets[0] != targets[0] {
			t.Fatalf("%s: a second validator built a different cross-chain proof (%v)", ci.IntentID, err)
		}
		// The entitlement ceiling prices Midnight like any chain: unpriced until a cost basis for it is published.
		if got := UnpricedChains(vb, entitlement.Header{}); len(got) != 1 || got[0] != 6436099 {
			t.Fatalf("%s: unpriced chains %v; want [6436099]", ci.IntentID, got)
		}
	}
}

// The anchor rule's Midnight exemption admits only a CERTEN account as the target, in the one spelling the builder writes.
func TestTheAnchorRuleHoldsAMidnightTargetToItsAccount(t *testing.T) {
	set := &ledger.AnchorSetRecord{Version: 3, Anchors: []ledger.AnchorSetEntry{{ChainID: 84532, Anchor: testAnchor(84532).Hex()}}}
	block := func(addr string) *ValidatorBlock {
		return &ValidatorBlock{CrossChainProof: CrossChainProof{ChainTargets: []ChainTarget{{Chain: "midnight-preview", ChainID: 6436001, ContractAddress: addr}}}}
	}
	if err := CheckChainTargetAnchors(block(strings.Repeat("ab", 32)), set); err != nil {
		t.Fatalf("a Midnight account target was refused: %v", err)
	}
	for name, addr := range map[string]string{
		"0x-prefixed":   "0x" + strings.Repeat("ab", 32),
		"upper case":    strings.Repeat("AB", 32),
		"short":         strings.Repeat("ab", 31),
		"an EVM anchor": testAnchor(84532).Hex(),
		"empty":         "",
		"not hex":       strings.Repeat("zz", 32),
	} {
		if err := CheckChainTargetAnchors(block(addr), set); !errors.Is(err, ErrAnchorNotCommitted) {
			t.Errorf("%s: target %q passed the anchor rule (err=%v)", name, addr, err)
		}
	}
	// The exemption is Midnight's only: an EVM chain the set does not cover is still refused.
	evm := &ValidatorBlock{CrossChainProof: CrossChainProof{ChainTargets: []ChainTarget{{Chain: "x", ChainID: 11155111, ContractAddress: strings.Repeat("ab", 32)}}}}
	if err := CheckChainTargetAnchors(evm, set); !errors.Is(err, ErrAnchorNotCommitted) {
		t.Fatalf("an EVM chain without a committed anchor passed: %v", err)
	}
}
