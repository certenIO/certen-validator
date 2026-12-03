// Copyright 2026 Certen Protocol

package execution

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"

	chain "github.com/certen/independant-validator/pkg/chain/strategy"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/proof"
	"github.com/certen/independant-validator/pkg/supportedchains"
)

const midnightLocal = int64(6436099)

// midnightSettledCycle is a Midnight member's cycle as Phase 7 leaves it: the gate's settlement and this validator's
// observation of it. The transfer, its leaf and the account state are real: the account state was made by Midnight's
// runtime with the compiled account contract executing exactly this transfer (pkg/proof/testdata), and the leaf is
// computed by pkg/midnight and checked equal to the contract's.
func midnightSettledCycle(t *testing.T) (*activeCycle, *MidnightSettlement, *midnight.Observation) {
	t.Helper()
	raw, err := os.ReadFile("../proof/testdata/midnight-component5.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChainID, Account, ADIHash, GoverningBook string
		Executes                                 []struct {
			OperationID, AuthorityPage, Color, Amount, RecipientKind, Recipient, NotBefore, NotAfter, Leaf, StateAfter string
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	e := v.Executes[0]
	u := func(s string) uint64 {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	h := func(s string) [32]byte {
		b, err := midnight.ParseHex32(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	amount, _ := new(big.Int).SetString(e.Amount, 10)
	to, err := midnight.ParseRecipient(e.Recipient, e.RecipientKind)
	if err != nil {
		t.Fatal(err)
	}
	tr := midnight.Transfer{ChainID: u(v.ChainID), Account: h(v.Account), ADIHash: h(v.ADIHash), OperationID: h(e.OperationID),
		AuthorityBook: h(v.GoverningBook), AuthorityPage: u(e.AuthorityPage), Color: h(e.Color), Amount: amount, Recipient: to,
		NotBefore: u(e.NotBefore), NotAfter: u(e.NotAfter)}
	leaf, err := tr.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(leaf[:]) != e.Leaf {
		t.Fatalf("Go leaf %x, the contract's %s", leaf, e.Leaf)
	}
	state, _ := hex.DecodeString(e.StateAfter)

	mobs := &midnight.Observation{
		TxHash: strings.Repeat("5e", 32), Height: 4223, BlockHash: strings.Repeat("b1", 32), BlockTimeMillis: 1_800_000_000_000,
		Status: "SUCCESS", FinalizedHeight: 4225,
		Calls:   []midnight.Call{{Address: tr.Account, EntryPoint: "execute", State: state}},
		Outputs: []midnight.Output{{Owner: to.Address, Token: tr.Color, Value: new(big.Int).Set(amount)}},
	}
	obs := &chain.ObservationResult{TxHash: mobs.TxHash, BlockNumber: mobs.Height, BlockHash: mobs.BlockHash,
		BlockTimestamp: time.UnixMilli(mobs.BlockTimeMillis).UTC(), Status: 1, IsFinalized: true, ResultHash: mobs.ResultHash(),
		ChainIDNumeric: midnightLocal, ObservedAt: time.Unix(1_800_000_100, 0).UTC(), Midnight: mobs}
	ms := &MidnightSettlement{Transfer: tr, Leaf: leaf, TxHash: mobs.TxHash, Height: mobs.Height, State: state}
	c := memberCycle("i-mn", strconv.FormatInt(midnightLocal, 10), []int64{midnightLocal}, 1, obs)
	c.Request.BundleID = [32]byte{7}
	c.MidnightSettlement = ms
	return c, ms, mobs
}

// fakeResolver records which chain the registry was read from.
type fakeResolver struct{ asked []int64 }

var errFakeResolver = errors.New("resolver reached")

func (f *fakeResolver) ManagerForChain(id int64) (*EthereumContractManager, common.Address, error) {
	f.asked = append(f.asked, id)
	return nil, common.Address{}, errFakeResolver
}

// Phase 8 on Midnight: the BLS result attestation is counted against the registry of the lowest enabled EVM
// settlement chain; an EVM chain is still counted against its own.
func TestMidnightResultQuorumUsesTheLowestEnabledEVMRegistry(t *testing.T) {
	enabled := func(ids ...int64) func() ([]int64, error) { return func() ([]int64, error) { return ids, nil } }
	if got, err := resultQuorumRegistryChain(midnightLocal, enabled(84532, 421614, 11155111)); err != nil || got != 84532 {
		t.Fatalf("got %d, %v; want 84532", got, err)
	}
	if got, err := resultQuorumRegistryChain(6436002, enabled(11155111, 421614)); err != nil || got != 421614 {
		t.Fatalf("got %d, %v; want the lowest, 421614", got, err)
	}
	evmAsked := false
	if got, err := resultQuorumRegistryChain(84532, func() ([]int64, error) { evmAsked = true; return nil, nil }); err != nil || got != 84532 || evmAsked {
		t.Fatalf("an EVM chain is its own registry: got %d, %v, enabled read %v", got, err, evmAsked)
	}
	if _, err := resultQuorumRegistryChain(midnightLocal, enabled()); err == nil {
		t.Fatal("no enabled EVM chain: there is no registry to count against")
	}
	if _, err := resultQuorumRegistryChain(midnightLocal, func() ([]int64, error) { return nil, errors.New("unset") }); err == nil {
		t.Fatal("an unreadable enabled set must be refused")
	}

	// Through the registry source main.go wires.
	t.Setenv(supportedchains.EnabledEnv, "11155111,84532")
	r := &fakeResolver{}
	fn := ResultQuorumRegistryFromChains(r)
	if _, err := fn(context.Background(), "6436099"); !errors.Is(err, errFakeResolver) {
		t.Fatalf("got %v", err)
	}
	if _, err := fn(context.Background(), "421614"); !errors.Is(err, errFakeResolver) {
		t.Fatalf("got %v", err)
	}
	if len(r.asked) != 2 || r.asked[0] != 84532 || r.asked[1] != 421614 {
		t.Fatalf("registries read from %v; want [84532 421614]", r.asked)
	}
}

func TestMidnightNetworkNames(t *testing.T) {
	for id, want := range map[string]string{"6436099": "midnight-local", "6436002": "midnight-preprod", "6436000": "midnight-mainnet",
		"84532": "base-sepolia"} {
		if got := getNetworkName(id); got != want {
			t.Fatalf("getNetworkName(%s) = %q, want %q", id, got, want)
		}
	}
}

func TestMidnightPlatformDataCarriesTheObservation(t *testing.T) {
	_, ms, mobs := midnightSettledCycle(t)
	raw, err := midnightPlatformData(mobs)
	if err != nil {
		t.Fatal(err)
	}
	var rec midnightPlatformRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	rh := mobs.ResultHash()
	if rec.Platform != "midnight" || rec.TxHash != mobs.TxHash || rec.BlockHeight != 4223 || rec.BlockHash != mobs.BlockHash ||
		rec.BlockTime != mobs.BlockTimeMillis || rec.Status != "SUCCESS" || rec.FinalizedHeight != 4225 ||
		rec.ResultHash != hex.EncodeToString(rh[:]) {
		t.Fatalf("record %+v", rec)
	}
	if len(rec.Calls) != 1 || rec.Calls[0].EntryPoint != "execute" || rec.Calls[0].Address != hex.EncodeToString(ms.Transfer.Account[:]) ||
		rec.Calls[0].State != hex.EncodeToString(ms.State) {
		t.Fatal("the call and its contract state (hex) must be carried")
	}
	if len(rec.Outputs) != 1 || rec.Outputs[0].Value != "1250000" || rec.Outputs[0].Owner != hex.EncodeToString(ms.Transfer.Recipient.Address[:]) {
		t.Fatalf("outputs %+v", rec.Outputs)
	}
}

func TestMidnightSettlementStepIsTheAccountsExecute(t *testing.T) {
	c, ms, mobs := midnightSettledCycle(t)
	step, err := midnightSettlementSteps(ms, c.Result.ObservationResults)
	if err != nil {
		t.Fatal(err)
	}
	if step.Account != hex.EncodeToString(ms.Transfer.Account[:]) || step.EntryPoint != "execute" || step.TxHash != mobs.TxHash ||
		step.BlockHeight != 4223 || step.BlockHash != mobs.BlockHash || step.BlockTimeMillis != mobs.BlockTimeMillis ||
		step.Leaf != hex.EncodeToString(ms.Leaf[:]) {
		t.Fatalf("step %+v", step)
	}

	if _, err := midnightSettlementSteps(nil, c.Result.ObservationResults); err == nil {
		t.Fatal("no gate proof: nothing is stated")
	}
	other := *ms
	other.TxHash = strings.Repeat("aa", 32)
	if _, err := midnightSettlementSteps(&other, c.Result.ObservationResults); err == nil {
		t.Fatal("a settlement this validator did not observe must not be stated")
	}
	other = *ms
	other.Height++
	if _, err := midnightSettlementSteps(&other, c.Result.ObservationResults); err == nil {
		t.Fatal("a settlement proven at another block must not be stated")
	}
	other = *ms
	other.Transfer.Account[0] ^= 1
	if _, err := midnightSettlementSteps(&other, c.Result.ObservationResults); err == nil {
		t.Fatal("a transaction with no execute on the member's account must not be stated")
	}

	// The write-back context and record: one call, no EVM anchor, selector, sender or roots.
	o := &UnifiedOrchestrator{config: &UnifiedOrchestratorConfig{}}
	ctx := o.buildComprehensiveProofContext(c)
	if ctx.StepsError != nil || !ctx.MidnightNetwork || ctx.Midnight == nil || ctx.Step3Contract != step.Account ||
		ctx.Step1Contract != "" || ctx.Step2Contract != "" || ctx.Step3Selector != "" || ctx.TransferExecutedHash != mobs.TxHash || ctx.EventsVerified {
		t.Fatalf("context: %+v (steps error %v)", ctx, ctx.StepsError)
	}
	c.MidnightSettlement = nil
	if o.buildComprehensiveProofContext(c).StepsError == nil {
		t.Fatal("without the gate's proof the context must carry why its step could not be stated")
	}
	c.MidnightSettlement = ms

	bundle := &AttestationBundle{
		BundleID: c.Request.BundleID, ResultHash: mobs.ResultHash(),
		Aggregated: &AggregatedAttestation{ThresholdMet: true, Finalized: true},
		Result: &ExternalChainResult{Chain: getNetworkName("6436099"), ChainID: midnightLocal, BlockNumber: big.NewInt(4223),
			TxHash: common.HexToHash(mobs.TxHash), BlockHash: common.HexToHash(mobs.BlockHash), Status: 1,
			NativeTxHash: mobs.TxHash, NativeBlockHash: mobs.BlockHash, FinalizedAt: time.Unix(1_800_000_100, 0)},
	}
	b := NewSyntheticTxBuilder("acc://results.acme/data", "validator-1", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Seed())
	tx, err := b.BuildFromBundleWithContext(bundle, ctx)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]string{}
	for _, e := range tx.Body.DataEntry.ToDoubleHashFormat() {
		k, val, _ := strings.Cut(string(e), "=")
		entries[k] = val
	}
	for k, want := range map[string]string{
		"chain_name": "midnight-local", "chain_id": "6436099", "tx_hash": mobs.TxHash, "block_hash": mobs.BlockHash, "block_number": "4223",
		"anchor_contract": "", "function_selector": "", "step1_selector": "", "step1_contract": "", "step1_intent_hash": "",
		"step2_selector": "", "step2_contract": "", "step3_selector": "", "step3_contract": step.Account, "tx_from": "",
		"state_root": "", "receipts_root": "", "transactions_root": "", "transfer_executed_hash": mobs.TxHash, "events_verified": "false",
		"midnight_account": step.Account, "midnight_entry_point": "execute", "midnight_leaf": step.Leaf, "midnight_block_time": "1800000000000",
	} {
		got, ok := entries[k]
		if !ok || got != want {
			t.Fatalf("entry %s = %q (present %v), want %q", k, got, ok, want)
		}
	}
}

// An EVM record carries no Midnight entries (its format is unchanged).
func TestEVMRecordHasNoMidnightEntries(t *testing.T) {
	e := &CertenDataEntry{EntryType: "certen:proof_result:v2", Version: "2.0"}
	for _, entry := range e.ToDoubleHashFormat() {
		if strings.HasPrefix(string(entry), "midnight_") {
			t.Fatalf("EVM record carries %s", entry)
		}
	}
	raw, _ := json.Marshal(e)
	if strings.Contains(string(raw), "midnight") {
		t.Fatalf("EVM data entry JSON mentions Midnight: %s", raw)
	}
}

func TestMidnightComponent5FromTheGatesSettlement(t *testing.T) {
	_, ms, mobs := midnightSettledCycle(t)
	p, err := midnightExecutionProof(ms, mobs, "validator-1", time.Unix(1_800_000_100, 0))
	if err != nil {
		t.Fatal(err)
	}
	if err := proof.VerifyMidnightExecutionProof(p); err != nil {
		t.Fatal(err)
	}
	if p.Leaf != hex.EncodeToString(ms.Leaf[:]) || p.ContractState != hex.EncodeToString(ms.State) || p.ChainID != uint64(midnightLocal) ||
		p.FinalizedHeight != 4225 || p.VerifiedBy != "validator-1" {
		t.Fatalf("component %+v", p)
	}
	b := proof.NewCertenProofBundle("b")
	if err := b.SetMidnightExecutionProof(p); err != nil || b.ProofComponents.MidnightExecutionProof == nil || b.ProofComponents.ExecutionProof != nil {
		t.Fatalf("attach: %v", err)
	}

	other := *ms
	other.TxHash = strings.Repeat("aa", 32)
	if _, err := midnightExecutionProof(&other, mobs, "v", time.Now()); err == nil {
		t.Fatal("the gate's settlement and the observation must be the same transaction")
	}
	other = *ms
	other.Leaf[0] ^= 1
	if _, err := midnightExecutionProof(&other, mobs, "v", time.Now()); err == nil {
		t.Fatal("a gate leaf that is not the transfer's must be refused")
	}
	other = *ms
	other.Transfer.AuthorityPage++
	if _, err := midnightExecutionProof(&other, mobs, "v", time.Now()); err == nil {
		t.Fatal("a transfer whose leaf is not consumed in the state must be refused")
	}
	paidLess := *mobs
	paidLess.Outputs = []midnight.Output{{Owner: ms.Transfer.Recipient.Address, Token: ms.Transfer.Color, Value: big.NewInt(1)}}
	if _, err := midnightExecutionProof(ms, &paidLess, "v", time.Now()); err == nil {
		t.Fatal("a user recipient that was not paid the amount must be refused")
	}
}
