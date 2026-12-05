package proof

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
)

// midnightVector is testdata/midnight-component5.json: a CERTEN account deployed on the local Midnight network and two
// quorum-signed executes, each with the finalized observation of its transaction - all read from the chain (the file's
// "source" says how; pkg/midnight TestWriteComponent5VectorLocalNetwork writes it).
type midnightVector struct {
	ChainID       string `json:"chainId"`
	Account       string `json:"account"`
	ADIHash       string `json:"adiHash"`
	GoverningBook string `json:"governingBook"`
	Executes      []struct {
		OperationID   string `json:"operationId"`
		AuthorityPage string `json:"authorityPage"`
		Color         string `json:"color"`
		Amount        string `json:"amount"`
		RecipientKind string `json:"recipientKind"`
		Recipient     string `json:"recipient"`
		// RecipientEncryptionKey is a shielded recipient's (testdata/midnight-component5-shielded.json).
		RecipientEncryptionKey string `json:"recipientEncryptionKey"`
		NotBefore              string `json:"notBefore"`
		NotAfter               string `json:"notAfter"`
		Leaf                   string `json:"leaf"`
		StateAfter             string `json:"stateAfter"`
		Observation            struct {
			TxHash          string `json:"txHash"`
			Height          uint64 `json:"height"`
			BlockHash       string `json:"blockHash"`
			BlockTimeMillis int64  `json:"blockTimeMillis"`
			Status          string `json:"status"`
			FinalizedHeight uint64 `json:"finalizedHeight"`
			Calls           []struct {
				Address    string `json:"address"`
				EntryPoint string `json:"entryPoint"`
				State      string `json:"state"`
			} `json:"calls"`
			Outputs []struct {
				Owner string `json:"owner"`
				Token string `json:"token"`
				Value string `json:"value"`
			} `json:"outputs"`
		} `json:"observation"`
	} `json:"executes"`
}

func loadMidnightVector(t *testing.T) *midnightVector {
	t.Helper()
	return loadMidnightVectorFile(t, "testdata/midnight-component5.json")
}

func loadMidnightVectorFile(t *testing.T, name string) *midnightVector {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var v midnightVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Executes) != 2 {
		t.Fatalf("vector has %d executes, want 2", len(v.Executes))
	}
	return &v
}

func mustU64(t *testing.T, s string) uint64 {
	t.Helper()
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustH32(t *testing.T, s string) [32]byte {
	t.Helper()
	v, err := midnight.ParseHex32(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// vectorTransfer is execute i of the vector as a Go transfer; its leaf must be the runtime's.
func vectorTransfer(t *testing.T, v *midnightVector, i int) (*midnight.Transfer, []byte) {
	t.Helper()
	e := v.Executes[i]
	amount, _ := new(big.Int).SetString(e.Amount, 10)
	tr := &midnight.Transfer{
		ChainID: mustU64(t, v.ChainID), Account: mustH32(t, v.Account), ADIHash: mustH32(t, v.ADIHash),
		OperationID: mustH32(t, e.OperationID), AuthorityBook: mustH32(t, v.GoverningBook), AuthorityPage: mustU64(t, e.AuthorityPage),
		Color: mustH32(t, e.Color), Amount: amount, NotBefore: mustU64(t, e.NotBefore), NotAfter: mustU64(t, e.NotAfter),
	}
	if e.RecipientKind == midnight.TargetKindShielded {
		tr.Shielded = &midnight.ShieldedRecipient{CoinKey: mustH32(t, e.Recipient), EncryptionKey: mustH32(t, e.RecipientEncryptionKey)}
	} else {
		to, err := midnight.ParseRecipient(e.Recipient, e.RecipientKind)
		if err != nil {
			t.Fatal(err)
		}
		tr.Recipient = to
	}
	leaf, err := tr.Leaf()
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(leaf[:]) != e.Leaf {
		t.Fatalf("execute %d: Go leaf %x, the contract's %s", i, leaf, e.Leaf)
	}
	state, err := hex.DecodeString(e.StateAfter)
	if err != nil {
		t.Fatal(err)
	}
	return tr, state
}

// vectorObservation is the chain's finalized observation of execute i's transaction.
func vectorObservation(t *testing.T, v *midnightVector, i int) *midnight.Observation {
	t.Helper()
	o := v.Executes[i].Observation
	obs := &midnight.Observation{TxHash: o.TxHash, Height: o.Height, BlockHash: o.BlockHash, BlockTimeMillis: o.BlockTimeMillis,
		Status: o.Status, FinalizedHeight: o.FinalizedHeight}
	for _, c := range o.Calls {
		st, err := hex.DecodeString(c.State)
		if err != nil {
			t.Fatal(err)
		}
		obs.Calls = append(obs.Calls, midnight.Call{Address: mustH32(t, c.Address), EntryPoint: c.EntryPoint, State: st})
	}
	for _, x := range o.Outputs {
		val, ok := new(big.Int).SetString(x.Value, 10)
		if !ok {
			t.Fatal(x.Value)
		}
		obs.Outputs = append(obs.Outputs, midnight.Output{Owner: mustH32(t, x.Owner), Token: mustH32(t, x.Token), Value: val})
	}
	return obs
}

// paidIndex is the output paying the transfer's recipient.
func paidIndex(t *testing.T, p *MidnightExecutionProof) int {
	t.Helper()
	for i, o := range p.Outputs {
		if o.Owner == p.Transfer.Recipient {
			return i
		}
	}
	t.Fatal("no output to the recipient")
	return -1
}

func TestMidnightExecutionProofBuildsVerifiesAndRoundTrips(t *testing.T) {
	v := loadMidnightVector(t)
	tr, state := vectorTransfer(t, v, 0)
	obs := vectorObservation(t, v, 0)
	p, err := NewMidnightExecutionProof(tr, obs, state, "validator-1", time.Unix(1_800_000_100, 0))
	if err != nil {
		t.Fatalf("a consistent settlement must build: %v", err)
	}
	rh := obs.ResultHash()
	if p.ResultHash != hex.EncodeToString(rh[:]) || p.Leaf != v.Executes[0].Leaf || p.Account != v.Account ||
		p.Transfer.RecipientKind != "user" || p.Transfer.Amount != "1250000" || p.Finality != MidnightFinalityStatement {
		t.Fatalf("component fields: %+v", p)
	}

	b := NewCertenProofBundle("bundle-mn")
	b.SetTransactionRef("6eb645aa", "acc://adi.acme/data", "on_demand")
	if err := b.SetMidnightExecutionProof(p); err != nil {
		t.Fatal(err)
	}
	raw, err := b.ToJSON()
	if err != nil {
		t.Fatal(err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"5_execution_proof_midnight"`, `"contract_state"`, fmt.Sprintf(`"finalized_height":%d`, obs.FinalizedHeight),
		fmt.Sprintf(`"block_time":%d`, obs.BlockTimeMillis),
		`"recipient_kind":"user"`, `"entry_point":"execute"`, `"result_hash"`, `"finality"`} {
		if !strings.Contains(compact.String(), want) {
			t.Fatalf("bundle JSON lacks %s", want)
		}
	}
	if strings.Contains(compact.String(), `"5_execution_proof":`) {
		t.Fatal("a Midnight bundle must not carry the EVM component 5")
	}
	back, err := BundleFromJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyMidnightExecutionProof(back.ProofComponents.MidnightExecutionProof); err != nil {
		t.Fatalf("the component must verify after a JSON round trip: %v", err)
	}
	for _, e := range back.Validate() {
		if strings.Contains(e, "midnight") {
			t.Fatalf("Validate: %s", e)
		}
	}
}

func TestMidnightExecutionProofRefusals(t *testing.T) {
	v := loadMidnightVector(t)
	tr0, state0 := vectorTransfer(t, v, 0)
	tr1, state1 := vectorTransfer(t, v, 1)

	good := func() *MidnightExecutionProof {
		p, err := NewMidnightExecutionProof(tr0, vectorObservation(t, v, 0), state0, "validator-1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// rehash restates leaf and result hash from the (mutated) fields, so only the check under test can fail.
	rehash := func(p *MidnightExecutionProof) {
		tr, err := p.Transfer.parse()
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := tr.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		p.Leaf = hex.EncodeToString(leaf[:])
		obs := &midnight.Observation{TxHash: p.TxHash, Height: p.BlockHeight, BlockHash: p.BlockHash, BlockTimeMillis: p.BlockTime, Status: p.Status}
		for _, c := range p.Calls {
			st, _ := hex.DecodeString(c.State)
			obs.Calls = append(obs.Calls, midnight.Call{Address: mustH32(t, c.Address), EntryPoint: c.EntryPoint, State: st})
		}
		for _, o := range p.Outputs {
			val, _ := new(big.Int).SetString(o.Value, 10)
			obs.Outputs = append(obs.Outputs, midnight.Output{Owner: mustH32(t, o.Owner), Token: mustH32(t, o.Token), Value: val})
		}
		rh := obs.ResultHash()
		p.ResultHash = hex.EncodeToString(rh[:])
	}
	if err := VerifyMidnightExecutionProof(good()); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		mutate func(p *MidnightExecutionProof)
		want   string
	}{
		{"stated leaf is not the transfer's", func(p *MidnightExecutionProof) { p.Leaf = v.Executes[1].Leaf }, "leaf recomputed"},
		{"amount changed after signing", func(p *MidnightExecutionProof) { p.Transfer.Amount = "1250001" }, "leaf recomputed"},
		{"transfer for another account", func(p *MidnightExecutionProof) { p.Account = strings.Repeat("ab", 32) }, "not the proof's account"},
		{"transfer on another chain than the proof", func(p *MidnightExecutionProof) { p.ChainID = 6436002 }, "the proof for chain"},
		{"transaction failed", func(p *MidnightExecutionProof) { p.Status = "FAILURE"; rehash(p) }, "settled nothing"},
		{"not execute", func(p *MidnightExecutionProof) { p.EntryPoint = "deposit" }, "entry point"},
		{"not yet final", func(p *MidnightExecutionProof) { p.FinalizedHeight = p.BlockHeight - 1 }, "finalized head"},
		{"finality overstated", func(p *MidnightExecutionProof) { p.Finality = "GRANDPA verified" }, "finality statement"},
		{"stated state is not the execute's", func(p *MidnightExecutionProof) { p.ContractState = hex.EncodeToString(state1) }, "no execute on account"},
		{"execute on another contract", func(p *MidnightExecutionProof) {
			p.Calls[0].Address = strings.Repeat("ab", 32)
			rehash(p)
		}, "no execute on account"},
		{"state undecodable", func(p *MidnightExecutionProof) {
			p.ContractState = p.ContractState[:len(p.ContractState)-2]
			p.Calls[0].State = p.ContractState
			rehash(p)
		}, "contract_state"},
		{"state of another chain", func(p *MidnightExecutionProof) {
			p.ChainID, p.Transfer.ChainID = 6436002, 6436002
			rehash(p)
		}, "state is for chain"},
		{"state of another ADI", func(p *MidnightExecutionProof) {
			p.Transfer.ADIHash = strings.Repeat("ad", 32)
			rehash(p)
		}, "ADI hash"},
		{"authority book is not the governing book", func(p *MidnightExecutionProof) {
			p.Transfer.AuthorityBook = strings.Repeat("b0", 32)
			rehash(p)
		}, "governing book"},
		{"leaf not consumed", func(p *MidnightExecutionProof) {
			p.Transfer.OperationID = strings.Repeat("0f", 32)
			rehash(p)
		}, "not consumed"},
		{"recipient not paid", func(p *MidnightExecutionProof) {
			i := paidIndex(t, p)
			p.Outputs = append(p.Outputs[:i:i], p.Outputs[i+1:]...)
			rehash(p)
		}, "no output"},
		{"recipient paid less", func(p *MidnightExecutionProof) {
			p.Outputs[paidIndex(t, p)].Value = "1249999"
			rehash(p)
		}, "no output"},
		{"recipient paid in another token", func(p *MidnightExecutionProof) {
			p.Outputs[paidIndex(t, p)].Token = strings.Repeat("11", 32)
			rehash(p)
		}, "no output"},
		{"a contract recipient", func(p *MidnightExecutionProof) {
			p.Transfer.RecipientKind = "contract"
			rehash(p)
		}, "pays a contract"},
		{"facts not the attested result", func(p *MidnightExecutionProof) { p.BlockHeight-- }, "hash to result"},
		{"block time changed", func(p *MidnightExecutionProof) { p.BlockTime++ }, "hash to result"},
		{"output added", func(p *MidnightExecutionProof) {
			p.Outputs = append(p.Outputs, MidnightOutput{Owner: strings.Repeat("01", 32), Token: strings.Repeat("00", 32), Value: "1"})
		}, "hash to result"},
		{"tx hash with 0x", func(p *MidnightExecutionProof) { p.TxHash = "0x" + p.TxHash[2:] }, "tx_hash"},
		{"upper-case account", func(p *MidnightExecutionProof) {
			p.Account = strings.ToUpper(p.Account)
			p.Transfer.Account = p.Account
		}, "account"},
		{"non-canonical amount", func(p *MidnightExecutionProof) { p.Transfer.Amount = "+1250000" }, "amount"},
		{"unknown recipient kind", func(p *MidnightExecutionProof) { p.Transfer.RecipientKind = "wallet" }, "recipient_kind"},
		{"an encryption key on a user recipient", func(p *MidnightExecutionProof) {
			p.Transfer.RecipientEncryptionKey = strings.Repeat("78", 32)
		}, "encryption"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := good()
			tc.mutate(p)
			err := VerifyMidnightExecutionProof(p)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
			b := NewCertenProofBundle("b")
			if b.SetMidnightExecutionProof(p) == nil || b.ProofComponents.MidnightExecutionProof != nil {
				t.Fatal("a component that does not verify must not be attached")
			}
		})
	}

	// The second transfer's leaf is not in the state after the first execute.
	if _, err := NewMidnightExecutionProof(tr1, vectorObservation(t, v, 0), state0, "v", time.Now()); err == nil ||
		!strings.Contains(err.Error(), "not consumed") {
		t.Fatalf("a state before the execute must be refused: %v", err)
	}
	// The first transfer's leaf stays consumed after the later execute.
	_, acct, err := midnight.CheckGenuine(state1)
	if err != nil {
		t.Fatal(err)
	}
	leaf0, _ := tr0.Leaf()
	if !acct.Consumed(leaf0) {
		t.Fatal("a consumed leaf must stay consumed")
	}
}
