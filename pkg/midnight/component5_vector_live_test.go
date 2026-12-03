// Copyright 2026 Certen Protocol

package midnight

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// TestWriteComponent5VectorLocalNetwork writes pkg/proof/testdata/midnight-component5.json from the local Midnight
// network: a CERTEN account deployed through the submitter sidecar, funded, and two quorum-signed transfers executed
// to user recipients, each with the finalized observation of its transaction as this package's Observer reads it.
// Nothing in the file is fabricated: the proof tests verify component 5 against real chain data, pinned verifier keys
// included.
//
//	MIDNIGHT_LOCAL=1 MIDNIGHT_SUBMITTER_URL=... MIDNIGHT_SUBMITTER_SECRET=... \
//	MIDNIGHT_WRITE_COMPONENT5=../proof/testdata/midnight-component5.json go test -run Component5 -v
func TestWriteComponent5VectorLocalNetwork(t *testing.T) {
	out := os.Getenv("MIDNIGHT_WRITE_COMPONENT5")
	if os.Getenv("MIDNIGHT_LOCAL") == "" || out == "" {
		t.Skip("set MIDNIGHT_LOCAL=1, MIDNIGHT_WRITE_COMPONENT5 and the submitter's URL and secret")
	}
	ctx := context.Background()
	const chain = 6436099
	sub, err := NewSubmitter(os.Getenv("MIDNIGHT_SUBMITTER_URL"), []byte(os.Getenv("MIDNIGHT_SUBMITTER_SECRET")))
	if err != nil {
		t.Fatal(err)
	}
	obs, err := NewObserver(Endpoints{Indexer: "http://127.0.0.1:8088/api/v4/graphql", Node: "http://127.0.0.1:9944"})
	if err != nil {
		t.Fatal(err)
	}
	random := func() (b [32]byte) {
		rand.Read(b[:])
		return
	}

	// Four validators, threshold 3.
	var set ValidatorSet
	keys := make([]*Key, 4)
	for i := range set.Keys {
		set.Keys[i].X.SetZero()
		set.Keys[i].Y.SetOne()
	}
	secret := random()
	for i := range keys {
		if keys[i], err = DeriveKey(fmt.Sprintf("component5-%d", i), secret[:]); err != nil {
			t.Fatal(err)
		}
		set.Keys[i], set.Powers[i] = keys[i].PublicKey(), 1
	}
	set.Threshold = 3
	adi, book := random(), random()
	dep, err := sub.Deploy(ctx, AccountInit{ChainID: chain, ADIHash: adi, GoverningBook: book, Set: set})
	if err != nil {
		t.Fatal(err)
	}
	account, err := ParseHex32(dep.Address)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("account %s", dep.Address)
	if _, err := sub.Deposit(ctx, account, NativeToken, 5_000_000); err != nil {
		t.Fatal(err)
	}

	type observed struct {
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
	}
	type execute struct {
		OperationID   string   `json:"operationId"`
		AuthorityPage string   `json:"authorityPage"`
		Color         string   `json:"color"`
		Amount        string   `json:"amount"`
		RecipientKind string   `json:"recipientKind"`
		Recipient     string   `json:"recipient"`
		NotBefore     string   `json:"notBefore"`
		NotAfter      string   `json:"notAfter"`
		Leaf          string   `json:"leaf"`
		StateAfter    string   `json:"stateAfter"`
		Observation   observed `json:"observation"`
	}
	var executes []execute

	for i, amount := range []int64{1_250_000, 400_000} {
		head, err := obs.FinalizedHead(ctx)
		if err != nil {
			t.Fatal(err)
		}
		now := uint64(head.TimeMillis / 1000)
		tr := &Transfer{ChainID: chain, Account: account, ADIHash: adi, OperationID: random(), AuthorityBook: book,
			AuthorityPage: uint64(i + 1), Color: NativeToken, Amount: big.NewInt(amount), Recipient: Recipient{Address: random()},
			NotBefore: now - 60, NotAfter: now + 3600}
		leaf, err := tr.Leaf()
		if err != nil {
			t.Fatal(err)
		}
		var sigs [Slots]*mnjubjub.Signature
		for _, s := range []int{0, 1, 3} {
			sig, err := keys[s].Sign(rand.Reader, leaf)
			if err != nil {
				t.Fatal(err)
			}
			sigs[s] = &sig
		}
		res, err := sub.Execute(ctx, tr, sigs)
		if err != nil {
			t.Fatalf("execute %d: %v", i, err)
		}
		var o *Observation
		for deadline := time.Now().Add(3 * time.Minute); ; {
			if o, err = obs.Observe(ctx, res.TxHash); err == nil {
				break
			}
			if !errors.Is(err, ErrNotFinal) && !errors.Is(err, ErrNotFound) || time.Now().After(deadline) {
				t.Fatalf("observe execute %d: %v", i, err)
			}
			time.Sleep(3 * time.Second)
		}
		var after []byte
		for _, c := range o.Calls {
			if c.Address == account && c.EntryPoint == "execute" {
				after = c.State
			}
		}
		if after == nil || o.Status != "SUCCESS" {
			t.Fatalf("execute %d: %+v", i, o)
		}
		e := execute{OperationID: hex.EncodeToString(tr.OperationID[:]), AuthorityPage: fmt.Sprint(tr.AuthorityPage),
			Color: hex.EncodeToString(tr.Color[:]), Amount: tr.Amount.String(), RecipientKind: TargetKindUser,
			Recipient: hex.EncodeToString(tr.Recipient.Address[:]), NotBefore: fmt.Sprint(tr.NotBefore), NotAfter: fmt.Sprint(tr.NotAfter),
			Leaf: hex.EncodeToString(leaf[:]), StateAfter: hex.EncodeToString(after)}
		e.Observation = observed{TxHash: o.TxHash, Height: o.Height, BlockHash: o.BlockHash, BlockTimeMillis: o.BlockTimeMillis,
			Status: o.Status, FinalizedHeight: o.FinalizedHeight}
		for _, c := range o.Calls {
			e.Observation.Calls = append(e.Observation.Calls, struct {
				Address    string `json:"address"`
				EntryPoint string `json:"entryPoint"`
				State      string `json:"state"`
			}{hex.EncodeToString(c.Address[:]), c.EntryPoint, hex.EncodeToString(c.State)})
		}
		for _, x := range o.Outputs {
			e.Observation.Outputs = append(e.Observation.Outputs, struct {
				Owner string `json:"owner"`
				Token string `json:"token"`
				Value string `json:"value"`
			}{hex.EncodeToString(x.Owner[:]), hex.EncodeToString(x.Token[:]), x.Value.String()})
		}
		executes = append(executes, e)
		t.Logf("execute %d: %s at block %d", i, o.TxHash, o.Height)
	}

	doc := map[string]any{
		"source": "independant_validator pkg/midnight TestWriteComponent5VectorLocalNetwork against the local Midnight network " +
			"(midnight repo deploy/local-network.yml, submitter sidecar, compact 0.36.0): every value is read from the chain",
		"chainId": fmt.Sprint(chain), "account": dep.Address, "adiHash": hex.EncodeToString(adi[:]),
		"governingBook": hex.EncodeToString(book[:]), "executes": executes,
	}
	b, _ := json.MarshalIndent(doc, "", " ")
	if err := os.WriteFile(out, append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
