// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// An owner/recipient pair from a real execute on the local network (midnight repo logs/account-e2e-20261203-0411.json).
func TestParseUnshieldedAddressReadsTheIndexersOwner(t *testing.T) {
	got, network, err := ParseUnshieldedAddress("mn_addr_undeployed1c3lxcuh8m65556tn6m9xqztc784fufj48va3v8s84pg6e78zatqs33akud")
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(got[:]) != "c47e6c72e7dea94a6973d6ca600978f1ea9e26553b3b161e07a851acf8e2eac1" || network != "undeployed" {
		t.Fatalf("got %x on %q", got, network)
	}
	for _, bad := range []string{
		"mn_addr_undeployed1c3lxcuh8m65556tn6m9xqztc784fufj48va3v8s84pg6e78zatqs33akue", // checksum
		"mn_shield-addr_undeployed1c3lxcuh8m65556tn6m9xqztc784fufj48va3v8s84pg6e78zatqs33akud",
		"MN_addr_undeployed1c3lxcuh8m65556tn6m9xqztc784fufj48va3v8s84pg6e78zatqs33akud", // mixed case
		"mn_addr_undeployed1qqqqqqqq", "", "1",
	} {
		if _, _, err := ParseUnshieldedAddress(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

// fakeChain serves an indexer and a node whose answers each test adjusts.
type fakeChain struct {
	txs        string // the indexer's "transactions" JSON
	nodeHash   string // chain_getBlockHash answer
	finalized  string // chain_getHeader number (hex)
	indexerURL string
	nodeURL    string
}

func (f *fakeChain) start(t *testing.T) {
	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"transactions":` + f.txs + `}}`))
	}))
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct{ Method string }
		_ = json.Unmarshal(body, &req)
		switch req.Method {
		case "chain_getBlockHash":
			w.Write([]byte(`{"result":"` + f.nodeHash + `"}`))
		case "chain_getFinalizedHead":
			w.Write([]byte(`{"result":"0xff"}`))
		case "chain_getHeader":
			w.Write([]byte(`{"result":{"number":"` + f.finalized + `"}}`))
		}
	}))
	t.Cleanup(idx.Close)
	t.Cleanup(node.Close)
	f.indexerURL, f.nodeURL = idx.URL, node.URL
}

const fakeTxHash = "057bcb1f9570ab2790461b863af060e8f48ba14f679b2b589cd1f208f4622f0a"

func fakeTx(blockHash string) string {
	return `[{"hash":"` + fakeTxHash + `","block":{"height":4223,"hash":"` + blockHash + `","timestamp":1796288970000},
	  "transactionResult":{"status":"SUCCESS"},
	  "contractActions":[{"address":"` + strings.Repeat("9a", 32) + `","state":"00ff","entryPoint":"execute"}],
	  "unshieldedCreatedOutputs":[{"owner":"mn_addr_undeployed1c3lxcuh8m65556tn6m9xqztc784fufj48va3v8s84pg6e78zatqs33akud","tokenType":"` + strings.Repeat("00", 32) + `","value":"1250000"}]}]`
}

func TestObserveChecksTheNodeAndFinality(t *testing.T) {
	bh := strings.Repeat("1b", 32)
	f := &fakeChain{txs: fakeTx(bh), nodeHash: "0x" + bh, finalized: "0x107f"}
	f.start(t)
	o, _ := NewObserver(Endpoints{Indexer: f.indexerURL, Node: f.nodeURL})
	obs, err := o.Observe(context.Background(), fakeTxHash)
	if err != nil {
		t.Fatal(err)
	}
	if obs.Height != 4223 || obs.Status != "SUCCESS" || len(obs.Calls) != 1 || obs.Calls[0].EntryPoint != "execute" ||
		len(obs.Outputs) != 1 || obs.Outputs[0].Value.Int64() != 1250000 || obs.FinalizedHeight != 0x107f {
		t.Fatalf("observation: %+v", obs)
	}
	r1 := obs.ResultHash()
	obs.FinalizedHeight++
	if obs.ResultHash() != r1 {
		t.Fatal("the result hash depends on when the validator looked")
	}
	obs.Outputs[0].Value.SetInt64(1250001)
	if obs.ResultHash() == r1 {
		t.Fatal("the result hash does not bind the outputs")
	}

	f.finalized = "0x107e" // 4222: the block is not final yet
	if _, err := o.Observe(context.Background(), fakeTxHash); !errors.Is(err, ErrNotFinal) {
		t.Fatalf("not final: %v", err)
	}
	f.finalized, f.nodeHash = "0x107f", "0x"+strings.Repeat("2c", 32) // the node has another block at that height
	if _, err := o.Observe(context.Background(), fakeTxHash); err == nil || errors.Is(err, ErrNotFinal) {
		t.Fatalf("indexer/node disagreement accepted: %v", err)
	}
	f.txs = "[]"
	if _, err := o.Observe(context.Background(), fakeTxHash); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	f.txs = fakeTx(bh)
	if _, err := o.Observe(context.Background(), "abc"); err == nil {
		t.Fatal("malformed hash accepted")
	}
}

// Against the local Midnight network (midnight repo: npm run local:up), the execute from the E2E run.
func TestObserveLocalNetwork(t *testing.T) {
	if os.Getenv("MIDNIGHT_LOCAL") == "" {
		t.Skip("set MIDNIGHT_LOCAL=1 with the local Midnight network up")
	}
	o, _ := NewObserver(Endpoints{Indexer: "http://127.0.0.1:8088/api/v4/graphql", Node: "http://127.0.0.1:9944"})
	tx := os.Getenv("MIDNIGHT_LOCAL_TX")
	if tx == "" {
		tx = fakeTxHash
	}
	obs, err := o.Observe(context.Background(), tx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("height %d hash %s status %s calls %d outputs %d finalized %d", obs.Height, obs.BlockHash, obs.Status, len(obs.Calls), len(obs.Outputs), obs.FinalizedHeight)
	if obs.Status != "SUCCESS" || len(obs.Calls) == 0 || obs.Calls[0].EntryPoint != "execute" {
		t.Fatalf("unexpected: %+v", obs)
	}
	if _, _, err := o.FinalizedTime(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// ContractStateAt is the state AS OF a block, carried forward across blocks with no action on the contract. Against the
// local network: an account deployed at MIDNIGHT_LOCAL_DEPLOY_HEIGHT and next called (a deposit) at
// MIDNIGHT_LOCAL_CALL_HEIGHT, defaults from the lane E2E run of 2026-12-03.
func TestContractStateAtCarriesStateForwardLocalNetwork(t *testing.T) {
	if os.Getenv("MIDNIGHT_LOCAL") == "" {
		t.Skip("set MIDNIGHT_LOCAL=1 with the local Midnight network up")
	}
	env := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	addr, err := ParseHex32(env("MIDNIGHT_LOCAL_ACCOUNT", "1b83b412c7ad22e5b709a1477738ae98850f9f04aa2280995fe341fcb327ff3d"))
	if err != nil {
		t.Fatal(err)
	}
	var deploy, call uint64
	fmt.Sscan(env("MIDNIGHT_LOCAL_DEPLOY_HEIGHT", "4877"), &deploy)
	fmt.Sscan(env("MIDNIGHT_LOCAL_CALL_HEIGHT", "4886"), &call)
	o, _ := NewObserver(Endpoints{Indexer: "http://127.0.0.1:8088/api/v4/graphql", Node: "http://127.0.0.1:9944"})
	ctx := context.Background()
	at := func(h uint64) []byte {
		s, b, err := o.ContractStateAt(ctx, addr, h)
		if err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		if b.Height != h || b.Hash == "" {
			t.Fatalf("block %d: answered for %+v", h, b)
		}
		return s
	}
	if at(deploy-1) != nil {
		t.Fatal("a state before the deploy")
	}
	d, between, c, after := at(deploy), at(deploy+1), at(call), at(call+5)
	if d == nil || !bytes.Equal(d, between) {
		t.Fatal("the deployed state is not carried to the next block")
	}
	if c == nil || bytes.Equal(c, d) || !bytes.Equal(c, after) {
		t.Fatal("the call's state is not the state from its block on")
	}
}
