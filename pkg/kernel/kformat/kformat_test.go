// Copyright 2026 Certen Protocol

package kformat

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

// Shared vector k2: Kermit transaction 0e9c1ab5... (a kernel-format intent with one EXECUTE leg on each of four EVM
// testnets, each moving 1 wei from the live ZKLC test kernel). testdata/k2_items.json and
// testdata/k2_transaction_record.json are copied unchanged from accumulate-zk-lightclient
// corpus/kermit-zklc/0e9c1ab578d01154f8ca8c6539cb91eb0fefce1878e02f8922da55cfbead0c3c/{derived/items.json,
// 02_transaction_record.json}.
//
// The expected leaves were computed by the kernel itself, not by this code: CertenKernel.sol (certen-contracts
// kernel-spec/src) built with forge 0.8.28 via-IR, constructed with principal acc://zklc-kt-79009d.acme/kernel and
// control acc://zklc-kt-79009d.acme/control, its runtime code etched at the live test kernel's address
// 0xE20A4bE293248f0348871e2da4fE8dcAcc6074f9, and for each chain id (vm.chainId) asked
// leafOf(1, _fields(items[0], txHash), keccak256(abi.encode(abi.decode(items[1], (Call[]))))) - exactly the call of
// ZKLC contracts/test-real/RealProofsLive.t.sol _adapterCases, with its _fields.
const (
	k2TxHash      = "0e9c1ab578d01154f8ca8c6539cb91eb0fefce1878e02f8922da55cfbead0c3c"
	k2Principal   = "acc://zklc-kt-79009d.acme/kernel"
	k2Kernel      = "e20a4be293248f0348871e2da4fe8dcacc6074f9"
	k2AccountID   = "62f24e14302fb7386f1863753a54e973d2e73043ac67b2cce26b9a5fd34287e0" // CertenKernel.principalHash
	k2PayloadHash = "966acf49f980a85197a167e3e88ada46ee235406a261be82239b5b226f9390c8"
	k2EntryHash   = "4d5379d4ba10fc9936032fde7521faf2fd578fdb45f69e6d082dc04348248111" // the node's result.entryHash
)

var k2Leaves = map[int64]string{
	11155111: "b536711120fccc926fedcb3f02845b058674639ad9a2da2d2eb4250d08bff0fc", // Ethereum Sepolia
	84532:    "5b28564fe3e9566083a169c2f4debc70ac6bc22f817cdcf17d92564a0ea18d68", // Base Sepolia
	421614:   "18171566b7617978e73725dedfbf8d5f5bf0b75e6cb6fddfbfde43cf2fe2d56f", // Arbitrum Sepolia
	2017:     "c0d250f1807466b75fe0609afd873af0c67a63e44203ba018dde632bbe4f6051", // Telcoin Adiri
}

func b32(t *testing.T, s string) (o [32]byte) {
	t.Helper()
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hex32 %q", s)
	}
	copy(o[:], b)
	return
}

func b20(t *testing.T, s string) (o [20]byte) {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 20 {
		t.Fatalf("bad hex20 %q", s)
	}
	copy(o[:], b)
	return
}

func k2Items(t *testing.T) ([]string, [32]byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/k2_items.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Items  []string `json:"items"`
		TxHash string   `json:"txHash"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Items, b32(t, v.TxHash)
}

func decodeAll(t *testing.T, hs []string) [][]byte {
	out := make([][]byte, len(hs))
	for i, h := range hs {
		b, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	return out
}

func TestK2LeavesEqualCertenKernelLeafOf(t *testing.T) {
	hs, txHash := k2Items(t)
	if hex.EncodeToString(txHash[:]) != k2TxHash {
		t.Fatalf("txHash %x", txHash)
	}
	in, ok := ClassifyItems(decodeAll(t, hs))
	if !ok || !in.WellFormed || in.Version != 1 || len(in.Legs) != 4 {
		t.Fatalf("k2 not a well-formed 4-leg kernel intent: ok=%v %+v", ok, in)
	}
	if got := in.EntryHash(); hex.EncodeToString(got[:]) != k2EntryHash {
		t.Fatalf("entry hash %x, node says %s", got, k2EntryHash)
	}
	acct, err := AccountID(k2Principal)
	if err != nil || hex.EncodeToString(acct[:]) != k2AccountID {
		t.Fatalf("account id %x (%v), kernel principalHash %s", acct, err, k2AccountID)
	}
	kernel := b20(t, k2Kernel)
	for _, g := range in.Legs {
		if hex.EncodeToString(g.PayloadHash[:]) != k2PayloadHash || g.Kind != derivation.KindExecute || g.Kernel != kernel {
			t.Fatalf("leg %+v", g)
		}
	}
	for chain, want := range k2Leaves {
		leaf, err := in.LeafFor(txHash, acct, kernel, big.NewInt(chain))
		if err != nil {
			t.Fatalf("chain %d: %v", chain, err)
		}
		if got := hex.EncodeToString(leaf[:]); got != want {
			t.Fatalf("chain %d: Go leaf %s, CertenKernel.leafOf %s", chain, got, want)
		}
	}
	// The same leaf, built field by field as leafOf's abi.encode(...) does (derivation.Leaf) - and a CONTROL leaf over
	// this EXECUTE entry is a different leaf (the kernel would compute it with controlHash, the adapter refuses it).
	g := in.Legs[0]
	if l := derivation.Leaf(g, acct, txHash); hex.EncodeToString(l[:]) != k2Leaves[11155111] {
		t.Fatalf("derivation.Leaf %x", l)
	}
	g.Kind = derivation.KindControl
	if l := derivation.Leaf(g, acct, txHash); hex.EncodeToString(l[:]) == k2Leaves[11155111] {
		t.Fatal("control leaf equals execute leaf")
	}
	// No leg: another chain, another kernel.
	if _, err := in.LeafFor(txHash, acct, kernel, big.NewInt(1)); !errors.Is(err, ErrNoLeg) {
		t.Fatalf("chain 1: %v", err)
	}
	other := kernel
	other[0] ^= 1
	if _, err := in.LeafFor(txHash, acct, other, big.NewInt(11155111)); !errors.Is(err, ErrNoLeg) {
		t.Fatalf("other kernel: %v", err)
	}
}

func TestK2RealTransactionRecordClassifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/k2_transaction_record.json")
	if err != nil {
		t.Fatal(err)
	}
	var resp struct {
		Result map[string]interface{} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatal(err)
	}
	in, ok := ClassifyRecord(resp.Result)
	if !ok {
		t.Fatal("the real k2 record is not recognised as a kernel intent")
	}
	if in.TxHashHex() != k2TxHash || in.Principal != k2Principal || !in.WellFormed || len(in.Legs) != 4 || !in.OnMainChain {
		t.Fatalf("%+v", in)
	}
	if !strings.HasPrefix(in.Memo, Memo) {
		t.Fatalf("memo %q", in.Memo)
	}
}

// legs builds an index of n EXECUTE legs over one payload, and its entry items.
func legsItems(n int) [][]byte {
	payload := make([]byte, 96)
	payload[31] = 0x20
	ph := derivation.Keccak(payload)
	var legs []derivation.Leg
	for i := 0; i < n; i++ {
		var k [20]byte
		k[19] = 0x11
		legs = append(legs, derivation.Leg{ChainID: big.NewInt(int64(100 + i)), Kernel: k, Kind: derivation.KindExecute,
			PayloadHash: ph, NotBefore: 1000, NotAfter: 2000})
	}
	items := [][]byte{derivation.EncodeIndex(legs)}
	for i := 0; i < n; i++ {
		items = append(items, payload)
	}
	return items
}

func chainEntry(items [][]byte, memo string) map[string]interface{} {
	data := make([]interface{}, len(items))
	for i, it := range items {
		data[i] = hex.EncodeToString(it)
	}
	header := map[string]interface{}{"principal": "acc://example.acme/data"}
	if memo != "" {
		header["memo"] = memo
	}
	return map[string]interface{}{
		"name": "main", "type": "transaction", "entry": strings.Repeat("ab", 32),
		"value": map[string]interface{}{
			"id": "acc://" + strings.Repeat("ab", 32) + "@example.acme/data",
			"message": map[string]interface{}{"type": "transaction", "transaction": map[string]interface{}{
				"header": header,
				"body": map[string]interface{}{"type": "writeData",
					"entry": map[string]interface{}{"type": "doubleHash", "data": data}},
			}},
		},
	}
}

// A three-leg kernel intent has exactly four items - the shape IV's legacy recogniser took for a four-blob CERTEN
// intent. It is a kernel intent, whatever its memo.
func TestThreeLegKernelIntentIsKernelFormat(t *testing.T) {
	for _, memo := range []string{"", Memo, "CERTEN_INTENT"} {
		in, ok := ClassifyRecord(chainEntry(legsItems(3), memo))
		if !ok || !in.WellFormed || len(in.Items) != 4 || len(in.Legs) != 3 {
			t.Fatalf("memo %q: ok=%v %+v", memo, ok, in)
		}
		if in.TxHashHex() != strings.Repeat("ab", 32) || in.Memo != memo || !in.OnMainChain {
			t.Fatalf("memo %q: %+v", memo, in)
		}
	}
}

func TestFourBlobCertenIntentIsNotKernelFormat(t *testing.T) {
	blobs := [][]byte{[]byte(`{"intentType":"transfer"}`), []byte(`{"legs":[]}`), []byte(`{"organizationAdi":"x"}`), []byte(`{"nonce":"1"}`)}
	if _, ok := ClassifyRecord(chainEntry(blobs, "CERTEN_INTENT")); ok {
		t.Fatal("a four-blob CERTEN intent classified as kernel")
	}
	if _, ok := ClassifyItems(blobs); ok {
		t.Fatal("ClassifyItems")
	}
}

func TestMalformedKernelIntentsAreStillKernelFormat(t *testing.T) {
	// Wrong item count (D-3): recognised, not well formed.
	items := legsItems(3)
	in, ok := ClassifyItems(items[:3])
	if !ok || in.WellFormed || in.Problem == "" {
		t.Fatalf("short entry: ok=%v %+v", ok, in)
	}
	// Another derivation version: recognised by the magic, version reported, not well formed.
	v2 := legsItems(1)
	v2[0][63] = 2
	in, ok = ClassifyItems(v2)
	if !ok || in.WellFormed || in.Version != 2 {
		t.Fatalf("version 2: ok=%v %+v", ok, in)
	}
	if _, err := in.LeafFor([32]byte{}, [32]byte{}, [20]byte{}, big.NewInt(100)); err == nil {
		t.Fatal("leaf of an ill-formed intent")
	}
	// Ill-formed index body (notBefore after notAfter, D-5).
	bad := legsItems(1)
	for i := 96 + 5*32; i < 96+6*32; i++ {
		bad[0][i] = 0xff
	}
	in, ok = ClassifyItems(bad)
	if !ok || in.WellFormed {
		t.Fatalf("ill-formed: ok=%v %+v", ok, in)
	}
	// D-11: a payload item that is not the one the leg's hash names gives no leaf.
	swap := legsItems(1)
	swap[1] = append([]byte{}, swap[1]...)
	swap[1][0] = 1
	in, _ = ClassifyItems(swap)
	if !in.WellFormed {
		t.Fatalf("%+v", in)
	}
	if _, err := in.LeafFor([32]byte{}, [32]byte{}, swap0Kernel(), big.NewInt(100)); err == nil || errors.Is(err, ErrNoLeg) {
		t.Fatalf("D-11: %v", err)
	}
}

func swap0Kernel() (k [20]byte) { k[19] = 0x11; return }

func TestNotWriteDataOrNotMainChain(t *testing.T) {
	e := chainEntry(legsItems(1), "")
	e["name"] = "signature"
	in, ok := ClassifyRecord(e)
	if !ok || in.OnMainChain {
		t.Fatalf("non-main record: ok=%v %+v", ok, in)
	}
	e = chainEntry(legsItems(1), "")
	tx := e["value"].(map[string]interface{})["message"].(map[string]interface{})["transaction"].(map[string]interface{})
	tx["body"].(map[string]interface{})["type"] = "sendTokens"
	if _, ok := ClassifyRecord(e); ok {
		t.Fatal("sendTokens classified")
	}
	e = chainEntry(legsItems(1), "")
	tx = e["value"].(map[string]interface{})["message"].(map[string]interface{})["transaction"].(map[string]interface{})
	tx["body"].(map[string]interface{})["entry"].(map[string]interface{})["type"] = "accumulate"
	if _, ok := ClassifyRecord(e); ok {
		t.Fatal("non-doubleHash entry classified")
	}
	if _, ok := ClassifyRecord(nil); ok {
		t.Fatal("nil")
	}
	// The record's entry and message id disagree: recognised, no hash stated.
	e = chainEntry(legsItems(1), "")
	e["entry"] = strings.Repeat("cd", 32)
	in, ok = ClassifyRecord(e)
	if !ok || in.TxHashHex() != "" {
		t.Fatalf("hash disagreement: %+v", in)
	}
}
