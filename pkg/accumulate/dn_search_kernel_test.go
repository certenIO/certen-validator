package accumulate

import (
	"context"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

// kernelItems is a kernel-format entry of n EXECUTE legs: [index, payload x n] as hex (DERIVATION_V1 sections 2, 4).
func kernelItems(n int) []interface{} {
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
	out := []interface{}{hex.EncodeToString(derivation.EncodeIndex(legs))}
	for i := 0; i < n; i++ {
		out = append(out, hex.EncodeToString(payload))
	}
	return out
}

func kernelEntry(account, hash, chain, memo string, items []interface{}) map[string]interface{} {
	return map[string]interface{}{
		"recordType": "chainEntry", "account": account, "name": chain, "type": "transaction", "entry": hash,
		"value": map[string]interface{}{"recordType": "message", "id": "acc://" + hash + "@" + strings.TrimPrefix(account, "acc://"),
			"message": map[string]interface{}{"type": "transaction", "transaction": map[string]interface{}{
				"header": map[string]interface{}{"principal": account, "memo": memo},
				"body":   map[string]interface{}{"type": "writeData", "entry": map[string]interface{}{"type": "doubleHash", "data": items}},
			}}},
	}
}

// A three-leg kernel intent has four items, the shape the legacy recogniser took for a four-blob CERTEN intent; with
// the CERTEN_INTENT memo it reached the four-blob conversion and was refused there by name. It is now classified as a
// kernel intent first, whatever its memo, and returned marked - once, from its main-chain record only.
func TestKernelFormatIntentsAreReturnedMarkedNotAsCertenIntents(t *testing.T) {
	f := newFake()
	k1 := strings.Repeat("a1", 32)
	k2 := strings.Repeat("b2", 32)
	k3 := strings.Repeat("c3", 32)
	f.bvn2Entries = []map[string]interface{}{
		kernelEntry("acc://kt.acme/kernel", k1, "main", "CERTEN_INTENT", kernelItems(3)),      // the memo the legacy path looks for
		kernelEntry("acc://kt.acme/kernel", k1, "main", "CERTEN_INTENT", kernelItems(3)),      // the same record twice
		kernelEntry("acc://kt.acme/kernel", k2, "main", "", kernelItems(1)),                   // no memo (gateway write_data)
		kernelEntry("acc://kt.acme/kernel", k3, "signature", "CERTEN_INTENT", kernelItems(2)), // not the main chain
	}
	txs, err := f.serve(t).SearchCertenTransactions(context.Background(), dnH)
	if err != nil {
		t.Fatal(err)
	}
	var certen, kernel []*CertenTransaction
	for _, tx := range txs {
		if tx.Kernel != nil {
			kernel = append(kernel, tx)
		} else {
			certen = append(certen, tx)
		}
	}
	if len(certen) != 1 || !strings.EqualFold(certen[0].Hash, intentTx) {
		t.Fatalf("CERTEN transactions %+v; want the one four-blob intent", certen)
	}
	if len(kernel) != 2 {
		t.Fatalf("kernel transactions %d; want 2 (k1 once, k2)", len(kernel))
	}
	byHash := map[string]*CertenTransaction{}
	for _, tx := range kernel {
		byHash[tx.Hash] = tx
	}
	a, b := byHash[k1], byHash[k2]
	if a == nil || b == nil {
		t.Fatalf("kernel transactions %v", byHash)
	}
	if !a.Kernel.WellFormed || len(a.Kernel.Legs) != 3 || len(a.Kernel.Items) != 4 || a.TransactionType != "kernelIntent" || len(a.IntentData) != 0 {
		t.Fatalf("k1 %+v / %+v", a, a.Kernel)
	}
	if a.BlockHeight != dnH || a.AccountURL != "acc://kt.acme/kernel" || a.ProofPartition != "bvn2" || a.ProofBlockIndex != bvn2Block {
		t.Fatalf("k1 located %+v", a)
	}
	if len(b.Kernel.Legs) != 1 || b.Kernel.Memo != "" {
		t.Fatalf("k2 %+v", b.Kernel)
	}
}
