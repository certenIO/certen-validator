package relay

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

// TestSettledLogsSearchesBoundedRangesNewestFirst: no eth_getLogs call spans more than LogChunk blocks, the search
// walks back from the finalized block, and it stops at the range that holds the log.
func TestSettledLogsSearchesBoundedRangesNewestFirst(t *testing.T) {
	kernel := [20]byte{0xaa}
	txHash := [32]byte{0x11}
	ev := KernelABI.Events["Executed"]
	const logBlock = 1_000_000 - 25_000
	var ranges [][2]uint64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage   `json:"id"`
			Method string            `json:"method"`
			Params []json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var q struct{ FromBlock, ToBlock string }
		_ = json.Unmarshal(req.Params[0], &q)
		from, _ := strconv.ParseUint(q.FromBlock[2:], 16, 64)
		to, _ := strconv.ParseUint(q.ToBlock[2:], 16, 64)
		ranges = append(ranges, [2]uint64{from, to})
		logs := []map[string]interface{}{}
		if from <= logBlock && logBlock <= to {
			logs = append(logs, map[string]interface{}{
				"address": common.Address(kernel).Hex(), "topics": []string{ev.ID.Hex(), common.Hash(txHash).Hex()},
				"data": "0x", "blockNumber": "0x" + strconv.FormatUint(logBlock, 16), "transactionHash": common.Hash{9}.Hex(),
				"transactionIndex": "0x0", "blockHash": common.Hash{8}.Hex(), "logIndex": "0x0", "removed": false,
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"jsonrpc": "2.0", "id": req.ID, "result": logs})
	}))
	defer srv.Close()
	c, err := ethclient.Dial(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	e := &Eth{Client: c, ChainID: big.NewInt(1), LogChunk: 10_000}
	_, _ = e.SettledLogs(context.Background(), kernel, derivation.KindExecute, txHash, 1_000_000)
	if len(ranges) != 3 {
		t.Fatalf("ranges %v", ranges)
	}
	next := uint64(1_000_000)
	for _, r := range ranges {
		if r[1] != next || r[1]-r[0]+1 > 10_000 {
			t.Fatalf("ranges %v", ranges)
		}
		next = r[0] - 1
	}
	// Nothing found: the search stops at the lookback floor and never asks below it.
	ranges = nil
	e.LogLookback = 15_000
	_, _ = e.SettledLogs(context.Background(), kernel, derivation.KindExecute, [32]byte{0x99}, 1_000_000)
	if len(ranges) != 2 || ranges[1][0] != 1_000_000-15_000 {
		t.Fatalf("ranges %v", ranges)
	}
}
