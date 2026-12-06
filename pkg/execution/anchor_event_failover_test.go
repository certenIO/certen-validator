// Copyright 2026 Certen Protocol

package execution

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/ethrpc"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// fakeAnchorRPC is one EVM provider serving eth_blockNumber and eth_getLogs for an anchor that emitted a
// BatchAnchorCreated at eventBlock. refuseFrom > 0 answers 429 to a log query starting at or past it, and
// refuseAll answers 429 to everything, as a rate-limited free endpoint does.
type fakeAnchorRPC struct {
	mu         sync.Mutex
	head       uint64
	refuseAll  bool
	refuseFrom uint64
	eventBlock uint64
	served     [][2]uint64 // log ranges answered
	srv        *httptest.Server
}

func newFakeAnchorRPC(t *testing.T, head uint64) *fakeAnchorRPC {
	f := &fakeAnchorRPC{head: head}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAnchorRPC) set(fn func(*fakeAnchorRPC)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeAnchorRPC) ranges() [][2]uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][2]uint64(nil), f.served...)
}

func (f *fakeAnchorRPC) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	refuse := func() {
		w.WriteHeader(http.StatusTooManyRequests)
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32005,"message":"Rate limit exceeded"}}`, req.ID)
	}
	if f.refuseAll {
		refuse()
		return
	}
	var result interface{}
	switch req.Method {
	case "eth_blockNumber":
		result = hexutil.Uint64(f.head)
	case "eth_getLogs":
		var q struct {
			FromBlock string `json:"fromBlock"`
			ToBlock   string `json:"toBlock"`
		}
		if err := json.Unmarshal(req.Params[0], &q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		from, _ := strconv.ParseUint(strings.TrimPrefix(q.FromBlock, "0x"), 16, 64)
		to, _ := strconv.ParseUint(strings.TrimPrefix(q.ToBlock, "0x"), 16, 64)
		if f.refuseFrom > 0 && from >= f.refuseFrom {
			refuse()
			return
		}
		f.served = append(f.served, [2]uint64{from, to})
		logs := []map[string]interface{}{}
		if f.eventBlock >= from && f.eventBlock <= to {
			ev := anchorEventsABI.Events["BatchAnchorCreated"]
			data, _ := ev.Inputs.NonIndexed().Pack(big.NewInt(3), [32]byte{7}, big.NewInt(1790000000))
			logs = append(logs, map[string]interface{}{
				"address":          common.Address{1}.Hex(),
				"topics":           []string{ev.ID.Hex(), common.Hash{1}.Hex(), common.Hash{2}.Hex(), common.Hash{3}.Hex()},
				"data":             hexutil.Encode(data),
				"blockNumber":      hexutil.Uint64(f.eventBlock).String(),
				"transactionHash":  common.Hash{4}.Hex(),
				"transactionIndex": "0x0",
				"blockHash":        common.Hash{5}.Hex(),
				"logIndex":         "0x0",
				"removed":          false,
			})
		}
		result = logs
	default:
		http.Error(w, "unexpected method "+req.Method, http.StatusBadRequest)
		return
	}
	out, _ := json.Marshal(result)
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, out)
}

type anchorEventLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *anchorEventLog) logf(format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *anchorEventLog) count(sub string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

func waitForAnchorEvents(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A rate-limited first provider no longer leaves the anchor unwatched: the head and the logs are read from
// the chain's next provider, and the anchor's event is reported.
func TestAnchorEventsFailOverFromARefusingProvider(t *testing.T) {
	t.Setenv(ethrpc.EnvCooldownSeconds, "60")
	free := newFakeAnchorRPC(t, 0)
	free.set(func(f *fakeAnchorRPC) { f.refuseAll = true })
	keyed := newFakeAnchorRPC(t, 100)

	var log anchorEventLog
	m := &AnchorEventMonitor{
		Endpoints: fakeEndpoints{chains: []int64{11155111}},
		Interval:  10 * time.Millisecond,
		MaxRange:  50,
		Logf:      log.logf,
		Providers: func(int64, string) []string { return []string{free.srv.URL, keyed.srv.URL} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatalf("the head was not read from the next provider: %v", err)
	}
	keyed.set(func(f *fakeAnchorRPC) { f.head = 260; f.eventBlock = 230 })
	waitForAnchorEvents(t, "the event at block 230", func() bool { return log.count("BatchAnchorCreated") == 1 })
	if n := log.count("unreadable"); n != 0 {
		t.Fatalf("a read the next provider served was reported unreadable %d times", n)
	}
	if r := free.ranges(); len(r) != 0 {
		t.Fatalf("the refusing provider served %v", r)
	}
}

// A provider behind another is never asked for blocks past its own head, ranges read before a refusal are
// kept, and the blocks are read once each, without a gap, across the providers.
func TestAnchorEventsReadEachBlockOnceAcrossProviders(t *testing.T) {
	t.Setenv(ethrpc.EnvCooldownSeconds, "1")
	first := newFakeAnchorRPC(t, 10)
	behind := newFakeAnchorRPC(t, 10)

	var log anchorEventLog
	m := &AnchorEventMonitor{
		Endpoints: fakeEndpoints{chains: []int64{84532}},
		Interval:  10 * time.Millisecond,
		MaxRange:  10,
		Logf:      log.logf,
		Providers: func(int64, string) []string { return []string{first.srv.URL, behind.srv.URL} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := m.Start(ctx); err != nil {
		t.Fatal(err)
	}
	// From block 10. The first provider serves 10-29 and refuses 30-39; the other, at block 35, serves 30-35.
	first.set(func(f *fakeAnchorRPC) { f.head = 60; f.refuseFrom = 30; f.eventBlock = 45 })
	behind.set(func(f *fakeAnchorRPC) { f.head = 35; f.eventBlock = 45 })
	waitForAnchorEvents(t, "the provider behind to take over at the refusal", func() bool { return len(behind.ranges()) > 0 })
	// The first provider recovers; once its cooldown passes it reads on from block 36.
	first.set(func(f *fakeAnchorRPC) { f.refuseFrom = 0 })
	waitForAnchorEvents(t, "the event at block 45", func() bool { return log.count("BatchAnchorCreated") == 1 })
	waitForAnchorEvents(t, "block 60", func() bool {
		r := first.ranges()
		return len(r) > 0 && r[len(r)-1][1] == 60
	})
	cancel()

	for _, r := range behind.ranges() {
		if r[1] > 35 {
			t.Fatalf("the provider at block 35 was asked for %d-%d", r[0], r[1])
		}
	}
	all := append(first.ranges(), behind.ranges()...)
	next := uint64(10)
	for _, r := range sortRanges(all) {
		if r[0] != next {
			t.Fatalf("ranges %v: block %d read out of turn (expected %d next)", sortRanges(all), r[0], next)
		}
		next = r[1] + 1
	}
	if next != 61 {
		t.Fatalf("ranges %v end at %d", sortRanges(all), next-1)
	}
	if n := log.count("BatchAnchorCreated"); n != 1 {
		t.Fatalf("the event was reported %d times", n)
	}
}

func sortRanges(rs [][2]uint64) [][2]uint64 {
	out := append([][2]uint64(nil), rs...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j][0] < out[j-1][0]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
