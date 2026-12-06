// Copyright 2026 Certen Protocol

package mnkernel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
)

// countingChain serves a node finalized at fin and an indexer at the same height, with no contract and no calls, and
// counts the node's requests.
type countingChain struct {
	fin       atomic.Uint64
	nodeCalls atomic.Int64
}

func hashOf(h uint64) string { return fmt.Sprintf("%064x", h*0x1001) }

func (c *countingChain) view(t *testing.T, now *time.Time) *ObserverView {
	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string
			Variables map[string]any
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		fin := c.fin.Load()
		switch {
		case strings.Contains(req.Query, "contract("):
			w.Write([]byte(`{"data":{"contract":null}}`))
		case strings.Contains(req.Query, "transactions"):
			h := uint64(req.Variables["h"].(float64))
			fmt.Fprintf(w, `{"data":{"block":{"hash":"%s","transactions":[]}}}`, hashOf(h))
		case strings.Contains(req.Query, "offset"):
			h := uint64(req.Variables["h"].(float64))
			fmt.Fprintf(w, `{"data":{"block":{"height":%d,"hash":"%s","timestamp":%d}}}`, h, hashOf(h), 1796288970000+int64(h)*6000)
		default:
			fmt.Fprintf(w, `{"data":{"block":{"height":%d}}}`, fin)
		}
	}))
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.nodeCalls.Add(1)
		var req struct {
			Method string
			Params []json.RawMessage
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		fin := c.fin.Load()
		switch req.Method {
		case "chain_getFinalizedHead":
			fmt.Fprintf(w, `{"result":"0x%s"}`, hashOf(fin))
		case "chain_getHeader":
			fmt.Fprintf(w, `{"result":{"number":"0x%x"}}`, fin)
		case "chain_getBlockHash":
			var h uint64
			_ = json.Unmarshal(req.Params[0], &h)
			fmt.Fprintf(w, `{"result":"0x%s"}`, hashOf(h))
		}
	}))
	t.Cleanup(idx.Close)
	t.Cleanup(node.Close)
	o, err := midnight.NewObserver(midnight.Endpoints{Indexer: idx.URL, Node: node.URL})
	if err != nil {
		t.Fatal(err)
	}
	return &ObserverView{O: o, ChainID: 6436001, Now: func() time.Time { return *now }}
}

// A tick's reads (the head, the kernel at the head, a block's calls) cost the node a handful of requests, not a
// handful per read, and a finalized height already read costs nothing (Preview 2026-12-06: the public node refused
// all seven validators with HTTP 403 within minutes of the first kernel leg).
func TestTheViewAsksTheNodeOnlyWhatCorrectnessNeeds(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	c := &countingChain{}
	c.fin.Store(100)
	v := c.view(t, &now)
	addr := [32]byte{0xf1}

	if h, err := v.Head(ctx); err != nil || h.Height != 100 {
		t.Fatalf("head: %+v %v", h, err)
	}
	headCost := c.nodeCalls.Load()
	if headCost != 3 {
		t.Fatalf("a head read cost %d node requests (finalized head, its header, the block's hash)", headCost)
	}
	for i := 0; i < 5; i++ {
		if _, err := v.Head(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if c.nodeCalls.Load() != headCost {
		t.Fatal("a head within HeadTTL was read from the node again")
	}

	k, err := v.KernelAt(ctx, addr, 100)
	if err != nil || k != nil {
		t.Fatalf("no contract: %v %v", k, err)
	}
	afterKernel := c.nodeCalls.Load()
	if afterKernel-headCost != 1 {
		t.Fatalf("a kernel read at the head cost %d node requests; it needs only the block's hash", afterKernel-headCost)
	}
	if _, err := v.CallsAt(ctx, 99); err != nil {
		t.Fatal(err)
	}
	afterCalls := c.nodeCalls.Load()
	for i := 0; i < 5; i++ {
		if _, err := v.KernelAt(ctx, addr, 100); err != nil {
			t.Fatal(err)
		}
		if _, err := v.CallsAt(ctx, 99); err != nil {
			t.Fatal(err)
		}
	}
	if c.nodeCalls.Load() != afterCalls {
		t.Fatal("a finalized height already read was read from the node again")
	}

	// A height past the head is not final: refused, and not remembered.
	if _, err := v.KernelAt(ctx, addr, 101); err == nil {
		t.Fatal("a height past the finalized head was answered")
	}
	c.fin.Store(101)
	if _, err := v.KernelAt(ctx, addr, 101); err == nil {
		t.Fatal("the head was re-read before HeadTTL passed")
	}
	now = now.Add(HeadTTL)
	if h, err := v.Head(ctx); err != nil || h.Height != 101 {
		t.Fatalf("after HeadTTL the head is read again: %+v %v", h, err)
	}
	if _, err := v.KernelAt(ctx, addr, 101); err != nil {
		t.Fatalf("height 101 once final: %v", err)
	}

	// A node answering an older head never moves the view backwards.
	c.fin.Store(90)
	now = now.Add(HeadTTL)
	if h, err := v.Head(ctx); err != nil || h.Height != 101 {
		t.Fatalf("the head moved backwards: %+v %v", h, err)
	}
}
