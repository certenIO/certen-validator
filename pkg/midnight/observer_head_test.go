// Copyright 2026 Certen Protocol

package midnight

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// headChain serves a node finalized at fin and an indexer whose head is at idx; every height's hash is derived from
// the height, except that the indexer reports forkAt (when set) with another hash.
type headChain struct {
	fin, idx, forkAt uint64
}

func headHash(h uint64) string { return fmt.Sprintf("%064x", h*0x1001) }

func (c *headChain) observer(t *testing.T) *Observer {
	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string
			Variables map[string]uint64
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		if !strings.Contains(req.Query, "offset") {
			fmt.Fprintf(w, `{"data":{"block":{"height":%d}}}`, c.idx)
			return
		}
		h := req.Variables["h"]
		if h > c.idx {
			w.Write([]byte(`{"data":{"block":null}}`))
			return
		}
		hash := headHash(h)
		if c.forkAt != 0 && h == c.forkAt {
			hash = strings.Repeat("ee", 32)
		}
		fmt.Fprintf(w, `{"data":{"block":{"height":%d,"hash":"%s","timestamp":%d}}}`, h, hash, 1796288970000+int64(h)*6000)
	}))
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []json.RawMessage
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		switch req.Method {
		case "chain_getFinalizedHead":
			fmt.Fprintf(w, `{"result":"0x%s"}`, headHash(c.fin))
		case "chain_getHeader":
			fmt.Fprintf(w, `{"result":{"number":"0x%x"}}`, c.fin)
		case "chain_getBlockHash":
			var h uint64
			_ = json.Unmarshal(req.Params[0], &h)
			fmt.Fprintf(w, `{"result":"0x%s"}`, headHash(h))
		}
	}))
	t.Cleanup(idx.Close)
	t.Cleanup(node.Close)
	o, err := NewObserver(Endpoints{Indexer: idx.URL, Node: node.URL})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The indexer reaches a block a moment after the node finalizes it: a validator starting in between reads the head both
// have (Preview, 2026-12-05: a validator refused to start on "the indexer has no block 412829 yet").
func TestFinalizedHeadIsTheBlockTheNodeAndTheIndexerBothHave(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name          string
		chain         headChain
		want          uint64
		wantErrSubstr string
	}{
		{name: "level", chain: headChain{fin: 412829, idx: 412829}, want: 412829},
		{name: "indexer one block behind", chain: headChain{fin: 412829, idx: 412828}, want: 412828},
		{name: "indexer at the lag bound", chain: headChain{fin: 412829, idx: 412829 - MaxIndexerLag}, want: 412829 - MaxIndexerLag},
		{name: "indexer ahead of finality", chain: headChain{fin: 412829, idx: 412831}, want: 412829},
		{name: "indexer stalled", chain: headChain{fin: 412829, idx: 412829 - MaxIndexerLag - 1}, wantErrSubstr: "behind the node's finalized head"},
		{name: "indexer on another chain", chain: headChain{fin: 412829, idx: 412828, forkAt: 412828}, wantErrSubstr: "the indexer's is"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := tc.chain.observer(t)
			b, err := o.FinalizedHead(ctx)
			h, secs, terr := o.FinalizedTime(ctx)
			if tc.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) || terr == nil {
					t.Fatalf("head %+v err %v, time err %v; want an error naming %q", b, err, terr, tc.wantErrSubstr)
				}
				return
			}
			if err != nil || terr != nil {
				t.Fatalf("head: %v, time: %v", err, terr)
			}
			if b.Height != tc.want || b.Hash != headHash(tc.want) || b.TimeMillis != 1796288970000+int64(tc.want)*6000 {
				t.Fatalf("head %+v, want height %d", b, tc.want)
			}
			if h != tc.want || secs != b.TimeMillis/1000 {
				t.Fatalf("time: height %d at %d, want %d at %d", h, secs, tc.want, b.TimeMillis/1000)
			}
		})
	}
}
