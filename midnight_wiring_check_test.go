// Copyright 2026 Certen Protocol

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/midnightlane"
)

// fakeMidnight serves a node (genesis, finalized head at 100), an indexer level with it, and a submitter for chain.
func fakeMidnight(t *testing.T, genesis, chain string) (*midnight.Observer, string) {
	t.Helper()
	hash := func(h uint64) string { return fmt.Sprintf("%064x", h+1) }
	node := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string
			Params []json.RawMessage
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &req)
		switch req.Method {
		case "chain_getBlockHash":
			var h uint64
			_ = json.Unmarshal(req.Params[0], &h)
			if h == 0 {
				fmt.Fprintf(w, `{"result":"0x%s"}`, genesis)
				return
			}
			fmt.Fprintf(w, `{"result":"0x%s"}`, hash(h))
		case "chain_getFinalizedHead":
			fmt.Fprintf(w, `{"result":"0x%s"}`, hash(100))
		case "chain_getHeader":
			w.Write([]byte(`{"result":{"number":"0x64"}}`))
		}
	}))
	idx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), "offset") {
			w.Write([]byte(`{"data":{"block":{"height":100}}}`))
			return
		}
		fmt.Fprintf(w, `{"data":{"block":{"height":100,"hash":"%s","timestamp":1796288970000}}}`, hash(100))
	}))
	sub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"network":"preview","chainId":"%s","wallet":"mn_addr_x"}`, chain)
	}))
	t.Cleanup(node.Close)
	t.Cleanup(idx.Close)
	t.Cleanup(sub.Close)
	obs, err := midnight.NewObserver(midnight.Endpoints{Indexer: idx.URL, Node: node.URL})
	if err != nil {
		t.Fatal(err)
	}
	return obs, sub.URL
}

func TestMidnightNetworkCheckTellsAWrongEndpointFromOneOutOfReach(t *testing.T) {
	const id = 6436001
	genesis := strings.Repeat("ab", 32)
	secret := []byte(strings.Repeat("s", 40))
	check := func(obs *midnight.Observer, subURL string, pinned bool) error {
		sub, err := midnight.NewSubmitter(subURL, secret)
		if err != nil {
			t.Fatal(err)
		}
		return midnightNetworkCheck(id, "midnight-preview", obs, sub, subURL, "0x"+genesis, pinned)(context.Background())
	}

	obs, subURL := fakeMidnight(t, genesis, "6436001")
	if err := check(obs, subURL, true); err != nil {
		t.Fatalf("a good network: %v", err)
	}

	other, otherSub := fakeMidnight(t, strings.Repeat("cd", 32), "6436001")
	if err := check(other, otherSub, true); !errors.Is(err, midnightlane.ErrMisconfigured) || !strings.Contains(err.Error(), "genesis") {
		t.Fatalf("another genesis: %v", err)
	}
	if err := check(other, otherSub, false); err != nil {
		t.Fatalf("an unpinned network's genesis is not checked: %v", err)
	}

	obs2, preprodSub := fakeMidnight(t, genesis, "6436002")
	if err := check(obs2, preprodSub, true); !errors.Is(err, midnightlane.ErrMisconfigured) || !strings.Contains(err.Error(), "serves chain 6436002") {
		t.Fatalf("a submitter for another chain: %v", err)
	}

	// A submitter still syncing its wallet is not listening yet: an outage, not a wrong endpoint.
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()
	if err := check(obs, downURL, true); err == nil || errors.Is(err, midnightlane.ErrMisconfigured) || !strings.Contains(err.Error(), "submitter") {
		t.Fatalf("a submitter out of reach: %v", err)
	}
}
