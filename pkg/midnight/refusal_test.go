// Copyright 2026 Certen Protocol

package midnight

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A host that refuses this process (Preview, 2026-12-05: HTTP 403 from Midnight's firewall for about four minutes) is
// not asked again until its wait passes, the wait doubles on each further refusal, and an answer ends it.
func TestARefusingHostIsNotAskedAgainUntilItsWaitPasses(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	refusals.Lock()
	refusals.now, refusals.m = func() time.Time { return now }, map[string]*refusal{}
	refusals.Unlock()
	t.Cleanup(func() {
		refusals.Lock()
		refusals.now, refusals.m = time.Now, map[string]*refusal{}
		refusals.Unlock()
	})

	var status atomic.Int32
	status.Store(http.StatusForbidden)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if s := int(status.Load()); s != http.StatusOK {
			w.WriteHeader(s)
			w.Write([]byte("<html>403 Forbidden</html>"))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/graphql") {
			w.Write([]byte(`{"data":{"block":{"height":7}}}`))
			return
		}
		w.Write([]byte(`{"result":"0x01"}`))
	}))
	t.Cleanup(srv.Close)
	o, _ := NewObserver(Endpoints{Indexer: srv.URL + "/graphql", Node: srv.URL + "/rpc"})
	ctx := context.Background()
	var out any
	node := func() error { return o.rpc(ctx, "chain_getFinalizedHead", []any{}, &out) }
	indexer := func() error { return o.graphql(ctx, `query { block { height } }`, map[string]any{}, &out) }

	if err := node(); err == nil || errors.Is(err, ErrEndpointRefused) || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("first refusal: %v", err)
	}
	// The indexer and the node here share one host, as Midnight's do behind one firewall per address.
	for _, call := range []func() error{node, indexer, node} {
		if err := call(); !errors.Is(err, ErrEndpointRefused) {
			t.Fatalf("asked again while refused: %v", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("%d requests sent; only the first should have been", hits.Load())
	}
	now = now.Add(refusalFirstWait)
	if err := indexer(); err == nil || errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("after the wait the host is asked, and refuses again: %v", err)
	}
	now = now.Add(refusalFirstWait) // the wait has doubled to a minute
	if err := node(); !errors.Is(err, ErrEndpointRefused) {
		t.Fatalf("the second wait did not double: %v", err)
	}
	now = now.Add(refusalFirstWait)
	status.Store(http.StatusOK)
	if err := node(); err != nil {
		t.Fatalf("after the doubled wait: %v", err)
	}
	if err := indexer(); err != nil {
		t.Fatalf("an answer ends the refusal: %v", err)
	}
	if hits.Load() != 4 {
		t.Fatalf("%d requests", hits.Load())
	}
}

func TestARefusalHonoursALongerRetryAfterAndIsCapped(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	refusals.Lock()
	refusals.now, refusals.m = func() time.Time { return now }, map[string]*refusal{}
	refusals.Unlock()
	t.Cleanup(func() {
		refusals.Lock()
		refusals.now, refusals.m = time.Now, map[string]*refusal{}
		refusals.Unlock()
	})
	for _, tc := range []struct {
		retryAfter string
		want       time.Duration
	}{{"120", 2 * time.Minute}, {"5", refusalFirstWait}, {"86400", refusalMaxWait}, {"soon", refusalFirstWait}} {
		refusals.Lock()
		refusals.m = map[string]*refusal{}
		refusals.Unlock()
		res := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {tc.retryAfter}}}
		noteResponse("https://indexer.example/api", res)
		refusals.Lock()
		got := refusals.m["indexer.example"].until.Sub(now)
		refusals.Unlock()
		if got != tc.want {
			t.Fatalf("Retry-After %q: wait %s, want %s", tc.retryAfter, got, tc.want)
		}
	}
}
