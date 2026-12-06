// Copyright 2026 Certen Protocol

package archive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestConfigFromEnvDefaultsOff(t *testing.T) {
	t.Setenv("KERNEL_ARCHIVE_URL", "")
	t.Setenv("KERNEL_ARCHIVE_TIMEOUT", "")
	t.Setenv("KERNEL_ARCHIVE_QUEUE", "")
	c, err := ConfigFromEnv()
	if err != nil || c.URL != "" || c.Timeout != 5*time.Second || c.Queue != 256 {
		t.Fatalf("%+v %v", c, err)
	}
	if _, ok := c.Archive().(Noop); !ok {
		t.Fatal("default archive is not Noop")
	}
	d := NewDispatcher(c.Archive(), c.Queue, c.Timeout, t.Logf)
	if d.Enabled() || d.Offer(Handoff{TxHash: "x"}) {
		t.Fatal("Noop dispatcher took a hand-off")
	}
	var nilD *Dispatcher
	if nilD.Enabled() || nilD.Offer(Handoff{}) || nilD.Stats() != (Stats{}) || nilD.Name() != "none" {
		t.Fatal("nil dispatcher")
	}
	nilD.Start(context.Background())
}

func TestConfigFromEnvRefusesBadValues(t *testing.T) {
	for _, tc := range []struct{ k, v string }{
		{"KERNEL_ARCHIVE_URL", "ftp://x"}, {"KERNEL_ARCHIVE_URL", "not a url"}, {"KERNEL_ARCHIVE_URL", "http://"},
		{"KERNEL_ARCHIVE_TIMEOUT", "soon"}, {"KERNEL_ARCHIVE_QUEUE", "0"},
	} {
		t.Run(tc.k+"="+tc.v, func(t *testing.T) {
			t.Setenv("KERNEL_ARCHIVE_URL", "")
			t.Setenv("KERNEL_ARCHIVE_TIMEOUT", "")
			t.Setenv("KERNEL_ARCHIVE_QUEUE", "")
			t.Setenv(tc.k, tc.v)
			if _, err := ConfigFromEnv(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	t.Setenv("KERNEL_ARCHIVE_URL", "https://archive.example/k?token=secret")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if n := c.Archive().Name(); n != "https://archive.example" || strings.Contains(n, "secret") {
		t.Fatalf("name %q", n)
	}
}

func TestHTTPDeliversJSON(t *testing.T) {
	var mu sync.Mutex
	var got []Handoff
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(400)
			return
		}
		var h Handoff
		if err := json.NewDecoder(r.Body).Decode(&h); err != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		got = append(got, h)
		mu.Unlock()
		w.WriteHeader(202)
	}))
	defer srv.Close()
	t.Setenv("KERNEL_ARCHIVE_URL", srv.URL)
	t.Setenv("KERNEL_ARCHIVE_TIMEOUT", "")
	t.Setenv("KERNEL_ARCHIVE_QUEUE", "")
	c, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	d := NewDispatcher(c.Archive(), c.Queue, c.Timeout, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	d.Start(ctx) // one worker
	want := Handoff{TxHash: strings.Repeat("0e", 32), Principal: "acc://a.acme/kernel", Partition: "bvn1", PartitionBlock: 7, DNBlock: 9, Legs: 4, WellFormed: true}
	if !d.Offer(want) {
		t.Fatal("not queued")
	}
	waitFor(t, func() bool { return d.Stats().Delivered == 1 })
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0].TxHash != want.TxHash || got[0].Legs != 4 || got[0].Partition != "bvn1" {
		t.Fatalf("%+v", got)
	}
}

func TestHTTPFailureIsCountedNotFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()
	d := NewDispatcher(&HTTP{URL: srv.URL}, 4, time.Second, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	d.Offer(Handoff{TxHash: "a"})
	waitFor(t, func() bool { return d.Stats().Failed == 1 })
	// An unreachable archive fails the same way.
	srv.Close()
	d.Offer(Handoff{TxHash: "b"})
	waitFor(t, func() bool { return d.Stats().Failed == 2 })
}

type blocking struct{ release chan struct{} }

func (b *blocking) Handoff(ctx context.Context, _ Handoff) error {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return ctx.Err()
}
func (b *blocking) Name() string { return "blocking" }

// A stuck archive never makes Offer wait: discovery goes on and the excess is dropped and counted.
func TestOfferNeverBlocks(t *testing.T) {
	b := &blocking{release: make(chan struct{})}
	d := NewDispatcher(b, 2, time.Hour, func(string, ...interface{}) {}) // the worker outlives the test
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			d.Offer(Handoff{TxHash: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Offer blocked")
	}
	s := d.Stats()
	if s.Offered != 100 || s.Dropped < 97 {
		t.Fatalf("%+v", s)
	}
	close(b.release)
}

type panicky struct{}

func (panicky) Handoff(context.Context, Handoff) error { panic("boom") }
func (panicky) Name() string                           { return "panicky" }

func TestPanickingArchiveIsContained(t *testing.T) {
	d := NewDispatcher(panicky{}, 4, time.Second, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.Start(ctx)
	d.Offer(Handoff{TxHash: "a"})
	d.Offer(Handoff{TxHash: "b"})
	waitFor(t, func() bool { return d.Stats().Failed == 2 })
}
