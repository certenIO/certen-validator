// Copyright 2026 Certen Protocol

// Package archive hands each kernel intent discovery sees to an archive (ZKLC docs/INTEGRATION.md 4.2, "Hand each
// kernel intent to an archive at discovery"). The kernel requires that owners can prove without CERTEN
// (KERNEL_SPEC 3.5): a validator-fed archive is a convenience and never the only route, so a hand-off is best effort.
// It never blocks discovery, never fails it, and never touches consensus: Offer drops when the queue is full, and a
// failed delivery is counted and logged, not retried forever.
//
//	KERNEL_ARCHIVE_URL       http(s) endpoint that receives one JSON POST per kernel intent; unset: off (default)
//	KERNEL_ARCHIVE_TIMEOUT   per-POST timeout (default 5s)
//	KERNEL_ARCHIVE_QUEUE     hand-offs held while the archive is slow (default 256); more are dropped, counted
package archive

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/certen/independant-validator/pkg/envvar"
)

// Handoff is what the archive is told about one kernel intent: enough to capture it from Accumulate within the
// node's state retention (the transaction hash is the key; the rest locates it). Nothing in it is a verdict.
type Handoff struct {
	TxHash         string    `json:"txHash"` // 64 lower-case hex, no 0x
	Principal      string    `json:"principal"`
	Partition      string    `json:"partition,omitempty"`      // BVN name ("bvn1") the transaction executed on
	PartitionBlock int64     `json:"partitionBlock,omitempty"` // its block there
	DNBlock        uint64    `json:"dnBlock,omitempty"`        // the Directory Network block discovery read it in
	Legs           int       `json:"legs"`
	WellFormed     bool      `json:"wellFormed"`
	Memo           string    `json:"memo,omitempty"`
	Validator      string    `json:"validator,omitempty"`
	SeenAt         time.Time `json:"seenAt"`
}

// Archive receives hand-offs. Implementations may be slow or fail; the Dispatcher shields discovery from both.
type Archive interface {
	Handoff(ctx context.Context, h Handoff) error
	Name() string
}

// Noop is the default archive: it takes nothing.
type Noop struct{}

func (Noop) Handoff(context.Context, Handoff) error { return nil }
func (Noop) Name() string                           { return "none" }

// HTTP posts each hand-off as JSON to URL. Any 2xx is delivered.
type HTTP struct {
	URL    string
	Client *http.Client
}

func (h *HTTP) Name() string {
	// The URL is never logged whole: it may carry a token in its query or user info.
	u, err := url.Parse(h.URL)
	if err != nil {
		return "http"
	}
	return u.Scheme + "://" + u.Host
}

func (h *HTTP) Handoff(ctx context.Context, ho Handoff) error {
	body, err := json.Marshal(ho)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	c := h.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("archive answered %d", resp.StatusCode)
	}
	return nil
}

// Config is the archive's configuration as read from the environment.
type Config struct {
	URL     string
	Timeout time.Duration
	Queue   int
}

// ConfigFromEnv reads KERNEL_ARCHIVE_*. Unset URL is off. A set value that does not parse is refused by name.
func ConfigFromEnv() (Config, error) {
	c := Config{URL: strings.TrimSpace(os.Getenv("KERNEL_ARCHIVE_URL"))}
	var err error
	if c.Timeout, err = envvar.Duration("KERNEL_ARCHIVE_TIMEOUT", 5*time.Second, 100*time.Millisecond); err != nil {
		return c, err
	}
	if c.Queue, err = envvar.Int("KERNEL_ARCHIVE_QUEUE", 256, 1); err != nil {
		return c, err
	}
	if c.URL != "" {
		u, perr := url.Parse(c.URL)
		if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return c, envvar.Refuse("KERNEL_ARCHIVE_URL", "(not shown)", "an http(s) URL with a host")
		}
	}
	return c, nil
}

// Archive builds the archive the configuration names: Noop when no URL is set.
func (c Config) Archive() Archive {
	if c.URL == "" {
		return Noop{}
	}
	return &HTTP{URL: c.URL, Client: &http.Client{Timeout: c.Timeout}}
}

// Stats counts what a Dispatcher did.
type Stats struct {
	Offered, Delivered, Failed, Dropped uint64
}

// Dispatcher queues hand-offs and delivers them on its own goroutine.
type Dispatcher struct {
	archive Archive
	timeout time.Duration
	queue   chan Handoff
	logf    func(string, ...interface{})

	offered, delivered, failed, dropped atomic.Uint64
	startOnce                           sync.Once
}

// NewDispatcher wraps an archive. A nil archive is Noop. Start must be called for anything to be delivered;
// until then Offer only queues (and drops once the queue is full).
func NewDispatcher(a Archive, queue int, timeout time.Duration, logf func(string, ...interface{})) *Dispatcher {
	if a == nil {
		a = Noop{}
	}
	if queue < 1 {
		queue = 1
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if logf == nil {
		logf = log.Printf
	}
	return &Dispatcher{archive: a, timeout: timeout, queue: make(chan Handoff, queue), logf: logf}
}

// Enabled is false for the Noop archive (or a nil Dispatcher): there is nothing to hand to.
func (d *Dispatcher) Enabled() bool {
	if d == nil {
		return false
	}
	_, noop := d.archive.(Noop)
	return !noop
}

// Offer queues h without ever blocking. It returns false when h was not queued (no archive, or the queue is full -
// counted as dropped). Safe on a nil Dispatcher.
func (d *Dispatcher) Offer(h Handoff) bool {
	if !d.Enabled() {
		return false
	}
	d.offered.Add(1)
	select {
	case d.queue <- h:
		return true
	default:
		d.logf("[KERNEL-ARCHIVE] queue full: hand-off of kernel intent %s dropped (the archive is not the only route)", h.TxHash)
		d.dropped.Add(1)
		return false
	}
}

// Start delivers queued hand-offs until ctx ends. Calling it more than once starts one worker.
func (d *Dispatcher) Start(ctx context.Context) {
	if !d.Enabled() {
		return
	}
	d.startOnce.Do(func() { go d.run(ctx) })
}

func (d *Dispatcher) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case h := <-d.queue:
			d.deliver(ctx, h)
		}
	}
}

func (d *Dispatcher) deliver(ctx context.Context, h Handoff) {
	defer func() {
		if r := recover(); r != nil { // an archive implementation must never take the validator down
			d.logf("[KERNEL-ARCHIVE] hand-off of kernel intent %s panicked: %v", h.TxHash, r)
			d.failed.Add(1)
		}
	}()
	cctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	if err := d.archive.Handoff(cctx, h); err != nil {
		d.logf("[KERNEL-ARCHIVE] hand-off of kernel intent %s to %s failed: %v", h.TxHash, d.archive.Name(), err)
		d.failed.Add(1)
		return
	}
	d.delivered.Add(1)
}

// Stats returns the counters. Safe on a nil Dispatcher.
func (d *Dispatcher) Stats() Stats {
	if d == nil {
		return Stats{}
	}
	return Stats{Offered: d.offered.Load(), Delivered: d.delivered.Load(), Failed: d.failed.Load(), Dropped: d.dropped.Load()}
}

// Name names the archive for logs (scheme and host only).
func (d *Dispatcher) Name() string {
	if d == nil {
		return "none"
	}
	return d.archive.Name()
}
