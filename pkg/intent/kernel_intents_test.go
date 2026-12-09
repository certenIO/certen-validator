// Copyright 2026 Certen Protocol

package intent

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math/big"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/accumulate"
	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/kernel/archive"
	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/kformat"
)

// ZKLC INTEGRATION.md 4.2: a kernel intent is not a CERTEN four-blob intent. A three-leg kernel intent has exactly four
// items, which the legacy recogniser took for the four blobs; it then failed the conversion by name, each time its
// block was searched. The search now returns it marked, and discovery records it as a kernel intent - log, count,
// archive hand-off - without converting it, without a lifecycle row and without handing it to the intent workers.

func kernelItemsN(n int) [][]byte {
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

func kernelTx(t *testing.T, hash string, legs int, height int64) *accumulate.CertenTransaction {
	t.Helper()
	k, ok := kformat.ClassifyItems(kernelItemsN(legs))
	if !ok || !k.WellFormed {
		t.Fatalf("fixture: %+v", k)
	}
	return &accumulate.CertenTransaction{
		Hash: hash, AccountURL: "acc://kt.acme/kernel", BlockHeight: height, Partition: "acc://dn.acme",
		ProofPartition: "bvn1", ProofBlockIndex: 8270002, IntentData: map[string]interface{}{},
		TransactionType: "kernelIntent", Kernel: k,
	}
}

type archiveLog struct {
	mu  sync.Mutex
	got []archive.Handoff
}

func (a *archiveLog) Handoff(_ context.Context, h archive.Handoff) error {
	a.mu.Lock()
	a.got = append(a.got, h)
	a.mu.Unlock()
	return nil
}
func (a *archiveLog) Name() string { return "test" }
func (a *archiveLog) all() []archive.Handoff {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]archive.Handoff(nil), a.got...)
}

func TestAKernelIntentIsRecordedNotConvertedNotHandedOff(t *testing.T) {
	k := kernelTx(t, strings.Repeat("ab", 32), 3, 720)
	c := blockTx(strings.Repeat("1c", 32), "certen-beside-kernel", 720)
	id := retryDiscovery(&blockClient{txs: []*accumulate.CertenTransaction{k, c}},
		openJournal(t, filepath.Join(t.TempDir(), "r.json")), &failureLog{}, 4)
	rows := &rowLog{}
	id.lifecycleRows, id.lifecyclePolicy = rows, fastPolicy()
	var logs bytes.Buffer
	var logMu sync.Mutex
	id.logger = log.New(writerFunc(func(p []byte) (int, error) { logMu.Lock(); defer logMu.Unlock(); return logs.Write(p) }), "", 0)
	var processed sync.Map
	id.blockProcess = func(ci *CertenIntent, _ uint64) (consensus.TargetChainOutcome, error) {
		processed.Store(ci.IntentID, true)
		return consensus.TargetChainPending, nil
	}
	arch := &archiveLog{}
	disp := archive.NewDispatcher(arch, 8, time.Second, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	disp.Start(ctx)
	id.SetKernelArchive(disp)
	startIntentWorkers(t, id, 1)

	for i := 0; i < 2; i++ { // the block searched twice records the kernel intent once
		if err := id.processBlock(&BlockProcessJob{BlockHeight: 720}, "test"); err != nil {
			t.Fatalf("processBlock: %v", err)
		}
	}
	certenID := convertedIntent(t, c).IntentID
	waitUntil(t, "the CERTEN intent beside the kernel intent is processed", 5*time.Second, func() bool {
		_, ok := processed.Load(certenID)
		return ok
	})
	waitUntil(t, "the kernel intent is handed to the archive", 5*time.Second, func() bool { return len(arch.all()) == 1 })

	if got := id.Status().KernelIntents; got != 1 {
		t.Fatalf("Status().KernelIntents = %d, want 1", got)
	}
	h := arch.all()[0]
	if h.TxHash != k.Hash || h.Principal != k.AccountURL || h.Legs != 3 || !h.WellFormed || h.DNBlock != 720 || h.Partition != "bvn1" || h.PartitionBlock != 8270002 {
		t.Fatalf("hand-off %+v", h)
	}
	n := 0
	processed.Range(func(key, _ any) bool { n++; return true })
	if n != 1 {
		t.Fatalf("%d intents processed; only the CERTEN one may be", n)
	}
	rows.mu.Lock()
	for intentID := range rows.rows {
		if intentID != certenID {
			t.Errorf("a lifecycle row was written for %s; a kernel intent has none on this path", intentID)
		}
	}
	rows.mu.Unlock()
	logMu.Lock()
	out := logs.String()
	logMu.Unlock()
	if !strings.Contains(out, "[KERNEL-INTENT]") || strings.Count(out, "[KERNEL-INTENT]") != 1 {
		t.Fatalf("want exactly one kernel-intent record line, got:\n%s", out)
	}
	if strings.Contains(out, "not a CERTEN intent of four JSON blobs") || strings.Contains(out, "Failed to convert") {
		t.Fatalf("the kernel intent went through the four-blob conversion:\n%s", out)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// Without an archive, discovery still records the kernel intent; nothing blocks.
func TestAKernelIntentIsRecordedWithoutAnArchive(t *testing.T) {
	id := &IntentDiscovery{logger: log.New(io.Discard, "", 0), intentStatus: map[string]IntentStatus{}}
	k := kernelTx(t, strings.Repeat("cd", 32), 1, 9)
	if !id.recordKernelIntent(k, 9) || id.recordKernelIntent(k, 9) {
		t.Fatal("first record must be new, the second a duplicate")
	}
	id.SetKernelArchive(archive.NewDispatcher(archive.Noop{}, 1, time.Second, t.Logf))
	if !id.recordKernelIntent(kernelTx(t, strings.Repeat("ef", 32), 2, 9), 9) || id.KernelIntentsSeen() != 2 {
		t.Fatalf("seen %d", id.KernelIntentsSeen())
	}
	if id.recordKernelIntent(blockTx("00", "x", 9), 9) {
		t.Fatal("a CERTEN transaction was recorded as a kernel intent")
	}
}

// Every path that rebuilds a block's CERTEN intents skips a kernel intent as a transaction that is not a CERTEN intent.
func TestRebuildingABlockSkipsKernelIntents(t *testing.T) {
	k := kernelTx(t, strings.Repeat("ab", 32), 3, 10007772)
	a := blockTx(strings.Repeat("a1", 32), "in-block-a", 10007772)
	if _, err := (&IntentDiscovery{logger: log.New(io.Discard, "", 0)}).convertCertenTransactionToIntent(k); !errors.Is(err, ErrKernelIntent) {
		t.Fatalf("conversion of a kernel intent: %v", err)
	}
	got, err := IntentsInBlock(&blockClient{txs: []*accumulate.CertenTransaction{k, a}}, 10007772)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got[intentIDOf(t, a)] {
		t.Fatalf("block lists %v; want only the CERTEN intent", got)
	}
	id, processed := reprocessDiscovery(t, k, a)
	if err := id.ReprocessIntent(context.Background(), 10007772, k.Hash, "anything"); !errors.Is(err, ErrKernelIntent) {
		t.Fatalf("reprocess of a kernel intent: %v", err)
	}
	if len(*processed) != 0 {
		t.Fatal("a kernel intent was processed")
	}
}

// The legacy recogniser (isCertenIntent) took any doubleHash writeData of four items for a CERTEN intent; a three-leg
// kernel intent is one such. It is refused, with or without the CERTEN_INTENT memo; a four-blob intent still passes.
func TestLegacyRecogniserRefusesKernelFormat(t *testing.T) {
	id := &IntentDiscovery{logger: log.New(io.Discard, "", 0)}
	mk := func(items [][]byte, memo string) *accumulate.Transaction {
		data := make([]interface{}, len(items))
		for i, it := range items {
			data[i] = hex.EncodeToString(it)
		}
		return &accumulate.Transaction{Data: map[string]interface{}{
			"header": map[string]interface{}{"principal": "acc://kt.acme/kernel", "memo": memo},
			"body":   map[string]interface{}{"type": "writeData", "entry": map[string]interface{}{"type": "doubleHash", "data": data}},
		}}
	}
	for _, memo := range []string{"", "CERTEN_INTENT", kformat.Memo} {
		if id.isCertenIntent(mk(kernelItemsN(3), memo)) {
			t.Fatalf("memo %q: a three-leg kernel intent was taken for a CERTEN intent", memo)
		}
	}
	blobs := [][]byte{[]byte(`{"a":1}`), []byte(`{}`), []byte(`{}`), []byte(`{}`)}
	if !id.isCertenIntent(mk(blobs, "")) || !id.isCertenIntent(mk(blobs, "CERTEN_INTENT")) {
		t.Fatal("a four-blob CERTEN intent is no longer recognised")
	}
}
