// Copyright 2026 Certen Protocol

package intent

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/certen/independant-validator/pkg/accumulate"
	"github.com/certen/independant-validator/pkg/kernel/archive"
	"github.com/certen/independant-validator/pkg/kernel/kformat"
)

// Kernel-format intents (certen-contracts kernel-spec/derivation/DERIVATION_V1.md; ZKLC docs/INTEGRATION.md 4.2).
//
// The Accumulate search classifies a WriteData whose item 0 is a kernel derivation index as a kernel intent before it
// looks for a CERTEN_INTENT memo, and returns it marked (CertenTransaction.Kernel). Discovery records it here - a log
// line, a count in Status, and a hand-off of its transaction hash to the archive - and never converts it to a CERTEN
// four-blob intent: it has no operation id, no lifecycle row, no consensus round on this path. Certifying its legs is
// the kernel pipeline's work (pkg/kernel, KERNEL_V1_SET_FILE), which reads the same blocks through its own tap.
//
// Nothing here can fail or delay a block: the record is in memory, and the archive hand-off is a non-blocking offer.

// ErrKernelIntent is the conversion's answer for a kernel-format transaction: it is not a CERTEN intent. Callers that
// rebuild a block's CERTEN intents skip it exactly as they skip any transaction that does not convert.
var ErrKernelIntent = errors.New("a kernel-format intent, not a CERTEN four-blob intent")

// kernelSeenCap bounds the memory of kernel intents already recorded (a block searched again records nothing new).
const kernelSeenCap = 4096

type kernelIntentRecord struct {
	mu      sync.Mutex
	seen    map[string]struct{}
	order   []string
	count   uint64
	archive *archive.Dispatcher
}

// SetKernelArchive names the archive each kernel intent's transaction hash is handed to at discovery. nil (or a
// dispatcher over the no-op archive) hands nothing; discovery records kernel intents either way.
func (id *IntentDiscovery) SetKernelArchive(d *archive.Dispatcher) {
	id.kernel.mu.Lock()
	id.kernel.archive = d
	id.kernel.mu.Unlock()
}

// KernelIntentsSeen is how many distinct kernel-format intents discovery has recorded since start.
func (id *IntentDiscovery) KernelIntentsSeen() uint64 {
	id.kernel.mu.Lock()
	defer id.kernel.mu.Unlock()
	return id.kernel.count
}

// recordKernelIntent records one kernel-format transaction found in a DN block. It returns false when the same
// transaction was already recorded.
func (id *IntentDiscovery) recordKernelIntent(tx *accumulate.CertenTransaction, dnBlock uint64) bool {
	k := tx.Kernel
	if k == nil {
		return false
	}
	hash := strings.ToLower(strings.TrimPrefix(tx.Hash, "0x"))
	r := &id.kernel
	r.mu.Lock()
	if r.seen == nil {
		r.seen = map[string]struct{}{}
	}
	if _, dup := r.seen[hash]; dup {
		r.mu.Unlock()
		return false
	}
	r.seen[hash] = struct{}{}
	r.order = append(r.order, hash)
	if len(r.order) > kernelSeenCap {
		delete(r.seen, r.order[0])
		r.order = r.order[1:]
	}
	r.count++
	dispatcher := r.archive
	r.mu.Unlock()

	shape := fmt.Sprintf("%d legs, derivation version %d", len(k.Legs), k.Version)
	if !k.WellFormed {
		shape = fmt.Sprintf("derivation version %d, not well formed: %s", k.Version, k.Problem)
	}
	id.logger.Printf("[KERNEL-INTENT] DN block %d: kernel intent %s on %s (%s; %s block %d) - not a CERTEN four-blob intent, not converted; legs are certified by the kernel pipeline when it is configured",
		dnBlock, hash, tx.AccountURL, shape, tx.ProofPartition, tx.ProofBlockIndex)

	if dispatcher.Enabled() {
		dispatcher.Offer(archive.Handoff{
			TxHash: hash, Principal: tx.AccountURL, Partition: tx.ProofPartition, PartitionBlock: tx.ProofBlockIndex,
			DNBlock: dnBlock, Legs: len(k.Legs), WellFormed: k.WellFormed, Memo: k.Memo, Validator: id.validatorID,
			SeenAt: time.Now().UTC(),
		})
	}
	return true
}

// isKernelFormatBody reports whether a transaction body (as the v3 API renders it) is a kernel-format WriteData.
func isKernelFormatBody(txData map[string]interface{}) bool {
	_, ok := kformat.ClassifyRecord(txData)
	return ok
}
