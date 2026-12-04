// Copyright 2026 Certen Protocol

package accumulate

import (
	"context"
	"sync/atomic"
)

// Hooks for kernel intents (pkg/kernel, INTENT_WIRE.md). They read; they change nothing on the legacy CERTEN_INTENT
// path.

// KernelEntryTap receives every entry of each searched block, before the legacy CERTEN_INTENT filter. It must not
// block: discovery calls it inline.
type KernelEntryTap func(entries []BlockEntry)

var kernelEntryTap atomic.Pointer[KernelEntryTap]

// SetKernelEntryTap installs the tap (nil removes it).
func SetKernelEntryTap(tap KernelEntryTap) {
	if tap == nil {
		kernelEntryTap.Store(nil)
		return
	}
	kernelEntryTap.Store(&tap)
}

func tapKernelEntries(entries []BlockEntry) {
	if t := kernelEntryTap.Load(); t != nil && len(entries) > 0 {
		(*t)(entries)
	}
}

// QueryV3 is one v3 JSON-RPC call to the configured node (the kernel observer reads through it).
func (l *LiteClientAdapter) QueryV3(ctx context.Context, method string, params interface{}) (map[string]interface{}, error) {
	return l.queryV3API(ctx, method, params)
}
