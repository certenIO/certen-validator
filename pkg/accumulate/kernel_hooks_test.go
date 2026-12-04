package accumulate

import "testing"

func TestKernelEntryTapSeesEntriesAndCanBeRemoved(t *testing.T) {
	var got int
	SetKernelEntryTap(func(e []BlockEntry) { got += len(e) })
	tapKernelEntries([]BlockEntry{{Index: 1}, {Index: 2}})
	tapKernelEntries(nil)
	SetKernelEntryTap(nil)
	tapKernelEntries([]BlockEntry{{Index: 3}})
	if got != 2 {
		t.Fatalf("tap saw %d entries, want 2", got)
	}
}
