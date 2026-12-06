// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"testing"

	"github.com/certen/independant-validator/pkg/crypto/mnjubjub"
)

// testdata/kernel-call-bodies.json is the submitter's kernel wire as this client writes it: the midnight repo's
// submitter tests (submitter/test/kernel.test.mjs) read the same file through its codec, so a change on either side
// fails a test. KERNEL_CALL_BODIES_WRITE=1 rewrites the file from this code.
func kernelCallBodies(t *testing.T) map[string]any {
	t.Helper()
	keys := testKeys(t, 4)
	rec := testRecord(keys, 3)
	addr := testAddress()
	leaf := [32]byte{0x1e}
	var sigs [Slots]*mnjubjub.Signature
	for i := 0; i < 3; i++ {
		// A fixed nonce source: the bodies are byte-stable (a signing nonce is otherwise random).
		s, err := mnjubjub.Sign(bytes.NewReader(bytes.Repeat([]byte{byte(0x40 + i)}, 512)), keys[i].sk, Message(leaf))
		if err != nil {
			t.Fatal(err)
		}
		sigs[i] = &s
	}
	leg := func(kind uint8, p *KernelPayload) KernelCall {
		return KernelCall{Address: addr, Kind: kind, DerivationVersion: 1, PayloadHash: [32]byte{0xaa}, TxHash: [32]byte{0xbb},
			NotBefore: 1_800_000_000, NotAfter: 1_800_003_600, AfterTx: [32]byte{0xcc}, Payload: p, Slot: 1, Sigs: sigs}
	}
	calls := map[string]KernelCall{
		"executeUnshielded": leg(KindExecute, &KernelPayload{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentUnshielded,
			Color: [32]byte{1}, Amount: big.NewInt(1250000), Recipient: Recipient{Contract: true, Address: [32]byte{0x77}}}}),
		"executeShielded": leg(KindExecute, &KernelPayload{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentShielded,
			Color: [32]byte{2}, Amount: big.NewInt(5), CoinKey: [32]byte{3}, EncKey: [32]byte{4}}}),
		"controlAdd": leg(KindControl, &KernelPayload{Address: addr, Kind: KindControl, Added: rec, Control: &ControlBody{Salt: [32]byte{5},
			Ops: [KernelOps]OpID{{Op: OpAdd, ID: rec.ID(testNetwork)}, {Op: OpRemove, ID: [32]byte{6}}}}}),
		"controlEpoch": leg(KindControl, &KernelPayload{Address: addr, Kind: KindControl, Added: EmptyRecord(), Control: &ControlBody{Salt: [32]byte{7}}}),
	}
	out := map[string]any{}
	for name, c := range calls {
		entry, body, err := c.Body()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		out[name] = map[string]any{"path": "/v1/kernels/" + hex32s(addr) + "/" + entry, "body": body}
	}
	return out
}

func TestKernelCallBodiesAreTheSubmittersWire(t *testing.T) {
	got, err := json.MarshalIndent(kernelCallBodies(t), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
	const path = "testdata/kernel-call-bodies.json"
	if os.Getenv("KERNEL_CALL_BODIES_WRITE") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Fatal("the kernel call bodies changed; the submitter's codec reads this file (KERNEL_CALL_BODIES_WRITE=1 to rewrite, then copy it to the midnight repo)")
	}
}

func TestAKernelCallWhosePartsDisagreeIsNotSent(t *testing.T) {
	addr := testAddress()
	p := &KernelPayload{Address: addr, Kind: KindExecute, Payment: &Payment{Tag: PaymentUnshielded, Amount: big.NewInt(1)}}
	for name, c := range map[string]KernelCall{
		"no payload":        {Address: addr, Kind: KindExecute},
		"another kind":      {Address: addr, Kind: KindControl, Payload: p},
		"another address":   {Address: [32]byte{1}, Kind: KindExecute, Payload: p},
		"slot past the set": {Address: addr, Kind: KindExecute, Payload: p, Slot: 4},
	} {
		if _, _, err := c.Body(); err == nil {
			t.Fatalf("%s: a body was made", name)
		}
	}
}
