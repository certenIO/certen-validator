package relay

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
)

type call struct {
	Target      common.Address
	Value       *big.Int
	Data        []byte
	MinGas      *big.Int
	CheckReturn bool
}

type op struct {
	Kind     uint8
	Addr     common.Address
	CodeHash [32]byte
}

var (
	txHash   = [32]byte{0xab}
	kernel   = [20]byte{0xb2}
	verifier = [20]byte{0xa1}
)

func executePayload(t *testing.T, calls []call) []byte {
	t.Helper()
	p, err := abi.Arguments{KernelABI.Methods["execute"].Inputs[1]}.Pack(calls)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func execLeg(payload []byte) derivation.Leg {
	return derivation.Leg{ChainID: big.NewInt(11155111), Kernel: kernel, Kind: derivation.KindExecute,
		PayloadHash: derivation.Keccak(payload), Epoch: [32]byte{1}, NotBefore: 10, NotAfter: 20, AfterTx: [32]byte{2}}
}

func TestExecuteCalldataCarriesThePayloadTheLeafCommitsTo(t *testing.T) {
	calls := []call{
		{Target: common.Address{1}, Value: big.NewInt(0), Data: []byte{0xde, 0xad}, MinGas: big.NewInt(50_000), CheckReturn: true},
		{Target: common.Address{2}, Value: big.NewInt(7), Data: nil, MinGas: big.NewInt(63), CheckReturn: false},
	}
	payload := executePayload(t, calls)
	l := execLeg(payload)
	evidence := bytes.Repeat([]byte{5}, 160)
	data, floor, err := Calldata(l, txHash, payload, verifier, evidence)
	if err != nil {
		t.Fatal(err)
	}
	m := KernelABI.Methods["execute"]
	if !bytes.Equal(data[:4], m.ID) {
		t.Fatal("selector")
	}
	args, err := m.Inputs.Unpack(data[4:])
	if err != nil {
		t.Fatal(err)
	}
	// What the kernel hashes (keccak256(abi.encode(calls))) is the leg's payloadHash.
	re, _ := abi.Arguments{m.Inputs[1]}.Pack(args[1])
	if derivation.Keccak(re) != l.PayloadHash {
		t.Fatal("re-encoded calls do not hash to payloadHash")
	}
	f := args[0].(struct {
		DerivationVersion uint32   `json:"derivationVersion"`
		TxHash            [32]byte `json:"txHash"`
		Epoch             [32]byte `json:"epoch"`
		NotBefore         uint64   `json:"notBefore"`
		NotAfter          uint64   `json:"notAfter"`
		AfterTx           [32]byte `json:"afterTx"`
	})
	if f.DerivationVersion != 1 || f.TxHash != txHash || f.Epoch != l.Epoch || f.NotAfter != 20 || f.AfterTx != l.AfterTx {
		t.Fatalf("fields %+v", f)
	}
	if args[2].(common.Address) != common.Address(verifier) || !bytes.Equal(args[3].([]byte), evidence) {
		t.Fatal("verifier or evidence")
	}
	// floor = 120,000 + (ceil(50,000*64/63) + 10,000) + (ceil(63*64/63) + 10,000)
	want := int64(120_000 + 50_794 + 10_000 + 64 + 10_000)
	if floor.Int64() != want {
		t.Fatalf("floor %s, want %d", floor, want)
	}
}

func TestControlCalldataAndFloor(t *testing.T) {
	m := KernelABI.Methods["control"]
	payload, err := abi.Arguments{m.Inputs[1], m.Inputs[2]}.Pack([]op{{Kind: 1, Addr: common.Address{9}, CodeHash: [32]byte{8}}}, [32]byte{7})
	if err != nil {
		t.Fatal(err)
	}
	l := execLeg(payload)
	l.Kind = derivation.KindControl
	data, floor, err := Calldata(l, txHash, payload, verifier, make([]byte, 160))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data[:4], m.ID) || floor.Int64() != ControlFloor {
		t.Fatalf("selector or floor %s", floor)
	}
	args, _ := m.Inputs.Unpack(data[4:])
	if args[2].([32]byte) != ([32]byte{7}) {
		t.Fatal("salt")
	}
}

func TestCalldataRefusesAPayloadThatCannotMatch(t *testing.T) {
	payload := executePayload(t, []call{{Target: common.Address{1}, Value: big.NewInt(0), MinGas: big.NewInt(1)}})
	if _, _, err := Calldata(execLeg([]byte("other")), txHash, payload, verifier, nil); err == nil {
		t.Fatal("payload hash mismatch accepted")
	}
	padded := append(append([]byte(nil), payload...), make([]byte, 32)...)
	if _, _, err := Calldata(execLeg(padded), txHash, padded, verifier, nil); !errors.Is(err, ErrPayloadNotCanonical) {
		t.Fatalf("non-canonical payload: %v", err)
	}
}

func TestGasRule(t *testing.T) {
	floor := big.NewInt(200_000)
	cases := []struct {
		name          string
		estimate, cap uint64
		want          uint64
	}{
		{"estimate dominates", 1_000_000, 30_000_000, 1_250_000},
		{"estimate rounds up", 100_001, 30_000_000, 200_000},
		{"floor dominates", 100_000, 30_000_000, 200_000},
		{"cap", 40_000_000, 30_000_000, 29_700_000},
		{"floor above cap is capped", 1, 150_000, 148_500},
	}
	for _, c := range cases {
		if got := GasLimit(c.estimate, floor, c.cap); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if GasLimit(200_001, floor, 30_000_000) != 250_002 {
		t.Error("ceil(200,001 * 1.25) = 250,002")
	}
}

type fakeEVM struct {
	estimate    uint64
	estimateErr error
	limit       uint64
	sent        []uint64
}

func (f *fakeEVM) EstimateGas(context.Context, [20]byte, []byte) (uint64, error) {
	return f.estimate, f.estimateErr
}
func (f *fakeEVM) BlockGasLimit(context.Context) (uint64, error) { return f.limit, nil }
func (f *fakeEVM) Send(_ context.Context, _ [20]byte, _ []byte, gas uint64) ([32]byte, error) {
	f.sent = append(f.sent, gas)
	return [32]byte{0xee}, nil
}

func TestRelayNeverSendsWhenTheEstimateReverts(t *testing.T) {
	f := &fakeEVM{estimateErr: errors.New("execution reverted: WrongEpoch"), limit: 30_000_000}
	r := Relay(context.Background(), f, kernel, []byte{1}, big.NewInt(150_000))
	if r.Sent || len(f.sent) != 0 || r.Outcome != "estimate_reverted" || r.Err == nil {
		t.Fatalf("%+v sent=%v", r, f.sent)
	}
	f = &fakeEVM{estimate: 1_000_000, limit: 30_000_000}
	r = Relay(context.Background(), f, kernel, []byte{1}, big.NewInt(150_000))
	if !r.Sent || r.GasLimit != 1_250_000 || len(f.sent) != 1 || f.sent[0] != 1_250_000 || r.Outcome != "sent" {
		t.Fatalf("%+v sent=%v", r, f.sent)
	}
}

func TestElectionAndGrace(t *testing.T) {
	roster := []string{"validator-1", "validator-2", "validator-3", "validator-4"}
	chain := big.NewInt(11155111)
	leader := Elected(roster, chain, txHash)
	if leader == "" {
		t.Fatal("no leader")
	}
	other := roster[0]
	if other == leader {
		other = roster[1]
	}
	now := time.Unix(1_000_000, 0)
	if !ShouldRelay(roster, leader, chain, txHash, now, now, 10*time.Minute) {
		t.Fatal("the elected validator must relay at once")
	}
	if ShouldRelay(roster, other, chain, txHash, now.Add(-9*time.Minute), now, 10*time.Minute) {
		t.Fatal("another validator relayed inside the grace period")
	}
	if !ShouldRelay(roster, other, chain, txHash, now.Add(-10*time.Minute), now, 10*time.Minute) {
		t.Fatal("another validator did not relay after the grace period")
	}
	if !ShouldRelay(nil, "solo", chain, txHash, now, now, time.Hour) {
		t.Fatal("one-node set")
	}
}

func TestSettledFromLogs(t *testing.T) {
	ev := KernelABI.Events["Executed"]
	leaf := [32]byte{0x33}
	good := types.Log{Address: common.Address(kernel), Topics: []common.Hash{ev.ID, txHash, {}}, Data: leaf[:], BlockNumber: 7, TxHash: common.Hash{1}}
	other := good
	other.Address = common.Address{0xff}
	wrongTx := good
	wrongTx.Topics = []common.Hash{ev.ID, {0x01}, {}}
	control := good
	control.Topics = []common.Hash{KernelABI.Events["ControlApplied"].ID, txHash, {}}
	out, err := SettledFromLogs(kernel, derivation.KindExecute, txHash, []types.Log{good, other, wrongTx, control})
	if err != nil || len(out) != 1 || out[0].Leaf != leaf || out[0].Block != 7 {
		t.Fatalf("%+v %v", out, err)
	}
}
