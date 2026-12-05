package relay

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// rpcErr is a JSON-RPC error as go-ethereum's client returns it (rpc.Error and rpc.DataError).
type rpcErr struct {
	code int
	msg  string
	data string
}

func (e rpcErr) Error() string          { return e.msg }
func (e rpcErr) ErrorCode() int         { return e.code }
func (e rpcErr) ErrorData() interface{} { return e.data }

func kernelErr(name string) string {
	id := KernelABI.Errors[name].ID
	return "0x" + hex.EncodeToString(id[:4])
}

func TestAnUnansweredEstimateIsNotARevert(t *testing.T) {
	f := &fakeEVM{estimateErr: errors.New("429 Too Many Requests: rate limit exceeded"), limit: 30_000_000}
	r := Relay(context.Background(), f, kernel, []byte{1}, big.NewInt(150_000))
	if r.Outcome != "" || r.Err == nil || r.Sent {
		t.Fatalf("an RPC failure was recorded as %q", r.Outcome)
	}
}

func TestARevertIsRecordedWithItsDecodedReason(t *testing.T) {
	f := &fakeEVM{estimateErr: rpcErr{3, "execution reverted", kernelErr("NoCode")}, limit: 30_000_000}
	r := Relay(context.Background(), f, kernel, []byte{1}, big.NewInt(150_000))
	if r.Outcome != "estimate_reverted" || !strings.Contains(r.Err.Error(), "NoCode()") || !strings.Contains(r.Err.Error(), kernelErr("NoCode")) {
		t.Fatalf("%q %v", r.Outcome, r.Err)
	}
	if DecodeRevert("0x08c379a0"+strings.Repeat("0", 62)+"20"+strings.Repeat("0", 63)+"2"+"6869"+strings.Repeat("0", 60)) != `Error("hi")` {
		t.Fatal("revert string")
	}
	if DecodeRevert("0xdeadbeef") != "" {
		t.Fatal("unknown selector named")
	}
}

// staleChain answers estimates against an old block (OutsideWindow) and calls at a stated time like a node would:
// the call succeeds at a time inside the window with at least need gas.
type staleChain struct {
	fakeEVM
	latest uint64
	need   uint64
	nb, na uint64
	calls  int
}

func (c *staleChain) LatestTime(context.Context) (uint64, error) { return c.latest, nil }
func (c *staleChain) CallAt(_ context.Context, _ [20]byte, _ []byte, gas, at uint64) error {
	c.calls++
	if at < c.nb || at > c.na {
		return rpcErr{3, "execution reverted", kernelErr("OutsideWindow")}
	}
	if gas < c.need {
		return rpcErr{-32000, "out of gas", ""}
	}
	return nil
}

func TestAQuietChainsStaleClockDoesNotBlockTheRelay(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := &staleChain{fakeEVM: fakeEVM{estimateErr: rpcErr{3, "execution reverted", kernelErr("OutsideWindow")}, limit: 30_000_000},
		latest: 1_000_000 - 3600, need: 300_000, nb: 1_000_000 - 60, na: 1_000_000 + 3600}
	win := Window{NotBefore: c.nb, NotAfter: c.na, Now: now}
	r := RelayInWindow(context.Background(), c, kernel, []byte{1}, big.NewInt(150_000), win)
	if !r.Sent || len(c.sent) != 1 {
		t.Fatalf("%+v", r)
	}
	if c.sent[0] < 300_000*125/100 || c.sent[0] > 300_000*125/100*102/100 {
		t.Fatalf("gas %d is not the gas rule over the measured %d", c.sent[0], 300_000)
	}
	// The chain's clock is not behind (its latest block is inside the window): the revert stands.
	c2 := *c
	c2.sent, c2.latest = nil, c.nb+10
	if r := RelayInWindow(context.Background(), &c2, kernel, []byte{1}, big.NewInt(150_000), win); r.Sent || r.Outcome != "estimate_reverted" {
		t.Fatalf("%+v", r)
	}
	// The relayer's own clock is past notAfter: the revert stands.
	c3 := *c
	c3.sent = nil
	late := Window{NotBefore: c.nb, NotAfter: c.na, Now: time.Unix(int64(c.na)+1, 0)}
	if r := RelayInWindow(context.Background(), &c3, kernel, []byte{1}, big.NewInt(150_000), late); r.Sent || r.Outcome != "estimate_reverted" {
		t.Fatalf("%+v", r)
	}
	// A call that fails at the present time even at the cap is recorded as the revert, not sent.
	c4 := *c
	c4.sent, c4.need = nil, 1<<62
	if r := RelayInWindow(context.Background(), &c4, kernel, []byte{1}, big.NewInt(150_000), win); r.Sent || r.Outcome != "estimate_reverted" {
		t.Fatalf("%+v", r)
	}
}

func TestAnAlreadyUsedLegIsNotAnAttempt(t *testing.T) {
	f := &fakeEVM{estimateErr: rpcErr{3, "execution reverted", kernelErr("AlreadyUsed")}, limit: 30_000_000}
	r := Relay(context.Background(), f, kernel, []byte{1}, big.NewInt(150_000))
	if r.Sent || r.Outcome != "" || r.Err != nil || len(f.sent) != 0 {
		t.Fatalf("%+v", r)
	}
}
