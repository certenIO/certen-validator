// Copyright 2026 Certen Protocol

package midnightlane

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/execution"
	"github.com/certen/independant-validator/pkg/midnight"
)

// checkLane is a lane over one network whose Check answers from checks (nil: passes), with a clock the test moves.
func checkLane(t *testing.T, checks ...error) (*Lane, *time.Time, *[]string, *int) {
	t.Helper()
	r, keys := testRoster(t, 1, 1, 1, 1)
	obs, err := midnight.NewObserver(midnight.Endpoints{Indexer: "http://127.0.0.1:1/graphql", Node: "http://127.0.0.1:1"})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logs []string
	calls := 0
	const chain = 6436099
	n := &Network{ChainID: chain, Observer: obs, Check: func(context.Context) error {
		calls++
		if calls > len(checks) {
			return nil
		}
		return checks[calls-1]
	}}
	l, err := New(Config{
		ValidatorID: r.Entries[0].ID, Key: keys[0], Roster: r, Certs: fixedCerts{}, Codec: jsonCodec{},
		Networks: map[int64]*Network{chain: n}, StorePath: filepath.Join(t.TempDir(), "lane.json"),
		Attest: func(context.Context, interface{}, string, int64, bool, string) {},
		Logf: func(f string, a ...interface{}) {
			mu.Lock()
			logs = append(logs, fmt.Sprintf(f, a...))
			mu.Unlock()
		},
		Poll: 5 * time.Second, CheckBackoff: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	l.now = func() time.Time { return now }
	return l, &now, &logs, &calls
}

// A validator starts while its submitter is still syncing its wallet (Preview, 2026-12-05: every validator crash-looped
// on "submitter ... connection refused" for the twelve minutes the submitter took after a rebuild). Its Midnight
// network stays closed until the endpoints are checked, retried with a growing wait, and then opens.
func TestALaneOpensANetworkOnlyOnceItsCheckPasses(t *testing.T) {
	refused := errors.New("submitter http://midnight-submitter:8095: connection refused")
	l, now, logs, calls := checkLane(t, refused, refused, refused, refused)
	ctx := context.Background()
	const chain = 6436099

	if ready, _ := l.Ready(chain); ready {
		t.Fatal("ready before any check")
	}
	if _, err := l.network(chain); !errors.Is(err, ErrNetworkNotReady) {
		t.Fatalf("network before a check: %v", err)
	}
	// Admission is consensus: it never depends on this validator's endpoints.
	if err := l.CheckMember(&consensus.MidnightMember{ChainID: chain}); err != nil {
		t.Fatalf("admission refused while the network is not checked: %v", err)
	}

	waits := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 20 * time.Second}
	for i, w := range waits {
		l.checkNetworks(ctx)
		if *calls != i+1 {
			t.Fatalf("check %d: %d calls", i+1, *calls)
		}
		_, err := l.network(chain)
		if !errors.Is(err, ErrNetworkNotReady) || !strings.Contains(err.Error(), "connection refused") {
			t.Fatalf("check %d: network error %v", i+1, err)
		}
		if last := (*logs)[len(*logs)-1]; !strings.Contains(last, "not reachable yet") || !strings.Contains(last, w.String()) {
			t.Fatalf("check %d: log %q, want a wait of %s", i+1, last, w)
		}
		*now = now.Add(w - time.Second)
		l.checkNetworks(ctx) // not due yet
		if *calls != i+1 {
			t.Fatalf("checked again before its wait of %s", w)
		}
		*now = now.Add(time.Second)
	}
	l.checkNetworks(ctx)
	if ready, cerr := l.Ready(chain); !ready || cerr != nil {
		t.Fatalf("after a passing check: ready %v, %v", ready, cerr)
	}
	if n, err := l.network(chain); err != nil || n == nil {
		t.Fatalf("network after the check: %v", err)
	}
	if !strings.Contains((*logs)[len(*logs)-1], "checked: reads and submissions open") {
		t.Fatalf("log %q", (*logs)[len(*logs)-1])
	}
	l.checkNetworks(ctx)
	if *calls != 5 {
		t.Fatalf("an open network was checked again (%d calls)", *calls)
	}
}

func TestAMisconfiguredNetworkIsReportedAsSuchAndStaysClosed(t *testing.T) {
	wrong := fmt.Errorf("%w: submitter http://x:8095 serves chain 6436002", ErrMisconfigured)
	l, _, logs, _ := checkLane(t, wrong)
	l.checkNetworks(context.Background())
	if ready, cerr := l.Ready(6436099); ready || !errors.Is(cerr, ErrMisconfigured) {
		t.Fatalf("ready %v, %v", ready, cerr)
	}
	if last := (*logs)[len(*logs)-1]; !strings.Contains(last, "is misconfigured") || !strings.Contains(last, "serves chain 6436002") {
		t.Fatalf("log %q", last)
	}
}

// A network with nothing to check is open from the start.
func TestANetworkWithoutACheckIsOpen(t *testing.T) {
	r, keys := testRoster(t, 1, 1, 1, 1)
	obs, _ := midnight.NewObserver(midnight.Endpoints{Indexer: "http://127.0.0.1:1/graphql", Node: "http://127.0.0.1:1"})
	l, err := New(Config{
		ValidatorID: r.Entries[0].ID, Key: keys[0], Roster: r, Certs: fixedCerts{}, Codec: jsonCodec{},
		Networks:  map[int64]*Network{1: {ChainID: 1, Observer: obs}},
		StorePath: filepath.Join(t.TempDir(), "lane.json"),
		Attest:    func(context.Context, interface{}, string, int64, bool, string) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ready, _ := l.Ready(1); !ready {
		t.Fatal("not open")
	}
}

// The settlement gate records a member as not settled only on a verdict. A network not checked yet is a chain read
// that did not happen: the gate must see it as one (execution.IsChainReadError), or a member that settled would be
// recorded as failed.
func TestASettlementCheckOnAClosedNetworkIsAChainReadNotAVerdict(t *testing.T) {
	l, _, _, _ := checkLane(t, errors.New("indexer down"))
	_, err := l.network(6436099)
	if err == nil {
		t.Fatal("closed network read")
	}
	if wrapped := execution.ChainReadError(err); !execution.IsChainReadError(wrapped) || !errors.Is(wrapped, ErrNetworkNotReady) {
		t.Fatalf("not a chain read: %v", wrapped)
	}
}
