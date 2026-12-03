// Copyright 2026 Certen Protocol

package midnightlane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/independant-validator/pkg/consensus"
	"github.com/certen/independant-validator/pkg/execution"
	"github.com/certen/independant-validator/pkg/midnight"
)

// The Midnight lane end to end on the local Midnight network (midnight repo: npm run local:up), with the submitter
// sidecar running (node submitter/src/main.mjs) and real proofs: four validators, each its own Lane with its own store
// and its own signing endpoint, settle a member through a freshly deployed account; a second member's deadline passes
// unexecuted and is decided as a non-settlement.
//
//	MIDNIGHT_LOCAL=1 MIDNIGHT_SUBMITTER_URL=http://127.0.0.1:8095 MIDNIGHT_SUBMITTER_SECRET=... go test -run Local -v -timeout 30m

type jsonCodec struct{}

func (jsonCodec) Encode(v interface{}) (json.RawMessage, error) { return json.Marshal(v) }
func (jsonCodec) Decode(b json.RawMessage) (interface{}, error) {
	var s string
	err := json.Unmarshal(b, &s)
	return s, err
}

type fixedCerts struct{ page, book string }

func (c fixedCerts) IntentCertified([32]byte) (consensus.CertifiedIntent, bool) {
	return consensus.CertifiedIntent{Height: 1, KeyPageURL: c.page, KeyBookURL: c.book}, true
}

type attestCall struct {
	validator, tx, reason string
	success               bool
}

func TestLocalLaneSettlesAndDecidesNonSettlement(t *testing.T) {
	if os.Getenv("MIDNIGHT_LOCAL") == "" {
		t.Skip("set MIDNIGHT_LOCAL=1 with the local Midnight network and the submitter running")
	}
	ctx := context.Background()
	const chain = int64(6436099)
	obs, err := midnight.NewObserver(midnight.Endpoints{Indexer: "http://127.0.0.1:8088/api/v4/graphql", Node: "http://127.0.0.1:9944"})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := midnight.NewSubmitter(os.Getenv("MIDNIGHT_SUBMITTER_URL"), []byte(os.Getenv("MIDNIGHT_SUBMITTER_SECRET")))
	if err != nil {
		t.Fatal(err)
	}

	// Four validators.
	var nonce [6]byte
	rand.Read(nonce[:])
	tag := hex.EncodeToString(nonce[:])
	secret := []byte(strings.Repeat("lane-e2e-secret-", 3))
	keys := make([]*midnight.Key, 4)
	var parts []string
	for i := range keys {
		id := fmt.Sprintf("validator-%d", i+1)
		if keys[i], err = midnight.DeriveKey(id+"-"+tag, secret); err != nil {
			t.Fatal(err)
		}
		parts = append(parts, id+":"+midnight.PointHex(keys[i].PublicKey())+":1")
	}
	roster, err := ParseRoster(strings.Join(parts, ","))
	if err != nil {
		t.Fatal(err)
	}

	// The ADI, its governing book and its account, deployed with the roster.
	adi := "acc://lane-e2e-" + tag + ".acme"
	book, page := adi+"/book", adi+"/book/1"
	bookHash, pageIndex, err := execution.AuthorityOf(page, book)
	if err != nil || pageIndex != 1 {
		t.Fatalf("authority: %v", err)
	}
	var adiHash [32]byte
	copy(adiHash[:], crypto.Keccak256([]byte(adi)))
	t.Logf("deploying an account for %s", adi)
	dep, err := sub.Deploy(ctx, AccountInitFor(chain, adiHash, bookHash, roster))
	if err != nil {
		t.Fatal(err)
	}
	account, err := midnight.ParseHex32(dep.Address)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("account %s at block %d; funding it", dep.Address, dep.BlockHeight)
	if _, err := sub.Deposit(ctx, account, midnight.NativeToken, 5_000_000); err != nil {
		t.Fatal(err)
	}

	// Four lanes, each serving its signing endpoint.
	var mu sync.Mutex
	var attested []attestCall
	lanes := make([]*Lane, 4)
	servers := make([]*httptest.Server, 4)
	dir := t.TempDir()
	for i := range lanes {
		servers[i] = httptest.NewUnstartedServer(nil)
	}
	for i := range lanes {
		id := roster.Entries[i].ID
		var peers []string
		for j := range servers {
			if j != i {
				peers = append(peers, "http://"+servers[j].Listener.Addr().String())
			}
		}
		lanes[i], err = New(Config{
			ValidatorID: id, Key: keys[i], Roster: roster, Certs: fixedCerts{page, book}, Peers: peers,
			Networks:  map[int64]*Network{chain: {ChainID: chain, Observer: obs, Submitter: sub}},
			StorePath: filepath.Join(dir, id+".json"), Codec: jsonCodec{},
			// The proof cycle asks every peer to verify it, which records it there (peerVerifyMidnight and
			// handlePeerMidnightNonSettlement call NoteAttested): the test does the same for the other lanes.
			Attest: func(_ context.Context, att interface{}, tx string, chainID int64, success bool, reason string) {
				mu.Lock()
				attested = append(attested, attestCall{id, tx, reason, success})
				mu.Unlock()
				for _, o := range lanes {
					if o != nil && o.cfg.ValidatorID != id {
						// The snapshot the test queued is "snapshot-<intent id>".
						if e, ok := o.entryByIntent(strings.TrimPrefix(att.(string), "snapshot-"), chainID); ok {
							o.NoteAttested(chainID, e.member.OperationID)
						}
					}
				}
			},
			Logf: t.Logf, Turn: 10 * time.Minute,
		})
		if err != nil {
			t.Fatal(err)
		}
		servers[i].Config.Handler = lanes[i]
		servers[i].Start()
		defer servers[i].Close()
	}

	head, err := obs.FinalizedHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commit := time.UnixMilli(head.TimeMillis).Add(-5 * time.Second)
	recipient := [32]byte{}
	rand.Read(recipient[:])
	settle := signedIntent(t, "lane-e2e-settle-"+tag, adi, account, recipient, 1_250_000, commit.Add(30*time.Minute))
	expire := signedIntent(t, "lane-e2e-expire-"+tag, adi, account, recipient, 7, commit.Add(75*time.Second))
	members := map[string]*consensus.MidnightMember{}
	for _, ci := range []*consensus.CertenIntent{settle, expire} {
		m, err := consensus.MidnightMemberFor(ci, chain, commit)
		if err != nil {
			t.Fatal(err)
		}
		members[ci.IntentID] = m
		for _, l := range lanes {
			if err := l.Enqueue(m, "snapshot-"+ci.IntentID, 1); err != nil {
				t.Fatal(err)
			}
			if err := l.Enqueue(m, "again", 1); err != consensus.ErrMemberAlreadyQueued {
				t.Fatalf("a second enqueue: %v", err)
			}
		}
	}

	// A peer refuses to sign any leaf but its own.
	if _, err := lanes[1].signFor(ctx, &SignRequest{ChainID: chain, IntentID: settle.IntentID, Leaf: strings.Repeat("ab", 32)}); err == nil ||
		!strings.Contains(err.Error(), "this validator's leaf") {
		t.Fatalf("a peer signed a leaf that is not the member's: %v", err)
	}

	// Run the lanes until both members are decided and attested (the expiring one waits for its deadline).
	deadline := time.Now().Add(20 * time.Minute)
	decided := func(id string) map[string]string {
		out := map[string]string{}
		for _, l := range lanes {
			e, _ := l.entryByIntent(id, chain)
			l.mu.Lock()
			out[l.cfg.ValidatorID] = e.decided
			l.mu.Unlock()
		}
		return out
	}
	for time.Now().Before(deadline) {
		for _, l := range lanes {
			l.tick(ctx)
		}
		mu.Lock()
		n := len(attested)
		mu.Unlock()
		all := n >= 2
		for _, id := range []string{settle.IntentID, expire.IntentID} {
			for _, d := range decided(id) {
				all = all && d != ""
			}
		}
		if all {
			break
		}
		time.Sleep(5 * time.Second)
	}
	mu.Lock()
	t.Logf("attested: %+v", attested)
	calls := append([]attestCall(nil), attested...)
	mu.Unlock()
	if len(calls) != 2 {
		t.Fatalf("want one proof cycle per member, got %d: %+v; decided %v / %v", len(calls), calls,
			decided(settle.IntentID), decided(expire.IntentID))
	}
	var settled, failed *attestCall
	for i := range calls {
		if calls[i].success {
			settled = &calls[i]
		} else {
			failed = &calls[i]
		}
	}
	if settled == nil || failed == nil || settled.tx == "" || failed.tx != "" || !strings.Contains(failed.reason, "deadline") {
		t.Fatalf("outcomes: %+v", calls)
	}
	for _, id := range []string{settle.IntentID, expire.IntentID} {
		for v, d := range decided(id) {
			if d == "" {
				t.Fatalf("%s: %s has not decided %s", id, v, id)
			}
		}
	}

	// Every peer independently proves the settlement from its own reads; a different transfer is refused.
	o, err := obs.Observe(ctx, settled.tx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range lanes {
		s, err := l.VerifySettlement(ctx, settle, chain, o)
		if err != nil {
			t.Fatalf("%s: %v", l.cfg.ValidatorID, err)
		}
		if s.Transfer.Amount.Int64() != 1_250_000 {
			t.Fatal("amount")
		}
	}
	other := signedIntent(t, settle.IntentID, adi, account, recipient, 1_250_001, commit.Add(30*time.Minute))
	if _, err := lanes[2].VerifySettlement(ctx, other, chain, o); err == nil {
		t.Fatal("a settlement was verified for a transfer it did not make")
	}

	// The account paid exactly the settled transfer out of its deposit.
	if st, _, err := obs.ContractStateAt(ctx, account, o.Height); err != nil {
		t.Fatal(err)
	} else if cs, _, err := CheckGenuine(st); err != nil {
		t.Fatal(err)
	} else if b := UnshieldedBalance(cs, midnight.NativeToken); b.Int64() != 5_000_000-1_250_000 {
		t.Fatalf("the account holds %s after the transfer", b)
	}

	// The expired member's non-settlement: its leaf unconsumed at a finalized block past its deadline.
	f, ok, err := lanes[3].MemberFacts(chain, members[expire.IntentID].OperationID)
	if err != nil || !ok {
		t.Fatalf("facts: %v %v", ok, err)
	}
	blk, consumed, err := lanes[3].LeafAt(ctx, chain, account, f.Leaf, 0)
	if err != nil || consumed || blk.TimeSec <= f.Deadline.Unix() {
		t.Fatalf("non-settlement read: %+v consumed=%v %v", blk, consumed, err)
	}
	fs, _, _ := lanes[0].MemberFacts(chain, members[settle.IntentID].OperationID)
	if _, consumed, err := lanes[0].LeafAt(ctx, chain, account, fs.Leaf, 0); err != nil || !consumed {
		t.Fatalf("settled leaf not consumed: %v %v", consumed, err)
	}

	// A restart restores every lane's members with their outcomes.
	for _, l := range lanes {
		re, err := New(l.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := re.Enqueue(members[settle.IntentID], "x", 1); !errors.Is(err, consensus.ErrMemberAlreadyDecided) ||
			!strings.Contains(err.Error(), settled.tx) {
			t.Fatalf("%s after restart: %v", l.cfg.ValidatorID, err)
		}
	}
	t.Logf("settled by %s (attested by %s); non-settlement attested by %s: %s", settled.tx, settled.validator, failed.validator, failed.reason)
}

// AccountInitFor is a new account for an ADI with the roster as its set.
func AccountInitFor(chain int64, adiHash, book [32]byte, r *Roster) midnight.AccountInit {
	return midnight.AccountInit{ChainID: uint64(chain), ADIHash: adiHash, GoverningBook: book, Set: r.Set()}
}

// signedIntent is a signed intent with one leg moving amount of NIGHT from account to a user recipient.
func signedIntent(t *testing.T, id, adi string, account, to [32]byte, amount int64, deadline time.Time) *consensus.CertenIntent {
	t.Helper()
	const chain = 6436099
	c, err := midnight.ExecutionCommitment(chain, midnight.Recipient{Address: to}, midnight.NativeToken, big.NewInt(amount))
	if err != nil {
		t.Fatal(err)
	}
	leg := map[string]any{"legId": "leg-1", "chainId": chain, "from": hex.EncodeToString(account[:]),
		"deadline_timestamp": deadline.Unix(), "executionPayload": map[string]any{
			"target": hex.EncodeToString(to[:]), "targetKind": "user", "value": fmt.Sprint(amount), "chainId": chain,
			"executionCommitment": "0x" + hex.EncodeToString(c[:])}}
	cc, _ := json.Marshal(map[string]any{"legs": []any{leg}})
	return &consensus.CertenIntent{IntentID: id, OrganizationADI: adi, IntentData: []byte(`{"intent_id":"` + id + `"}`),
		CrossChainData: cc, GovernanceData: []byte(`{}`), ReplayData: []byte(`{"nonce":"` + id + `"}`)}
}
