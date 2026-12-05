// Copyright 2026 Certen Protocol

package consensus

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"

	"github.com/certen/independant-validator/pkg/midnight"
)

const mnLocal = int64(6436099)

// midnightIntent is a signed-intent shaped CertenIntent with one Midnight leg; edit mutates the leg before encoding.
func midnightIntent(t *testing.T, edit func(leg map[string]any, ep map[string]any)) *CertenIntent {
	t.Helper()
	to := midnight.Recipient{Address: [32]byte{0x11}}
	for i := range to.Address {
		to.Address[i] = 0x11
	}
	c, err := midnight.ExecutionCommitment(uint64(mnLocal), to, midnight.NativeToken, big.NewInt(1250000))
	if err != nil {
		t.Fatal(err)
	}
	ep := map[string]any{"target": strings.Repeat("11", 32), "targetKind": "user", "token": "", "value": "1250000",
		"chainId": mnLocal, "callData": "", "dataHash": "", "executionCommitment": "0x" + hex.EncodeToString(c[:])}
	leg := map[string]any{"legId": "leg-1", "chainId": mnLocal, "from": strings.Repeat("9a", 32),
		"deadline_timestamp": int64(1796290000), "executionPayload": ep}
	if edit != nil {
		edit(leg, ep)
	}
	cc, _ := json.Marshal(map[string]any{"legs": []any{leg}})
	return &CertenIntent{IntentID: "intent-mn-1", OrganizationADI: "acc://example.acme",
		IntentData: []byte(`{"intent_id":"intent-mn-1"}`), CrossChainData: cc, GovernanceData: []byte(`{}`),
		ReplayData: []byte(`{"nonce":"1"}`)}
}

var mnCommit = time.Unix(1796288000, 0)

func TestMidnightMemberReadsTheSignedLeg(t *testing.T) {
	m, err := MidnightMemberFor(midnightIntent(t, nil), mnLocal, mnCommit)
	if err != nil {
		t.Fatal(err)
	}
	if m.Amount.Int64() != 1250000 || m.Recipient.Contract || m.Recipient.Address[0] != 0x11 || m.Account[0] != 0x9a ||
		m.NotBefore != 1796288000 || m.NotAfter != 1796290000 || m.Token != midnight.NativeToken {
		t.Fatalf("member: %+v", m)
	}
	op, _ := midnightIntent(t, nil).OperationID()
	if "0x"+hex.EncodeToString(m.OperationID[:]) != op {
		t.Fatal("operation id")
	}
	tr := m.Transfer([32]byte{1}, 1)
	if _, err := tr.Leaf(); err != nil {
		t.Fatal(err)
	}
}

func TestMidnightMemberRefusesWhatTheAccountCannotExecute(t *testing.T) {
	cases := map[string]func(leg, ep map[string]any){
		"commitment to another amount": func(_, ep map[string]any) { ep["value"] = "1250001" },
		"commitment to another kind":   func(_, ep map[string]any) { ep["targetKind"] = "contract" },
		"unknown kind":                 func(_, ep map[string]any) { ep["targetKind"] = "wallet" },
		"contract recipient": func(_, ep map[string]any) {
			c, _ := midnight.ExecutionCommitment(uint64(mnLocal), midnight.Recipient{Contract: true, Address: [32]byte{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11}}, midnight.NativeToken, big.NewInt(1250000))
			ep["targetKind"], ep["executionCommitment"] = "contract", "0x"+hex.EncodeToString(c[:])
		},
		"calldata": func(_, ep map[string]any) { ep["callData"] = "0x00" },
		"events": func(_, ep map[string]any) {
			ep["expectedEvents"] = []any{map[string]any{"contract": "0x", "topic0": "0x"}}
		},
		"short account":            func(leg, _ map[string]any) { leg["from"] = "0x1234" },
		"short recipient":          func(_, ep map[string]any) { ep["target"] = "0x1234" },
		"no deadline":              func(leg, _ map[string]any) { delete(leg, "deadline_timestamp") },
		"deadline before commit":   func(leg, _ map[string]any) { leg["deadline_timestamp"] = int64(1796287999) },
		"zero amount":              func(_, ep map[string]any) { ep["value"] = "0" },
		"payload on another chain": func(_, ep map[string]any) { ep["chainId"] = int64(6436002) },
	}
	for name, edit := range cases {
		if _, err := MidnightMemberFor(midnightIntent(t, edit), mnLocal, mnCommit); !errors.Is(err, ErrMidnightMember) {
			t.Errorf("%s: %v", name, err)
		}
	}
	two := midnightIntent(t, nil)
	var env map[string][]any
	_ = json.Unmarshal(two.CrossChainData, &env)
	env["legs"] = append(env["legs"], env["legs"][0])
	two.CrossChainData, _ = json.Marshal(env)
	if _, err := MidnightMemberFor(two, mnLocal, mnCommit); err == nil || !strings.Contains(err.Error(), "more than one leg") {
		t.Errorf("two legs: %v", err)
	}
	if _, err := MidnightMemberFor(midnightIntent(t, nil), 84532, mnCommit); err == nil {
		t.Error("an EVM chain was read as Midnight")
	}
}

func TestMidnightPlanRefusesMixedIntentsAndRoutesToTheLane(t *testing.T) {
	t.Setenv("CERTEN_MIDNIGHT_CHAINS", "6436099")
	ci := midnightIntent(t, nil)
	ci.BlockTime = mnCommit
	bv := &BFTValidator{logger: quietLogger()}
	if _, err := bv.planMidnight(ci, []int64{84532, mnLocal}); err == nil || !strings.Contains(err.Error(), "every leg") {
		t.Fatalf("mixed: %v", err)
	}
	if _, err := bv.planMidnight(ci, []int64{mnLocal}); err == nil || !errors.Is(err, ErrBatchUnavailable) {
		t.Fatalf("no lane must be retryable: %v", err)
	}
	lane := &fakeMidnightLane{}
	bv.SetMidnightLane(lane)
	plan, err := bv.planMidnight(ci, []int64{mnLocal})
	if err != nil || plan.midnight == nil || plan.midnight.ChainID != mnLocal {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if err := CheckIntentTargetChains(ci); err != nil {
		t.Fatalf("an enabled Midnight leg was refused: %v", err)
	}
	t.Setenv("CERTEN_MIDNIGHT_CHAINS", "")
	if err := CheckIntentTargetChains(ci); !errors.Is(err, ErrUnsupportedTargetChain) {
		t.Fatalf("a Midnight leg on a network not enabled was admitted: %v", err)
	}
}

type fakeMidnightLane struct{ queued []*MidnightMember }

func (f *fakeMidnightLane) CheckMember(*MidnightMember) error { return nil }
func (f *fakeMidnightLane) Enqueue(m *MidnightMember, _ interface{}, _ uint64) error {
	f.queued = append(f.queued, m)
	return nil
}
func (f *fakeMidnightLane) Remove(string, int64) {}

// TestMidnightMemberAdmitsWhatTheBridgeWrites reads testdata/bridge-midnight-intents.json, the four blobs the api-bridge
// wrote for two Midnight intents (its test/midnight.test.ts, CERTEN_WRITE_MIDNIGHT_FIXTURE), and admits each as exactly the
// transfer the user asked for: the bridge's leg and this validator's admission agree byte for byte.
func TestMidnightMemberAdmitsWhatTheBridgeWrites(t *testing.T) {
	t.Setenv("CERTEN_MIDNIGHT_CHAINS", "6436099")
	raw, err := os.ReadFile("testdata/bridge-midnight-intents.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		ADI     string `json:"adi"`
		Account string `json:"account"`
		Intents []struct {
			Name       string `json:"name"`
			TargetKind string `json:"targetKind"`
			Recipient  string `json:"recipient"`
			// RecipientEncryptionKey is a shielded recipient's (Phase B).
			RecipientEncryptionKey string            `json:"recipientEncryptionKey"`
			Token                  string            `json:"token"`
			Amount                 string            `json:"amount"`
			Blobs                  []json.RawMessage `json:"blobs"`
		} `json:"intents"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if len(fx.Intents) != 3 {
		t.Fatalf("%d intents", len(fx.Intents))
	}
	shielded := 0
	for _, in := range fx.Intents {
		if len(in.Blobs) != 4 {
			t.Fatalf("%s: %d blobs", in.Name, len(in.Blobs))
		}
		var cc struct {
			Legs []struct {
				Deadline int64 `json:"deadline_timestamp"`
			} `json:"legs"`
		}
		if err := json.Unmarshal(in.Blobs[1], &cc); err != nil || len(cc.Legs) != 1 {
			t.Fatalf("%s: cross-chain blob: %v", in.Name, err)
		}
		ci := &CertenIntent{IntentID: in.Name, OrganizationADI: fx.ADI, IntentData: in.Blobs[0], CrossChainData: in.Blobs[1],
			GovernanceData: in.Blobs[2], ReplayData: in.Blobs[3], BlockTime: time.Unix(cc.Legs[0].Deadline-600, 0)}
		if err := CheckIntentTargetChains(ci); err != nil {
			t.Fatalf("%s: admission refused the bridge's intent: %v", in.Name, err)
		}
		m, err := MidnightMemberFor(ci, 6436099, ci.BlockTime)
		if err != nil {
			t.Fatalf("%s: %v", in.Name, err)
		}
		wantToken := midnight.NativeToken
		if in.Token != "" {
			if wantToken, err = midnight.ParseHex32(in.Token); err != nil {
				t.Fatal(err)
			}
		}
		adiHash := crypto.Keccak256Hash([]byte(strings.ToLower(fx.ADI)))
		if in.TargetKind == midnight.TargetKindShielded {
			shielded++
			if m.Shielded == nil || hex.EncodeToString(m.Shielded.CoinKey[:]) != in.Recipient ||
				hex.EncodeToString(m.Shielded.EncryptionKey[:]) != in.RecipientEncryptionKey || m.Recipient != (midnight.Recipient{}) {
				t.Fatalf("%s: admitted as %s", in.Name, m)
			}
		} else if m.Shielded != nil || m.Recipient.Contract || hex.EncodeToString(m.Recipient.Address[:]) != in.Recipient {
			t.Fatalf("%s: admitted as %s", in.Name, m)
		}
		if hex.EncodeToString(m.Account[:]) != fx.Account || m.Token != wantToken || m.Amount.String() != in.Amount || m.ADIHash != [32]byte(adiHash) ||
			m.NotAfter != uint64(cc.Legs[0].Deadline) {
			t.Fatalf("%s: admitted as %s", in.Name, m)
		}
		op, _ := ci.OperationID()
		if "0x"+hex.EncodeToString(m.OperationID[:]) != op {
			t.Fatalf("%s: operation id", in.Name)
		}
	}
	if shielded != 1 {
		t.Fatalf("%d shielded intents, want 1", shielded)
	}
}
