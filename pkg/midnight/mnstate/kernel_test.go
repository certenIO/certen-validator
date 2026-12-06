package mnstate

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

// testdata/kernel_states.json holds serialized states of the COMPILED kernel taken from the simulator after real calls
// (midnight repo, scripts/kernel-state-vectors.mjs), with the ledger values each holds.
type kernelStates struct {
	Kernel   string
	IDs      map[string]string
	UsedKeys map[string]string
	States   []struct {
		Label  string
		State  string
		Ledger struct {
			ChainID, PrincipalHash, ControlHash, Epoch string
			VerifierIDs                                []string
			VerifierRecords                            map[string]struct {
				Keys      []struct{ X, Y string }
				Powers    []string
				Threshold string
			}
			Used          map[string]string
			ShieldedCoins map[string]struct{ Nonce, Color, Value, MTIndex string }
		}
	}
}

func h32(t *testing.T, s string) (out [32]byte) {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hex %q", s)
	}
	copy(out[:], b)
	return
}

func loadKernelStates(t *testing.T) *kernelStates {
	t.Helper()
	raw, err := os.ReadFile("testdata/kernel_states.json")
	if err != nil {
		t.Fatal(err)
	}
	var v kernelStates
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.States) != 4 {
		t.Fatalf("%d states", len(v.States))
	}
	return &v
}

func TestKernelStatesDecodeToTheirLedgers(t *testing.T) {
	v := loadKernelStates(t)
	for _, s := range v.States {
		b, _ := hex.DecodeString(s.State)
		k, err := DecodeKernel(b)
		if err != nil {
			t.Fatalf("%s: %v", s.Label, err)
		}
		want := s.Ledger
		if k.ChainID != 6436001 || hex.EncodeToString(k.PrincipalHash[:]) != want.PrincipalHash ||
			hex.EncodeToString(k.ControlHash[:]) != want.ControlHash || hex.EncodeToString(k.Epoch[:]) != want.Epoch {
			t.Fatalf("%s: identity or epoch differ", s.Label)
		}
		for i, id := range want.VerifierIDs {
			if hex.EncodeToString(k.VerifierIDs[i][:]) != id {
				t.Fatalf("%s: verifier id %d is %x, want %s", s.Label, i, k.VerifierIDs[i], id)
			}
		}
		for id, wr := range want.VerifierRecords {
			r, ok := k.Record(h32(t, id))
			if !ok {
				t.Fatalf("%s: no record for %s", s.Label, id)
			}
			for i, key := range wr.Keys {
				if r.Keys[i].X.Text(16) != key.X || r.Keys[i].Y.Text(16) != key.Y || big.NewInt(int64(r.Powers[i])).String() != wr.Powers[i] {
					t.Fatalf("%s: record %s slot %d differs", s.Label, id, i)
				}
			}
			if big.NewInt(int64(r.Threshold)).String() != wr.Threshold {
				t.Fatalf("%s: threshold differs", s.Label)
			}
		}
		if len(k.UsedKeys()) != len(want.Used) {
			t.Fatalf("%s: %d used, want %d", s.Label, len(k.UsedKeys()), len(want.Used))
		}
		for key, leaf := range want.Used {
			got, ok := k.Used(h32(t, key))
			if !ok || hex.EncodeToString(got[:]) != leaf {
				t.Fatalf("%s: used %s", s.Label, key)
			}
		}
		for color, wc := range want.ShieldedCoins {
			c, ok := k.ShieldedCoin(h32(t, color))
			if !ok || c.Value.String() != wc.Value || hex.EncodeToString(c.Nonce[:]) != wc.Nonce {
				t.Fatalf("%s: shielded coin %s", s.Label, color)
			}
		}
	}
	// The last state: the first verifier removed, the second moved to slot 0, both controls and the execute recorded.
	last, _ := hex.DecodeString(v.States[3].State)
	k, err := DecodeKernel(last)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(k.VerifierIDs[0][:]) != v.IDs["B"] || k.VerifierIDs[1] != ([32]byte{}) {
		t.Fatal("the remaining verifier is not alone in slot 0")
	}
	if _, ok := k.Record(h32(t, v.IDs["A"])); ok {
		t.Fatal("the removed verifier's record is still held")
	}
	for name, key := range v.UsedKeys {
		if _, ok := k.Used(h32(t, key)); !ok {
			t.Fatalf("used key %s missing", name)
		}
	}
}

// A CERTEN account's state (also an 8-field ledger for version 1) is never read as a kernel.
func TestAnAccountStateIsNotAKernel(t *testing.T) {
	tried := 0
	for _, vec := range loadVectors(t).Vectors {
		if !strings.HasPrefix(vec.Name, "account") {
			continue
		}
		b, err := hex.DecodeString(vec.Hex)
		if err != nil {
			t.Fatal(err)
		}
		tried++
		if _, err := DecodeKernel(b); err == nil {
			t.Fatalf("%s decoded as a kernel", vec.Name)
		}
	}
	if tried == 0 {
		t.Fatal("no account state vectors to try")
	}
}
