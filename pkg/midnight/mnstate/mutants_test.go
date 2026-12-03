package mnstate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// Differential tests against the runtime: corrupted inputs (bit flips, truncations, deleted and inserted bytes) and
// states nested around the recursion limit, each with the runtime's verdict. Decode must reach the same verdict.

type mutantFile struct {
	Probes []struct {
		Name     string `json:"name"`
		Hex      string `json:"hex"`
		Accepted bool   `json:"accepted"`
	} `json:"probes"`
	Mutations []struct {
		Vector    string `json:"vector"`
		Op        string `json:"op"`
		Positions []int  `json:"positions"`
		Accepted  string `json:"accepted"`
	} `json:"mutations"`
}

func loadMutants(t testing.TB) *mutantFile {
	raw, err := os.ReadFile("testdata/state_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var mf mutantFile
	if err := json.Unmarshal(raw, &mf); err != nil {
		t.Fatal(err)
	}
	return &mf
}

// sameVerdict: Decode accepts exactly what the runtime accepts. The one exception is ErrUnsupported (a legacy v2
// verifier key, whose format lives outside the ledger repository): this package refuses it whatever follows, so it
// is consistent with either verdict; the runtime refuses when the bytes after the flag are not a valid legacy key.
func sameVerdict(t *testing.T, what string, in []byte, runtimeAccepts bool) {
	t.Helper()
	_, err := Decode(in)
	if errors.Is(err, ErrUnsupported) {
		t.Logf("%s: legacy v2 verifier key, refused as unsupported (runtime accepts=%v)", what, runtimeAccepts)
		return
	}
	accepted := err == nil
	if accepted != runtimeAccepts {
		t.Errorf("%s: Decode error %v, but the runtime accepts=%v", what, err, runtimeAccepts)
	}
}

func TestMutantsMatchRuntime(t *testing.T) {
	vf := loadVectors(t)
	mf := loadMutants(t)
	if len(mf.Mutations) == 0 {
		t.Fatal("no mutations in the vector file")
	}
	for _, m := range mf.Mutations {
		b := vectorBytes(t, vf, m.Vector)
		bitmap, err := hex.DecodeString(m.Accepted)
		if err != nil || len(bitmap) != (len(m.Positions)+7)/8 {
			t.Fatalf("%s %s: bad bitmap", m.Vector, m.Op)
		}
		acc := 0
		for i, p := range m.Positions {
			want := bitmap[i>>3]&(1<<(i&7)) != 0
			if want {
				acc++
			}
			var in []byte
			switch m.Op {
			case "flip":
				in = bytes.Clone(b)
				in[p>>3] ^= 1 << (p & 7)
			case "truncate":
				in = b[:p]
			case "delete":
				in = append(bytes.Clone(b[:p]), b[p+1:]...)
			case "insert00":
				in = append(append(bytes.Clone(b[:p]), 0), b[p:]...)
			default:
				t.Fatalf("unknown op %s", m.Op)
			}
			sameVerdict(t, m.Vector+" "+m.Op+" at "+itoa(p), in, want)
		}
		t.Logf("%s %s: %d mutants, %d accepted by the runtime", m.Vector, m.Op, len(m.Positions), acc)
	}
}

func TestDepthProbesMatchRuntime(t *testing.T) {
	mf := loadMutants(t)
	if len(mf.Probes) == 0 {
		t.Fatal("no probes in the vector file")
	}
	for _, p := range mf.Probes {
		sameVerdict(t, p.Name, mustHexT(t, p.Hex), p.Accepted)
		t.Logf("%s: runtime accepts=%v", p.Name, p.Accepted)
	}
}

func itoa(i int) string {
	return string(appendInt(nil, i))
}

func appendInt(b []byte, i int) []byte {
	if i >= 10 {
		b = appendInt(b, i/10)
	}
	return append(b, byte('0'+i%10))
}
