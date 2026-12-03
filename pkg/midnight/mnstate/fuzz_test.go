package mnstate

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// FuzzDecode: no input makes Decode or DecodeAccount panic, every error is one of the package's errors, and an
// accepted input decodes the same way twice. Seeded with every vector.
//
//	GOWORK=off go test -run '^$' -fuzz FuzzDecode -fuzztime 60s ./pkg/midnight/mnstate/
func FuzzDecode(f *testing.F) {
	raw, err := os.ReadFile("testdata/state_vectors.json")
	if err != nil {
		f.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		f.Fatal(err)
	}
	for _, v := range vf.Vectors {
		b, _ := hex.DecodeString(v.Hex)
		f.Add(b)
	}
	f.Add([]byte(Tag))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		cs, err := Decode(b)
		if err != nil {
			if !isSentinel(err) {
				t.Fatalf("error %v is not a package error", err)
			}
			return
		}
		cs2, err := Decode(b)
		if err != nil || len(cs2.Operations) != len(cs.Operations) || cs2.State.Kind != cs.State.Kind || len(cs2.Balance) != len(cs.Balance) {
			t.Fatal("not deterministic")
		}
		if _, err := AccountFromState(cs); err != nil && !isSentinel(err) {
			t.Fatalf("account error %v is not a package error", err)
		}
	})
}
