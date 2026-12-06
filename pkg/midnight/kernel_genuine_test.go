// Copyright 2026 Certen Protocol

package midnight

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/certen/independant-validator/pkg/midnight/mnstate"
)

// kernelOperation is the operation as a deployed kernel holds it: the raw verifier key under the tagged file the
// compiler wrote (testdata/kernel-keys/<op>.verifier is "midnight:verifier-key[v7]:" ‖ scale(len) ‖ key).
func kernelOperation(t *testing.T, name string) mnstate.Operation {
	t.Helper()
	file, err := os.ReadFile("testdata/kernel-keys/" + name + ".verifier")
	if err != nil {
		t.Fatal(err)
	}
	for prefix := len(mnstate.VerifierKeyTag) + 1; prefix <= len(mnstate.VerifierKeyTag)+4; prefix++ {
		op := mnstate.Operation{Name: name, VerifierKey: file[prefix:]}
		if bytes.Equal(op.TaggedVerifierKey(), file) {
			return op
		}
	}
	t.Fatalf("%s.verifier is not a tagged verifier key", name)
	return mnstate.Operation{}
}

// genuineKernelState is the third simulator state of testdata (a kernel with two verifiers) given the release's
// operations and an empty committee, as a deployment leaves it.
func genuineKernelState(t *testing.T) *mnstate.ContractState {
	t.Helper()
	raw, err := os.ReadFile("mnstate/testdata/kernel_states.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct{ States []struct{ State string } }
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	b, _ := hex.DecodeString(v.States[2].State)
	cs, err := mnstate.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	cs.Operations = nil
	for _, name := range []string{"control", "deposit", "depositShielded", "execute"} {
		cs.Operations = append(cs.Operations, kernelOperation(t, name))
	}
	cs.Maintenance = mnstate.MaintenanceAuthority{Threshold: 1}
	return cs
}

func TestTheKernelReleaseIsGenuine(t *testing.T) {
	cs := genuineKernelState(t)
	k, err := CheckGenuineKernel(cs, 6436001)
	if err != nil {
		t.Fatal(err)
	}
	if k.VerifierIDs[1] == ([32]byte{}) {
		t.Fatal("the kernel's second verifier was not read")
	}
}

func TestAKernelThatIsUpgradableForeignOrElsewhereIsRefused(t *testing.T) {
	refuse := func(name string, mutate func(*mnstate.ContractState), network uint64) {
		t.Helper()
		cs := genuineKernelState(t)
		mutate(cs)
		if _, err := CheckGenuineKernel(cs, network); !errors.Is(err, ErrNotGenuine) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	refuse("a maintenance committee", func(cs *mnstate.ContractState) {
		cs.Maintenance.Committee = []mnstate.MaintenanceKey{{Key: []byte{1}}}
	}, 6436001)
	refuse("another network", func(*mnstate.ContractState) {}, 6436002)
	refuse("a missing operation", func(cs *mnstate.ContractState) { cs.Operations = cs.Operations[:3] }, 6436001)
	refuse("an extra operation", func(cs *mnstate.ContractState) {
		cs.Operations = append(cs.Operations, mnstate.Operation{Name: "rotate", VerifierKey: cs.Operations[0].VerifierKey})
	}, 6436001)
	refuse("another verifier key", func(cs *mnstate.ContractState) {
		k := append([]byte(nil), cs.Operations[3].VerifierKey...)
		k[len(k)-1] ^= 1
		cs.Operations[3].VerifierKey = k
	}, 6436001)
	refuse("an operation under another name", func(cs *mnstate.ContractState) { cs.Operations[0].Name = "rotate" }, 6436001)
	refuse("an account ledger", func(cs *mnstate.ContractState) { cs.State = &mnstate.StateValue{Kind: mnstate.KindArray} }, 6436001)
}
