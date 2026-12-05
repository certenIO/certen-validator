package proof

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/certen/independant-validator/pkg/midnight"
)

// Phase B: component 5 for shielded transfers, verified against testdata/midnight-component5-shielded.json - a version 2
// account on the local Midnight network, funded with a test shielded token, and two quorum-signed executeShielded
// transactions (pkg/midnight TestWriteShieldedComponent5VectorLocalNetwork writes it; every value is read from the chain).

func loadShieldedVector(t *testing.T) *midnightVector {
	t.Helper()
	v := loadMidnightVectorFile(t, "testdata/midnight-component5-shielded.json")
	for i, e := range v.Executes {
		if e.RecipientKind != midnight.TargetKindShielded {
			t.Fatalf("execute %d is %q", i, e.RecipientKind)
		}
	}
	return v
}

func TestMidnightShieldedExecutionProofBuildsVerifiesAndRoundTrips(t *testing.T) {
	v := loadShieldedVector(t)
	for i := range v.Executes {
		tr, state := vectorTransfer(t, v, i)
		obs := vectorObservation(t, v, i)
		if len(obs.Outputs) != 0 {
			t.Fatalf("execute %d: a shielded payment showed %d unshielded outputs", i, len(obs.Outputs))
		}
		p, err := NewMidnightExecutionProof(tr, obs, state, "validator-1", time.Unix(1_800_000_100, 0))
		if err != nil {
			t.Fatalf("execute %d must build: %v", i, err)
		}
		if p.EntryPoint != midnight.EntryPointExecuteShielded || p.Transfer.RecipientKind != midnight.TargetKindShielded ||
			p.Transfer.RecipientEncryptionKey != v.Executes[i].RecipientEncryptionKey || p.Leaf != v.Executes[i].Leaf {
			t.Fatalf("execute %d fields: %+v", i, p)
		}
		b := NewCertenProofBundle("bundle-mn-shielded")
		b.SetTransactionRef("6eb645aa", "acc://adi.acme/data", "on_demand")
		if err := b.SetMidnightExecutionProof(p); err != nil {
			t.Fatal(err)
		}
		raw, err := b.ToJSON()
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		_ = json.Compact(&compact, raw)
		for _, want := range []string{`"recipient_kind":"shielded"`, `"entry_point":"executeShielded"`, `"recipient_encryption_key":"` + v.Executes[i].RecipientEncryptionKey + `"`, `"outputs":[]`} {
			if !strings.Contains(compact.String(), want) {
				t.Fatalf("bundle JSON lacks %s", want)
			}
		}
		back, err := BundleFromJSON(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyMidnightExecutionProof(back.ProofComponents.MidnightExecutionProof); err != nil {
			t.Fatalf("execute %d after a JSON round trip: %v", i, err)
		}
	}
}

func TestMidnightShieldedExecutionProofRefusals(t *testing.T) {
	v := loadShieldedVector(t)
	tr0, state0 := vectorTransfer(t, v, 0)
	_, state1 := vectorTransfer(t, v, 1)
	good := func() *MidnightExecutionProof {
		p, err := NewMidnightExecutionProof(tr0, vectorObservation(t, v, 0), state0, "validator-1", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := VerifyMidnightExecutionProof(good()); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		mutate func(p *MidnightExecutionProof)
		want   string
	}{
		// The signed leaf binds the encryption key: a payment re-pointed to another viewer is another leaf.
		{"encryption key substituted", func(p *MidnightExecutionProof) { p.Transfer.RecipientEncryptionKey = strings.Repeat("79", 32) }, "leaf recomputed"},
		{"coin key substituted", func(p *MidnightExecutionProof) { p.Transfer.Recipient = strings.Repeat("79", 32) }, "leaf recomputed"},
		{"another token", func(p *MidnightExecutionProof) { p.Transfer.Color = strings.Repeat("5e", 32) }, "leaf recomputed"},
		{"read as an unshielded transfer", func(p *MidnightExecutionProof) {
			p.Transfer.RecipientKind, p.Transfer.RecipientEncryptionKey = midnight.TargetKindUser, ""
		}, "leaf recomputed"},
		{"no encryption key", func(p *MidnightExecutionProof) { p.Transfer.RecipientEncryptionKey = "" }, "recipient_encryption_key"},
		{"stated as the unshielded execute", func(p *MidnightExecutionProof) { p.EntryPoint = midnight.EntryPointExecute }, "entry point"},
		{"stated state is not the transaction's", func(p *MidnightExecutionProof) { p.ContractState = hex.EncodeToString(state1) }, "no executeShielded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := good()
			tc.mutate(p)
			if err := VerifyMidnightExecutionProof(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want an error containing %q, got %v", tc.want, err)
			}
		})
	}
}

// A shielded transfer cannot settle on a version 1 account, whose executes are unshielded only: its state, from the
// unshielded vector, refuses a shielded transfer before anything else is read.
func TestMidnightShieldedTransferRefusedOnAVersion1Account(t *testing.T) {
	v1 := loadMidnightVector(t)
	tr, state := vectorTransfer(t, v1, 0)
	obs := vectorObservation(t, v1, 0)
	tr.Recipient = midnight.Recipient{}
	tr.Shielded = &midnight.ShieldedRecipient{CoinKey: [32]byte{0x77}, EncryptionKey: [32]byte{0x78}}
	for i := range obs.Calls {
		obs.Calls[i].EntryPoint = midnight.EntryPointExecuteShielded
	}
	if _, err := NewMidnightExecutionProof(tr, obs, state, "v", time.Now()); err == nil || !strings.Contains(err.Error(), "version 2") {
		t.Fatalf("a shielded transfer on a version 1 account: %v", err)
	}
}
