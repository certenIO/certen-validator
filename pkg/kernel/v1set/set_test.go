package v1set_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/kernel/v1set"
	"github.com/certen/independant-validator/pkg/kernel/v1set/v1settest"
)

func TestParseAcceptsAGoodSet(t *testing.T) {
	s, keys := v1settest.Set([]uint64{3, 2, 1})
	if len(s.Validators) != 3 || s.TotalPower != 6 {
		t.Fatalf("got %d validators, power %d", len(s.Validators), s.TotalPower)
	}
	if s.IndexOf("validator-2") != 1 {
		t.Fatal("IndexOf")
	}
	if i, err := keys[1].MatchesSet(s, "validator-2"); err != nil || i != 1 {
		t.Fatalf("MatchesSet: %d %v", i, err)
	}
	if _, err := keys[0].MatchesSet(s, "validator-2"); err == nil {
		t.Fatal("a key matched another validator's entry")
	}
	if s.CertificationMargin != 120 || s.RelayGrace != 600 {
		t.Fatal("defaults")
	}
	if len(s.KernelAccounts()) != 2 {
		t.Fatal("kernel accounts")
	}
}

func TestParseRefusesABadProofOfPossession(t *testing.T) {
	f, _ := v1settest.File([]uint64{1, 1})
	f.Validators[0].ProofOfPossession, f.Validators[1].ProofOfPossession = f.Validators[1].ProofOfPossession, f.Validators[0].ProofOfPossession
	raw, _ := json.Marshal(f)
	if _, err := v1set.Parse(raw); err == nil || !strings.Contains(err.Error(), "proof of possession does not verify") {
		t.Fatalf("swapped proofs accepted: %v", err)
	}
}

func TestParseRefusesMalformedSets(t *testing.T) {
	cases := map[string]func(f *v1set.File){
		"zero power":      func(f *v1set.File) { f.Validators[0].Power = 0 },
		"repeated id":     func(f *v1set.File) { f.Validators[1].ID = f.Validators[0].ID },
		"repeated key":    func(f *v1set.File) { f.Validators[1] = f.Validators[0]; f.Validators[1].ID = "other" },
		"short key":       func(f *v1set.File) { f.Validators[0].PublicKey = "0x00" },
		"zero network":    func(f *v1set.File) { f.Network = "0x" + strings.Repeat("00", 32) },
		"no network name": func(f *v1set.File) { f.AccumulateNetworkName = "" },
		"no chains":       func(f *v1set.File) { f.Chains = nil },
		"bad verifier":    func(f *v1set.File) { f.Chains[0].Verifier = "0x00" },
		"bad kernel url":  func(f *v1set.File) { f.Kernels[0].Principal = "acc://Upper.acme/x" },
		"same accounts":   func(f *v1set.File) { f.Kernels[0].Control = f.Kernels[0].Principal },
	}
	for name, mut := range cases {
		f, _ := v1settest.File([]uint64{1, 1})
		mut(&f)
		raw, _ := json.Marshal(f)
		if _, err := v1set.Parse(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := v1set.Parse([]byte(`{"unknownField":1}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

func TestQuorumIsStrictlyMoreThanTwoThirdsOfPower(t *testing.T) {
	s, _ := v1settest.Set([]uint64{5, 1, 1, 1}) // total 8; need signed*3 > 16
	cases := []struct {
		signers []int
		want    bool
	}{
		{[]int{0}, false},           // 15
		{[]int{0, 1}, true},         // 18
		{[]int{1, 2, 3}, false},     // 9
		{[]int{0, 0, 0}, false},     // repeated index counts once
		{[]int{0, 9}, false},        // unknown index counts nothing
		{[]int{0, 1, 2, 3}, true},   // 24
		{[]int{-1, 1, 2, 3}, false}, // 9
	}
	for _, c := range cases {
		if got := s.Quorum(c.signers); got != c.want {
			t.Errorf("Quorum(%v) = %v, want %v", c.signers, got, c.want)
		}
	}
	eq, _ := v1settest.Set([]uint64{1, 1, 1}) // exactly two thirds is not enough
	if eq.Quorum([]int{0, 1}) {
		t.Error("exactly two thirds accepted")
	}
	if !eq.Quorum([]int{0, 1, 2}) {
		t.Error("all three refused")
	}
}

func TestG1G2DecodeRoundTrip(t *testing.T) {
	keys := v1settest.Keys(1)
	pk := keys[0].PublicKey()
	back, err := v1set.DecodeG2(kernelsign.EncodeG2(pk))
	if err != nil || !back.Equal(&pk) {
		t.Fatalf("G2 round trip: %v", err)
	}
	pop, _ := keys[0].ProofOfPossession()
	g1, err := v1set.DecodeG1(kernelsign.EncodeG1(pop))
	if err != nil || !g1.Equal(&pop) {
		t.Fatalf("G1 round trip: %v", err)
	}
	bad := kernelsign.EncodeG1(pop)
	bad[0] = 1
	if _, err := v1set.DecodeG1(bad); err == nil {
		t.Fatal("non-zero padding accepted")
	}
	if _, err := v1set.DecodeG1(make([]byte, 128)); err == nil {
		t.Fatal("infinity accepted")
	}
}

func TestKeyNeverPrints(t *testing.T) {
	k := v1settest.Keys(1)[0]
	for _, s := range []string{fmt.Sprint(k), fmt.Sprintf("%v %+v %#v %s %x", k, k, k, k, k)} {
		if strings.Count(s, "redacted") == 0 || strings.ContainsAny(strings.ReplaceAll(strings.ReplaceAll(s, "kernel-v1-key(redacted)", ""), " ", ""), "0123456789abcdef") {
			t.Fatalf("key formatted as something other than the placeholder")
		}
	}
}

func TestKeyFileModeCheck(t *testing.T) {
	if err := v1set.CheckKeyFileMode(0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []os.FileMode{0o640, 0o604, 0o644, 0o660, 0o666} {
		if err := v1set.CheckKeyFileMode(m); !errors.Is(err, v1set.ErrKeyFileMode) {
			t.Errorf("mode %#o accepted", m)
		}
	}
}

func TestGenerateAndLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kernel-v1.key")
	k, err := v1set.GenerateKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v1set.GenerateKeyFile(path); err == nil {
		t.Fatal("an existing key file was overwritten")
	}
	opt := v1set.LoadOptions{SkipModeCheck: runtime.GOOS == "windows"}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("generated with mode %#o", st.Mode().Perm())
		}
	}
	l, err := v1set.LoadKey(path, opt)
	if err != nil {
		t.Fatal(err)
	}
	a, b := k.PublicKey(), l.PublicKey()
	if !a.Equal(&b) {
		t.Fatal("loaded key differs from the generated one")
	}
	// A malformed file is refused without its content in the error.
	bad := filepath.Join(dir, "bad.key")
	secretish := strings.Repeat("ab", 31)
	if err := os.WriteFile(bad, []byte(secretish), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v1set.LoadKey(bad, opt); err == nil || strings.Contains(err.Error(), secretish) {
		t.Fatalf("malformed key file: %v", err)
	}
	if runtime.GOOS != "windows" {
		open := filepath.Join(dir, "open.key")
		raw, _ := os.ReadFile(path)
		_ = os.WriteFile(open, raw, 0o644)
		_ = os.Chmod(open, 0o644)
		if _, err := v1set.LoadKey(open, v1set.LoadOptions{SkipModeCheck: true}); !errors.Is(err, v1set.ErrKeyFileMode) {
			t.Fatalf("a 0644 key file loaded (SkipModeCheck must be ignored off Windows): %v", err)
		}
	}
}

func TestSignaturesVerifyAgainstTheSet(t *testing.T) {
	s, keys := v1settest.Set([]uint64{1, 1, 1})
	ch, ok := s.Serves(s.Chains[v1settest.ChainID].ChainID)
	if !ok {
		t.Fatal("chain not served")
	}
	var kernel [20]byte
	kb, _ := hex.DecodeString(strings.TrimPrefix(v1settest.Kernel, "0x"))
	copy(kernel[:], kb)
	msg := s.Message(ch, kernel, [32]byte{7})
	sig, err := keys[2].Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !v1set.VerifyOne(s.Validators[2].Key, msg, sig) || v1set.VerifyOne(s.Validators[1].Key, msg, sig) {
		t.Fatal("single-key verification")
	}
	h1, h2 := s.SetHash(), s.SetHash()
	if !bytes.Equal(h1[:], h2[:]) || h1 == ([32]byte{}) {
		t.Fatal("set hash")
	}
}
