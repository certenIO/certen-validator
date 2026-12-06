// Package v1set is the VerifierV1 validator set as a validator holds it (INTENT_WIRE.md section 3): the ordered
// public keys and powers, the verifier address per chain, the Accumulate network label, and the kernels this
// validator serves. It is read from a file the operator keeps; each key's proof of possession is checked when the
// file is loaded, so a set with a rogue key is refused before anything is signed against it.
package v1set

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"

	"github.com/certen/independant-validator/pkg/kernel/derivation"
	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
	"github.com/certen/independant-validator/pkg/midnight"
	"github.com/certen/independant-validator/pkg/supportedchains"
	"golang.org/x/crypto/sha3"
)

// MaxValidators equals VerifierV1.MAX_VALIDATORS.
const MaxValidators = 64

// DefaultCertificationMargin is INTENT_WIRE section 2's default margin (seconds).
const DefaultCertificationMargin = 120

// DefaultRelayGrace is how long a validator that is not the elected relayer waits, after the leg was certified,
// before it relays a leg that is still unused (seconds).
const DefaultRelayGrace = 600

// File is the JSON form of the set file.
type File struct {
	// Network is VerifierV1.accumulateNetwork, 32 bytes hex.
	Network string `json:"network"`
	// AccumulateNetworkName is the network name the validator's own node must report (network-status
	// network.networkName). D-10: a verifier bound to this network certifies only accounts read on it.
	AccumulateNetworkName string `json:"accumulateNetworkName"`
	// Validators in VerifierV1's order: bit i of the evidence bitmap is Validators[i].
	Validators []FileValidator `json:"validators"`
	// Chains this set has a VerifierV1 on.
	Chains []FileChain `json:"chains"`
	// Midnight networks this set serves with a kernel verifier record (MIDNIGHT-KERNEL.md 3).
	Midnight []FileMidnight `json:"midnight,omitempty"`
	// Kernels names the data accounts of kernels this validator watches (discovery does not depend on the memo). A
	// Midnight kernel is named by its full 32-byte address.
	Kernels []FileKernel `json:"kernels"`
	// CertificationMarginSeconds (default 120) and RelayGraceSeconds (default 600).
	CertificationMarginSeconds uint64 `json:"certificationMarginSeconds,omitempty"`
	RelayGraceSeconds          uint64 `json:"relayGraceSeconds,omitempty"`
}

type FileValidator struct {
	ID                string `json:"id"`
	PublicKey         string `json:"publicKey"`         // EIP-2537 G2, 256 bytes hex
	ProofOfPossession string `json:"proofOfPossession"` // EIP-2537 G1, 128 bytes hex
	Power             uint64 `json:"power"`
}

type FileChain struct {
	ChainID  string `json:"chainId"` // decimal
	Verifier string `json:"verifier"`
	// RPCEnv names the environment variable holding this chain's RPC URL for relaying and outcome reads. The URL
	// itself never sits in the set file.
	RPCEnv string `json:"rpcEnv,omitempty"`
}

// FileMidnight is one Midnight network's kernel verifier record: the validators in slot order (at most eight), their
// JubJub keys (pkg/midnight PointHex) and powers, and the threshold.
type FileMidnight struct {
	ChainID    string                  `json:"chainId"` // decimal; a Midnight network of pkg/supportedchains
	Validators []FileMidnightValidator `json:"validators"`
	Threshold  uint32                  `json:"threshold"`
}

type FileMidnightValidator struct {
	ID        string `json:"id"`
	PublicKey string `json:"publicKey"`
	Power     uint16 `json:"power"`
}

type FileKernel struct {
	ChainID   string `json:"chainId"`
	Kernel    string `json:"kernel"`
	Principal string `json:"principal"`
	Control   string `json:"control"`
}

// Validator is one checked member of the set.
type Validator struct {
	ID    string
	Key   bls.G2Affine
	Power uint64
}

// Chain is one chain with a VerifierV1 deployment.
type Chain struct {
	ChainID  *big.Int
	Verifier [20]byte
	RPCEnv   string
}

// MidnightNetwork is one Midnight network's kernel verifier record (MIDNIGHT-KERNEL.md 3.1).
type MidnightNetwork struct {
	ChainID  *big.Int
	Record   midnight.VerifierRecord
	RecordID [32]byte
	// Members are the validator ids of the record's slots ("" for an empty slot).
	Members [midnight.Slots]string
}

// Slot is the record slot of validator id, or -1.
func (m MidnightNetwork) Slot(id string) int {
	for i, v := range m.Members {
		if v != "" && v == id {
			return i
		}
	}
	return -1
}

// Kernel names one kernel and its two data accounts.
type Kernel struct {
	ChainID *big.Int
	// Kernel is the index's kernel word: the EVM address, or the last 20 bytes of a Midnight kernel's address.
	Kernel [20]byte
	// Address is a Midnight kernel's full address (zero for an EVM kernel).
	Address   [32]byte
	Principal string
	Control   string
}

// Set is a loaded, checked set.
type Set struct {
	Network               [32]byte
	AccumulateNetworkName string
	Validators            []Validator
	TotalPower            uint64
	Chains                map[string]Chain // by decimal chain id
	Midnight              map[string]MidnightNetwork
	Kernels               []Kernel
	CertificationMargin   uint64
	RelayGrace            uint64
}

// Load reads and checks a set file.
func Load(path string) (*Set, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kernel V1 set file: %w", err)
	}
	return Parse(raw)
}

// Parse checks a set file's bytes: every key decodes, is in the subgroup and carries a valid proof of possession;
// powers are not zero; there are 1 to 64 validators; every chain has a verifier and every kernel URL passes the
// kernel URL grammar.
func Parse(raw []byte) (*Set, error) {
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	var f File
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("kernel V1 set file: %w", err)
	}
	s := &Set{AccumulateNetworkName: f.AccumulateNetworkName, Chains: map[string]Chain{}, Midnight: map[string]MidnightNetwork{}}
	nb, err := hex32(f.Network)
	if err != nil || nb == ([32]byte{}) {
		return nil, fmt.Errorf("kernel V1 set: network must be 32 non-zero bytes")
	}
	s.Network = nb
	if strings.TrimSpace(f.AccumulateNetworkName) == "" {
		return nil, errors.New("kernel V1 set: accumulateNetworkName is required (D-10)")
	}
	if len(f.Validators) == 0 || len(f.Validators) > MaxValidators {
		return nil, fmt.Errorf("kernel V1 set: %d validators (1 to %d)", len(f.Validators), MaxValidators)
	}
	ids := map[string]bool{}
	for i, v := range f.Validators {
		if v.ID == "" || ids[v.ID] {
			return nil, fmt.Errorf("kernel V1 set: validator %d has an empty or repeated id", i)
		}
		ids[v.ID] = true
		if v.Power == 0 {
			return nil, fmt.Errorf("kernel V1 set: validator %s has power 0", v.ID)
		}
		kb, err := hexBytes(v.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("kernel V1 set: validator %s key: %w", v.ID, err)
		}
		key, err := DecodeG2(kb)
		if err != nil {
			return nil, fmt.Errorf("kernel V1 set: validator %s key: %w", v.ID, err)
		}
		pb, err := hexBytes(v.ProofOfPossession)
		if err != nil {
			return nil, fmt.Errorf("kernel V1 set: validator %s proof of possession: %w", v.ID, err)
		}
		pop, err := DecodeG1(pb)
		if err != nil {
			return nil, fmt.Errorf("kernel V1 set: validator %s proof of possession: %w", v.ID, err)
		}
		if !VerifyProofOfPossession(key, pop) {
			return nil, fmt.Errorf("kernel V1 set: validator %s proof of possession does not verify", v.ID)
		}
		for j := range s.Validators {
			if s.Validators[j].Key.Equal(&key) {
				return nil, fmt.Errorf("kernel V1 set: validator %s repeats the key of %s", v.ID, s.Validators[j].ID)
			}
		}
		s.Validators = append(s.Validators, Validator{ID: v.ID, Key: key, Power: v.Power})
		s.TotalPower += v.Power
	}
	if len(f.Chains) == 0 && len(f.Midnight) == 0 {
		return nil, errors.New("kernel V1 set: no chains")
	}
	for _, c := range f.Chains {
		id, ok := new(big.Int).SetString(c.ChainID, 10)
		if !ok || id.Sign() <= 0 {
			return nil, fmt.Errorf("kernel V1 set: chain id %q", c.ChainID)
		}
		va, err := hexAddr(c.Verifier)
		if err != nil {
			return nil, fmt.Errorf("kernel V1 set: chain %s verifier: %w", c.ChainID, err)
		}
		if _, dup := s.Chains[id.String()]; dup {
			return nil, fmt.Errorf("kernel V1 set: chain %s listed twice", id)
		}
		s.Chains[id.String()] = Chain{ChainID: id, Verifier: va, RPCEnv: c.RPCEnv}
	}
	for _, m := range f.Midnight {
		n, err := parseMidnight(m)
		if err != nil {
			return nil, err
		}
		if _, dup := s.Midnight[n.ChainID.String()]; dup {
			return nil, fmt.Errorf("kernel V1 set: Midnight network %s listed twice", n.ChainID)
		}
		if _, dup := s.Chains[n.ChainID.String()]; dup {
			return nil, fmt.Errorf("kernel V1 set: chain %s is listed as EVM and Midnight", n.ChainID)
		}
		s.Midnight[n.ChainID.String()] = n
	}
	for _, k := range f.Kernels {
		id, ok := new(big.Int).SetString(k.ChainID, 10)
		if !ok || id.Sign() <= 0 {
			return nil, fmt.Errorf("kernel V1 set: kernel chain id %q", k.ChainID)
		}
		var ka [20]byte
		var full [32]byte
		var err error
		if _, mn := s.Midnight[id.String()]; mn {
			if full, err = hex32(k.Kernel); err != nil || full == ([32]byte{}) {
				return nil, fmt.Errorf("kernel V1 set: Midnight kernel address must be 32 non-zero bytes")
			}
			ka = [20]byte(full[12:])
		} else if ka, err = hexAddr(k.Kernel); err != nil {
			return nil, fmt.Errorf("kernel V1 set: kernel address: %w", err)
		}
		for _, u := range []string{k.Principal, k.Control} {
			if _, err := derivation.PrincipalAccountID(u); err != nil {
				return nil, fmt.Errorf("kernel V1 set: kernel data account %q: %w", u, err)
			}
		}
		if k.Principal == k.Control {
			return nil, fmt.Errorf("kernel V1 set: kernel %x has one account for both kinds", ka)
		}
		s.Kernels = append(s.Kernels, Kernel{ChainID: id, Kernel: ka, Address: full, Principal: k.Principal, Control: k.Control})
	}
	s.CertificationMargin = f.CertificationMarginSeconds
	if s.CertificationMargin == 0 {
		s.CertificationMargin = DefaultCertificationMargin
	}
	s.RelayGrace = f.RelayGraceSeconds
	if s.RelayGrace == 0 {
		s.RelayGrace = DefaultRelayGrace
	}
	return s, nil
}

// parseMidnight checks one Midnight network: a known Midnight chain, one to eight validators with distinct non-empty
// ids, keys that parse and are distinct, non-zero powers, and a record the kernel accepts
// (midnight.VerifierRecord.Check).
func parseMidnight(m FileMidnight) (MidnightNetwork, error) {
	var n MidnightNetwork
	id, ok := new(big.Int).SetString(m.ChainID, 10)
	if !ok || !id.IsInt64() {
		return n, fmt.Errorf("kernel V1 set: Midnight chain id %q", m.ChainID)
	}
	if _, ok := supportedchains.LookupMidnight(id.Int64()); !ok {
		return n, fmt.Errorf("kernel V1 set: chain %s is not a Midnight network", id)
	}
	if len(m.Validators) == 0 || len(m.Validators) > midnight.Slots {
		return n, fmt.Errorf("kernel V1 set: Midnight %s has %d validators (1 to %d)", id, len(m.Validators), midnight.Slots)
	}
	n.ChainID = id
	n.Record = midnight.EmptyRecord()
	for i, v := range m.Validators {
		if v.ID == "" || n.Slot(v.ID) >= 0 {
			return n, fmt.Errorf("kernel V1 set: Midnight %s validator %d has an empty or repeated id", id, i)
		}
		if v.Power == 0 {
			return n, fmt.Errorf("kernel V1 set: Midnight %s validator %s has power 0", id, v.ID)
		}
		pk, err := midnight.ParsePointHex(v.PublicKey)
		if err != nil {
			return n, fmt.Errorf("kernel V1 set: Midnight %s validator %s key: %w", id, v.ID, err)
		}
		for j := 0; j < i; j++ {
			if n.Record.Keys[j].Equal(&pk) {
				return n, fmt.Errorf("kernel V1 set: Midnight %s validator %s repeats the key of %s", id, v.ID, n.Members[j])
			}
		}
		n.Members[i], n.Record.Keys[i], n.Record.Powers[i] = v.ID, pk, v.Power
	}
	n.Record.Threshold = m.Threshold
	if err := n.Record.Check(); err != nil {
		return n, fmt.Errorf("kernel V1 set: Midnight %s record: %w", id, err)
	}
	n.RecordID = n.Record.ID(id.Uint64())
	return n, nil
}

// ServesMidnight reports whether this set has a kernel verifier record on Midnight network chainID.
func (s *Set) ServesMidnight(chainID *big.Int) (MidnightNetwork, bool) {
	n, ok := s.Midnight[chainID.String()]
	return n, ok
}

// Serves reports whether this set has a verifier on chainID.
func (s *Set) Serves(chainID *big.Int) (Chain, bool) {
	c, ok := s.Chains[chainID.String()]
	return c, ok
}

// IndexOf is the position of validator id in the set, or -1.
func (s *Set) IndexOf(id string) int {
	for i := range s.Validators {
		if s.Validators[i].ID == id {
			return i
		}
	}
	return -1
}

// KernelAccounts is every data-account URL of the configured kernels (principal and control).
func (s *Set) KernelAccounts() []string {
	var out []string
	for _, k := range s.Kernels {
		out = append(out, k.Principal, k.Control)
	}
	return out
}

// Message is the VerifierV1 message for leaf on chain (via that chain's verifier).
func (s *Set) Message(chain Chain, kernel [20]byte, leaf [32]byte) [32]byte {
	return kernelsign.MessageFor(chain.ChainID, chain.Verifier, s.Network, kernel, leaf)
}

// Quorum reports whether the powers of the given signer indexes are strictly more than two thirds of the total,
// exactly VerifierV1's test (signed * 3 > total * 2). Unknown or repeated indexes count nothing.
func (s *Set) Quorum(signers []int) bool {
	var signed big.Int
	seen := map[int]bool{}
	for _, i := range signers {
		if i < 0 || i >= len(s.Validators) || seen[i] {
			continue
		}
		seen[i] = true
		signed.Add(&signed, new(big.Int).SetUint64(s.Validators[i].Power))
	}
	l := new(big.Int).Mul(&signed, big.NewInt(3))
	r := new(big.Int).Mul(new(big.Int).SetUint64(s.TotalPower), big.NewInt(2))
	return l.Cmp(r) > 0
}

// SetHash is keccak256 of the records (key, then power as a 32-byte word, in order): what an operator compares
// with the deployed verifier's setHash() (verifier-v/DESIGN_V.md section 3).
func (s *Set) SetHash() [32]byte {
	h := sha3.NewLegacyKeccak256()
	for _, v := range s.Validators {
		h.Write(kernelsign.EncodeG2(v.Key))
		w := make([]byte, 32)
		new(big.Int).SetUint64(v.Power).FillBytes(w)
		h.Write(w)
	}
	var o [32]byte
	copy(o[:], h.Sum(nil))
	return o
}

// VerifyProofOfPossession checks pop against key: e(pop, G2) == e(H_pop(EncodeG2(key)), key).
func VerifyProofOfPossession(key bls.G2Affine, pop bls.G1Affine) bool {
	if key.IsInfinity() || !key.IsInSubGroup() || pop.IsInfinity() || !pop.IsInSubGroup() {
		return false
	}
	h, err := bls.HashToG1(kernelsign.EncodeG2(key), []byte(kernelsign.DstPop))
	if err != nil {
		return false
	}
	_, _, _, g2 := bls.Generators()
	var ng2 bls.G2Affine
	ng2.Neg(&g2)
	ok, err := bls.PairingCheck([]bls.G1Affine{pop, h}, []bls.G2Affine{ng2, key})
	return err == nil && ok
}

// VerifyOne checks one validator's signature over msg.
func VerifyOne(key bls.G2Affine, msg [32]byte, sig bls.G1Affine) bool {
	return kernelsign.Verify([]bls.G2Affine{key}, msg, sig)
}

func fpFrom(b []byte) (fp.Element, error) {
	var e fp.Element
	if len(b) != 64 {
		return e, errors.New("field element is not 64 bytes")
	}
	for _, x := range b[:16] {
		if x != 0 {
			return e, errors.New("field element has non-zero padding")
		}
	}
	if err := e.SetBytesCanonical(b[16:]); err != nil {
		return e, err
	}
	return e, nil
}

// DecodeG1 reads an EIP-2537 G1 point (128 bytes) and requires it on the curve, in the subgroup and not infinity.
func DecodeG1(b []byte) (bls.G1Affine, error) {
	var p bls.G1Affine
	if len(b) != 128 {
		return p, fmt.Errorf("G1 point is %d bytes, not 128", len(b))
	}
	var err error
	if p.X, err = fpFrom(b[:64]); err != nil {
		return p, err
	}
	if p.Y, err = fpFrom(b[64:]); err != nil {
		return p, err
	}
	if p.IsInfinity() || !p.IsOnCurve() || !p.IsInSubGroup() {
		return p, errors.New("G1 point not on the curve, not in the subgroup, or infinity")
	}
	return p, nil
}

// DecodeG2 reads an EIP-2537 G2 point (256 bytes) and requires it on the curve, in the subgroup and not infinity.
func DecodeG2(b []byte) (bls.G2Affine, error) {
	var p bls.G2Affine
	if len(b) != 256 {
		return p, fmt.Errorf("G2 point is %d bytes, not 256", len(b))
	}
	parts := make([]fp.Element, 4)
	for i := range parts {
		e, err := fpFrom(b[64*i : 64*(i+1)])
		if err != nil {
			return p, err
		}
		parts[i] = e
	}
	p.X.A0, p.X.A1, p.Y.A0, p.Y.A1 = parts[0], parts[1], parts[2], parts[3]
	if p.IsInfinity() || !p.IsOnCurve() || !p.IsInSubGroup() {
		return p, errors.New("G2 point not on the curve, not in the subgroup, or infinity")
	}
	return p, nil
}

func hexBytes(s string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
}

func hex32(s string) (o [32]byte, err error) {
	b, err := hexBytes(s)
	if err != nil {
		return o, err
	}
	if len(b) != 32 {
		return o, fmt.Errorf("%d bytes, not 32", len(b))
	}
	copy(o[:], b)
	return o, nil
}

func hexAddr(s string) (o [20]byte, err error) {
	b, err := hexBytes(s)
	if err != nil {
		return o, err
	}
	if len(b) != 20 || allZero(b) {
		return o, errors.New("not a 20-byte non-zero address")
	}
	copy(o[:], b)
	return o, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
