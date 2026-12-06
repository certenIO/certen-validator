package mnstate

import (
	"bytes"
	"sort"

	tw "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

// The public ledger of the CERTEN kernel on Midnight (midnight/contracts/certen_kernel.compact,
// docs/design/MIDNIGHT-KERNEL.md 1.2). The compiled contract's ledger() reads the top-level StateValue as an array:
//
//	0 chainId         Uint<64>                        cell [b8]
//	1 principalHash   Bytes<32>                       cell [b32]
//	2 controlHash     Bytes<32>                       cell [b32]
//	3 epoch           Bytes<32>                       cell [b32]
//	4 verifierIds     Vector<4, Bytes<32>>            cell [b32 x 4]
//	5 verifierRecords Map<Bytes<32>, VerifierRecord>  map: key [b32] -> cell [f x 16 (x0, y0, ... x7, y7), b2 x 8, b4]
//	6 used            Map<Bytes<32>, Bytes<32>>       map: key [b32] -> cell [b32]
//	7 shieldedCoins   Map<Bytes<32>, QualifiedShieldedCoinInfo>   as the account's field 8

// KernelVerifiers is the number of verifier slots of a kernel.
const KernelVerifiers = 4

// KernelRecord is a kernel verifier: up to eight JubJub keys (identity for an empty slot), their powers, a threshold.
type KernelRecord struct {
	Keys      [AccountSlots]tw.PointAffine
	Powers    [AccountSlots]uint16
	Threshold uint32
}

// Kernel is the decoded public ledger of a CERTEN kernel.
type Kernel struct {
	ChainID       uint64
	PrincipalHash [32]byte
	ControlHash   [32]byte
	Epoch         [32]byte
	// VerifierIDs are the held records' ids in slot order; an empty slot is zero, and the held ones come first.
	VerifierIDs [KernelVerifiers][32]byte

	records  map[[32]byte]KernelRecord
	used     map[[32]byte][32]byte
	usedKeys [][32]byte
	coins    *Account // the shielded coins, read with the account's reader
}

// Record is the record of a held verifier id.
func (k *Kernel) Record(id [32]byte) (KernelRecord, bool) {
	r, ok := k.records[id]
	return r, ok
}

// Used is the leaf that used (kind, txHash), given the key usedKeyOf(kind, txHash) (midnight.UsedKey).
func (k *Kernel) Used(key [32]byte) ([32]byte, bool) {
	l, ok := k.used[key]
	return l, ok
}

// UsedKeys are every used key, in byte order.
func (k *Kernel) UsedKeys() [][32]byte {
	out := make([][32]byte, len(k.usedKeys))
	copy(out, k.usedKeys)
	return out
}

// ShieldedCoin is the shielded coin the kernel holds of token type color.
func (k *Kernel) ShieldedCoin(color [32]byte) (ShieldedCoin, bool) {
	return k.coins.ShieldedCoin(color)
}

// DecodeKernel decodes a serialized ContractState (Decode) and reads it as a CERTEN kernel's ledger.
func DecodeKernel(b []byte) (*Kernel, error) {
	cs, err := Decode(b)
	if err != nil {
		return nil, err
	}
	return KernelFromState(cs)
}

var (
	b2Atom     = AlignmentAtom{Kind: AtomBytes, Length: 2}
	b4Atom     = AlignmentAtom{Kind: AtomBytes, Length: 4}
	fieldAtomA = AlignmentAtom{Kind: AtomField}
	recordCell = func() Alignment {
		var a Alignment
		for i := 0; i < 2*AccountSlots; i++ {
			a = append(a, AlignmentSegment{Atom: fieldAtomA})
		}
		for i := 0; i < AccountSlots; i++ {
			a = append(a, AlignmentSegment{Atom: b2Atom})
		}
		return append(a, AlignmentSegment{Atom: b4Atom})
	}()
)

// KernelFromState reads a decoded contract state as a CERTEN kernel's ledger. Every field must have exactly the shape
// the compiled contract writes; field elements must be canonical and keys on the JubJub curve; the verifier slots must be
// dense, and the records map must hold exactly the held ids.
func KernelFromState(cs *ContractState) (*Kernel, error) {
	s := cs.State
	if s.Kind != KindArray || len(s.Array) != 8 {
		return nil, notAccount("the kernel ledger is not an array of 8 fields")
	}
	f := s.Array
	k := &Kernel{records: map[[32]byte]KernelRecord{}, used: map[[32]byte][32]byte{}}
	var err error
	if k.ChainID, err = uintField(f[0], 8, "chainId"); err != nil {
		return nil, err
	}
	if k.PrincipalHash, err = bytes32Field(f[1], "principalHash"); err != nil {
		return nil, err
	}
	if k.ControlHash, err = bytes32Field(f[2], "controlHash"); err != nil {
		return nil, err
	}
	if k.Epoch, err = bytes32Field(f[3], "epoch"); err != nil {
		return nil, err
	}
	ids, err := cellWith(f[4], "verifierIds", KernelVerifiers, b32Atom)
	if err != nil {
		return nil, err
	}
	var zero [32]byte
	held := 0
	for i := 0; i < KernelVerifiers; i++ {
		copy(k.VerifierIDs[i][:], ids.Value[i])
		if k.VerifierIDs[i] != zero {
			if held != i {
				return nil, notAccount("verifierIds are not dense")
			}
			held++
		}
	}
	if held == 0 {
		return nil, notAccount("the kernel holds no verifier")
	}

	m := f[5]
	if m.Kind != KindMap {
		return nil, notAccount("verifierRecords is not a map")
	}
	for _, e := range m.Map {
		id, err := b32Key(e, "verifierRecords")
		if err != nil {
			return nil, err
		}
		v := e.Value
		if v.Kind != KindCell || len(v.Cell.Value) != len(recordCell) || !sameAlignment(v.Cell.Alignment, recordCell) {
			return nil, notAccount("verifierRecords has a value that is not a VerifierRecord")
		}
		var r KernelRecord
		for i := 0; i < AccountSlots; i++ {
			if r.Keys[i].X, err = fieldAtom(v.Cell.Value[2*i], "verifierRecords"); err != nil {
				return nil, err
			}
			if r.Keys[i].Y, err = fieldAtom(v.Cell.Value[2*i+1], "verifierRecords"); err != nil {
				return nil, err
			}
			if !r.Keys[i].IsOnCurve() {
				return nil, notAccount("a verifier key is not a JubJub point")
			}
			r.Powers[i] = uint16(leUint(v.Cell.Value[2*AccountSlots+i]))
		}
		r.Threshold = uint32(leUint(v.Cell.Value[3*AccountSlots]))
		k.records[id] = r
	}
	if len(k.records) != held {
		return nil, notAccount("verifierRecords holds %d records for %d verifiers", len(k.records), held)
	}
	for i := 0; i < held; i++ {
		if _, ok := k.records[k.VerifierIDs[i]]; !ok {
			return nil, notAccount("verifier %d has no record", i)
		}
	}

	u := f[6]
	if u.Kind != KindMap {
		return nil, notAccount("used is not a map")
	}
	for _, e := range u.Map {
		key, err := b32Key(e, "used")
		if err != nil {
			return nil, err
		}
		v := e.Value
		if v.Kind != KindCell || len(v.Cell.Value) != 1 || !alignmentIs(v.Cell.Alignment, b32Atom, 1) {
			return nil, notAccount("used has a value that is not a Bytes<32>")
		}
		var leaf [32]byte
		copy(leaf[:], v.Cell.Value[0])
		k.used[key] = leaf
		k.usedKeys = append(k.usedKeys, key)
	}
	sort.Slice(k.usedKeys, func(i, j int) bool { return bytes.Compare(k.usedKeys[i][:], k.usedKeys[j][:]) < 0 })

	k.coins = &Account{shielded: map[[32]byte]ShieldedCoin{}}
	if err := k.coins.readShieldedCoins(f[7]); err != nil {
		return nil, err
	}
	return k, nil
}

func b32Key(e MapEntry, field string) ([32]byte, error) {
	var out [32]byte
	if len(e.Key.Value) != 1 || !alignmentIs(e.Key.Alignment, b32Atom, 1) {
		return out, notAccount("%s has a key that is not a Bytes<32>", field)
	}
	copy(out[:], e.Key.Value[0])
	return out, nil
}
