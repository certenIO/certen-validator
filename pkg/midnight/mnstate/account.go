package mnstate

import (
	"bytes"
	"math/big"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	tw "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

// The public ledger of the CERTEN account contract. The compiled contract's ledger() reads the top-level StateValue
// as an array. Version 1 (certen_account_v1.compact, the accounts deployed before Phase B) has fields 0..7; version 2
// (certen_account.compact, Phase B) adds field 8:
//
//	0 chainId       Uint<64>                 cell [b8]
//	1 adiHash       Bytes<32>                cell [b32]
//	2 governingBook Bytes<32>                cell [b32]
//	3 epoch         Uint<32>                 cell [b4]
//	4 validators    Vector<8, JubjubPoint>   cell [f x 16]: x0, y0, x1, y1, ... x7, y7
//	5 powers        Vector<8, Uint<16>>      cell [b2 x 8]
//	6 threshold     Uint<32>                 cell [b4]
//	7 consumed      Set<Bytes<32>>           map: key [b32] -> null
//	8 shieldedCoins Map<Bytes<32>, QualifiedShieldedCoinInfo>   (version 2)
//	                                         map: key [b32] (token type) -> cell [b32 nonce, b32 color, b16 value, b8 mtIndex]

// AccountSlots is the number of validator slots of a CERTEN account.
const AccountSlots = 8

// ShieldedCoin is a shielded coin a version 2 account holds: one per token type (deposits of a type are merged).
type ShieldedCoin struct {
	Nonce   [32]byte
	Color   [32]byte
	Value   *big.Int // Uint<128>
	MTIndex uint64   // the coin's index in the zswap commitment tree
}

// Account is the decoded public ledger of a CERTEN account.
type Account struct {
	// Version is 1 (8 ledger fields) or 2 (9: shielded coins).
	Version       int
	ChainID       uint64
	ADIHash       [32]byte
	GoverningBook [32]byte
	Epoch         uint32
	// Validators are the slots' JubJub public keys; an empty slot holds the identity (0, 1).
	Validators [AccountSlots]tw.PointAffine
	Powers     [AccountSlots]uint16
	Threshold  uint32

	consumed     map[[32]byte]struct{}
	consumedList [][32]byte
	shielded     map[[32]byte]ShieldedCoin
	shieldedList [][32]byte
}

// ShieldedCoin returns the shielded coin a version 2 account holds of token type color.
func (a *Account) ShieldedCoin(color [32]byte) (ShieldedCoin, bool) {
	c, ok := a.shielded[color]
	if ok {
		c.Value = new(big.Int).Set(c.Value)
	}
	return c, ok
}

// ShieldedCoins returns every shielded coin a version 2 account holds, in token-type byte order (none for version 1).
func (a *Account) ShieldedCoins() []ShieldedCoin {
	out := make([]ShieldedCoin, 0, len(a.shieldedList))
	for _, color := range a.shieldedList {
		c, _ := a.ShieldedCoin(color)
		out = append(out, c)
	}
	return out
}

// Consumed reports whether leaf has been consumed (executed) by the account.
func (a *Account) Consumed(leaf [32]byte) bool {
	_, ok := a.consumed[leaf]
	return ok
}

// ConsumedLeaves returns every consumed leaf, in byte order.
func (a *Account) ConsumedLeaves() [][32]byte {
	out := make([][32]byte, len(a.consumedList))
	copy(out, a.consumedList)
	return out
}

// DecodeAccount decodes a serialized ContractState (Decode) and reads it as a CERTEN account's ledger.
func DecodeAccount(b []byte) (*Account, error) {
	cs, err := Decode(b)
	if err != nil {
		return nil, err
	}
	return AccountFromState(cs)
}

// AccountFromState reads a decoded contract state as a CERTEN account's ledger. Every field must have exactly the
// shape the compiled contract writes; field elements must be canonical and validator keys on the JubJub curve.
func AccountFromState(cs *ContractState) (*Account, error) {
	s := cs.State
	if s.Kind != KindArray || (len(s.Array) != 8 && len(s.Array) != 9) {
		return nil, notAccount("the ledger is not an array of 8 fields (version 1) or 9 (version 2)")
	}
	f := s.Array
	a := &Account{Version: len(s.Array) - 7, consumed: map[[32]byte]struct{}{}, shielded: map[[32]byte]ShieldedCoin{}}
	var err error
	var u uint64
	if u, err = uintField(f[0], 8, "chainId"); err != nil {
		return nil, err
	}
	a.ChainID = u
	if a.ADIHash, err = bytes32Field(f[1], "adiHash"); err != nil {
		return nil, err
	}
	if a.GoverningBook, err = bytes32Field(f[2], "governingBook"); err != nil {
		return nil, err
	}
	if u, err = uintField(f[3], 4, "epoch"); err != nil {
		return nil, err
	}
	a.Epoch = uint32(u)
	if u, err = uintField(f[6], 4, "threshold"); err != nil {
		return nil, err
	}
	a.Threshold = uint32(u)

	// validators
	vc, err := cellWith(f[4], "validators", 2*AccountSlots, AlignmentAtom{Kind: AtomField})
	if err != nil {
		return nil, err
	}
	for i := 0; i < AccountSlots; i++ {
		var p tw.PointAffine
		if p.X, err = fieldAtom(vc.Value[2*i], "validators"); err != nil {
			return nil, err
		}
		if p.Y, err = fieldAtom(vc.Value[2*i+1], "validators"); err != nil {
			return nil, err
		}
		if !p.IsOnCurve() {
			return nil, notAccount("validator slot %d is not a JubJub point", i)
		}
		a.Validators[i] = p
	}

	// powers
	pc, err := cellWith(f[5], "powers", AccountSlots, AlignmentAtom{Kind: AtomBytes, Length: 2})
	if err != nil {
		return nil, err
	}
	for i := 0; i < AccountSlots; i++ {
		a.Powers[i] = uint16(leUint(pc.Value[i]))
	}

	// consumed
	m := f[7]
	if m.Kind != KindMap {
		return nil, notAccount("consumed is not a map")
	}
	for _, e := range m.Map {
		if len(e.Key.Value) != 1 || !alignmentIs(e.Key.Alignment, AlignmentAtom{Kind: AtomBytes, Length: 32}, 1) {
			return nil, notAccount("consumed has a key that is not a Bytes<32>")
		}
		if e.Value.Kind != KindNull {
			return nil, notAccount("consumed has a value that is not null")
		}
		var leaf [32]byte
		copy(leaf[:], e.Key.Value[0])
		a.consumed[leaf] = struct{}{}
		a.consumedList = append(a.consumedList, leaf)
	}
	sort.Slice(a.consumedList, func(i, j int) bool { return bytes.Compare(a.consumedList[i][:], a.consumedList[j][:]) < 0 })

	if a.Version == 2 {
		if err := a.readShieldedCoins(f[8]); err != nil {
			return nil, err
		}
	}
	return a, nil
}

var (
	b32Atom  = AlignmentAtom{Kind: AtomBytes, Length: 32}
	coinCell = Alignment{{Atom: b32Atom}, {Atom: b32Atom}, {Atom: AlignmentAtom{Kind: AtomBytes, Length: 16}}, {Atom: AlignmentAtom{Kind: AtomBytes, Length: 8}}}
)

// readShieldedCoins reads field 8 of a version 2 ledger: each token type to the one coin of that type the account holds.
func (a *Account) readShieldedCoins(m *StateValue) error {
	if m.Kind != KindMap {
		return notAccount("shieldedCoins is not a map")
	}
	for _, e := range m.Map {
		if len(e.Key.Value) != 1 || !alignmentIs(e.Key.Alignment, b32Atom, 1) {
			return notAccount("shieldedCoins has a key that is not a Bytes<32>")
		}
		var key [32]byte
		copy(key[:], e.Key.Value[0])
		v := e.Value
		if v.Kind != KindCell || len(v.Cell.Value) != 4 || !sameAlignment(v.Cell.Alignment, coinCell) {
			return notAccount("shieldedCoins has a value that is not a QualifiedShieldedCoinInfo")
		}
		var c ShieldedCoin
		copy(c.Nonce[:], v.Cell.Value[0])
		copy(c.Color[:], v.Cell.Value[1])
		c.Value = leBig(v.Cell.Value[2])
		c.MTIndex = leUint(v.Cell.Value[3])
		if c.Color != key {
			return notAccount("shieldedCoins holds a coin of type %x under type %x", c.Color, key)
		}
		if c.Value.Sign() == 0 {
			return notAccount("shieldedCoins holds a coin of value 0")
		}
		a.shielded[key] = c
		a.shieldedList = append(a.shieldedList, key)
	}
	sort.Slice(a.shieldedList, func(i, j int) bool { return bytes.Compare(a.shieldedList[i][:], a.shieldedList[j][:]) < 0 })
	return nil
}

func sameAlignment(got, want Alignment) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].IsOption || got[i].Atom != want[i].Atom {
			return false
		}
	}
	return true
}

// leBig reads a little-endian unsigned integer of any width.
func leBig(b []byte) *big.Int {
	be := make([]byte, len(b))
	for i, x := range b {
		be[len(b)-1-i] = x
	}
	return new(big.Int).SetBytes(be)
}

func alignmentIs(al Alignment, atom AlignmentAtom, n int) bool {
	if len(al) != n {
		return false
	}
	for _, s := range al {
		if s.IsOption || s.Atom != atom {
			return false
		}
	}
	return true
}

// cellWith returns the cell of v, which must hold n atoms all aligned as atom.
func cellWith(v *StateValue, name string, n int, atom AlignmentAtom) (*AlignedValue, error) {
	if v.Kind != KindCell {
		return nil, notAccount("%s is not a cell", name)
	}
	if len(v.Cell.Value) != n || !alignmentIs(v.Cell.Alignment, atom, n) {
		return nil, notAccount("%s has alignment %s, not %d x %s", name, v.Cell.Alignment, n, Alignment{{Atom: atom}})
	}
	return v.Cell, nil
}

// uintField reads a Uint<8*size> cell (one atom, aligned Bytes{size}: little-endian, at most size bytes).
func uintField(v *StateValue, size uint32, name string) (uint64, error) {
	c, err := cellWith(v, name, 1, AlignmentAtom{Kind: AtomBytes, Length: size})
	if err != nil {
		return 0, err
	}
	return leUint(c.Value[0]), nil
}

func leUint(b []byte) uint64 {
	var x uint64
	for i := len(b) - 1; i >= 0; i-- {
		x = x<<8 | uint64(b[i])
	}
	return x
}

// bytes32Field reads a Bytes<32> cell: one atom of at most 32 bytes, the bytes with trailing zeros removed.
func bytes32Field(v *StateValue, name string) ([32]byte, error) {
	var out [32]byte
	c, err := cellWith(v, name, 1, AlignmentAtom{Kind: AtomBytes, Length: 32})
	if err != nil {
		return out, err
	}
	copy(out[:], c.Value[0])
	return out, nil
}

// fieldAtom reads a field atom (little-endian) as a canonical BLS12-381 scalar.
func fieldAtom(b ValueAtom, name string) (fr.Element, error) {
	var e fr.Element
	if len(b) > 32 {
		return e, notAccount("%s holds a field atom of %d bytes", name, len(b))
	}
	var be [32]byte
	for i, x := range b {
		be[31-i] = x
	}
	if err := e.SetBytesCanonical(be[:]); err != nil {
		return e, notAccount("%s holds a field atom not below the modulus", name)
	}
	return e, nil
}
