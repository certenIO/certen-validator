package mnstate

import (
	"bytes"
	"fmt"
	"math/big"
	"sort"
	"strings"
)

// ContractState (onchain-state/src/state.rs, tag "contract-state[v8]"):
//
//	ContractState { data: ChargedState, operations: HashMap<EntryPointBuf, ContractOperation>,
//	                maintenance_authority: ContractMaintenanceAuthority, balance: HashMap<TokenType, u128> }
//	ChargedState  { state: Sp<StateValue> (inline), charged_keys: RcMap }
//	RcMap         { rc_ge_1: Map<ArenaHash, u64>, rc_0: Map<ArenaKey, ChildRef> }
//
// all fields inline in one root node.

// Tag is the tagged-serialization prefix of a ContractState this package decodes.
const Tag = "midnight:contract-state[v8]:"

const tagPrefix = "midnight:contract-state["

// ContractState is a decoded contract state.
type ContractState struct {
	// State is the contract's public state (the ledger): ChargedState.state.
	State *StateValue
	// ChargedKeys summarizes the storage-charging bookkeeping (RcMap) carried with the state.
	ChargedKeys ChargedKeys
	// Operations are the contract's entry points with their verifier keys, sorted by name.
	Operations []Operation
	// Maintenance is the authority that may change the contract's operations.
	Maintenance MaintenanceAuthority
	// Balance is the contract's token balances, sorted by token type.
	Balance []Balance
}

// ChargedKeys summarizes an RcMap: how many storage keys are charged with a reference count of one or more, and how
// many with zero (awaiting collection). The keys themselves are checked (32-byte hashes; each zero-count entry stored
// under its own key) but not exposed.
type ChargedKeys struct {
	Referenced   uint64
	Unreferenced uint64
}

// Operation is a contract entry point.
type Operation struct {
	// Name is the entry point name (EntryPointBuf), as raw bytes in a string.
	Name string
	// VerifierKey is the raw verifier key (the v3 / "verifier-key[v7]" key), nil if the operation has none.
	VerifierKey []byte
	// IR is the operation's stored IR (IrBuf), nil if none.
	IR []byte
}

// VerifierKeyTag is the tagged-serialization prefix of a verifier key.
const VerifierKeyTag = "midnight:verifier-key[v7]:"

// TaggedVerifierKey returns the verifier key as Midnight's tagged serialization (what the JS runtime's
// ContractOperation.verifierKey returns), nil if the operation has none.
func (o *Operation) TaggedVerifierKey() []byte {
	if o.VerifierKey == nil {
		return nil
	}
	out := []byte(VerifierKeyTag)
	out = append(out, scaleLenBytes(uint64(len(o.VerifierKey)))...)
	return append(out, o.VerifierKey...)
}

// Operation returns the operation named name.
func (cs *ContractState) Operation(name string) (*Operation, bool) {
	i := sort.Search(len(cs.Operations), func(i int) bool { return cs.Operations[i].Name >= name })
	if i < len(cs.Operations) && cs.Operations[i].Name == name {
		return &cs.Operations[i], true
	}
	return nil, false
}

// SignatureKind is the kind of a maintenance committee key.
type SignatureKind string

const (
	SignatureSchnorr SignatureKind = "schnorr" // BIP-340 x-only key, 32 bytes
	SignatureECDSA   SignatureKind = "ecdsa"   // compressed SEC1 secp256k1 key, 33 bytes
)

// MaintenanceKey is a key of the maintenance committee.
type MaintenanceKey struct {
	Kind SignatureKind
	Key  []byte
}

// MaintenanceAuthority is ContractMaintenanceAuthority.
type MaintenanceAuthority struct {
	Committee []MaintenanceKey
	Threshold uint32
	Counter   uint32
}

// TokenKind is the kind of a TokenType.
type TokenKind string

const (
	TokenUnshielded TokenKind = "unshielded"
	TokenShielded   TokenKind = "shielded"
	TokenDust       TokenKind = "dust"
)

// TokenType is a token type: unshielded or shielded with a 32-byte raw type, or dust.
type TokenType struct {
	Kind TokenKind
	Raw  [32]byte // unshielded, shielded
}

// Balance is an amount of a token type held by the contract.
type Balance struct {
	Token  TokenType
	Amount *big.Int // u128
}

const (
	kindContractState kind = "contract-state[v8]"
	kindEntryPoint    kind = "entry-point"
	kindContractOp    kind = "contract-operation[v6]"
	kindTokenType     kind = "token-type[v1]"
	kindU128          kind = "u128"
	kindU64           kind = "u64"
	kindChildRef      kind = "childref[v1]"
	kindOpaque        kind = "opaque"
	kindIrBuf         kind = "ir-buf"
)

// Decode decodes a tagged serialized ContractState ("midnight:contract-state[v8]:" then the storage graph), refusing
// anything Midnight's own decoder refuses, and any trailing byte.
func Decode(b []byte) (*ContractState, error) {
	if !bytes.HasPrefix(b, []byte(Tag)) {
		if bytes.HasPrefix(b, []byte(tagPrefix)) {
			end := bytes.IndexByte(b[len(tagPrefix):], ':')
			v := b[len(tagPrefix):]
			if end >= 0 {
				v = v[:end]
			}
			if len(v) > 32 {
				v = v[:32]
			}
			return nil, fmt.Errorf("%w: got contract-state[%s, want contract-state[v8]", ErrVersion, sanitize(v))
		}
		n := min(len(b), len(Tag))
		return nil, fmt.Errorf("%w: expected header tag %q, got %q", ErrTag, Tag, sanitize(b[:n]))
	}
	r := &reader{b: b, off: len(Tag)}
	// tagged_deserialize -> ContractState::deserialize(reader, 0) -> Sp::deserialize -> deserialize_sp(reader, 0)
	g, err := readNodeList(r, 0)
	if err != nil {
		return nil, err
	}
	if r.left() != 0 {
		return nil, fmt.Errorf("%w: %d bytes remaining after the contract state", ErrTrailing, r.left())
	}
	v, err := decodeRoot(g, 0, kindContractState, decodeContractState)
	if err != nil {
		return nil, err
	}
	return v.(*ContractState), nil
}

func sanitize(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c < 0x80 && (c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.IndexByte(":_-()[],", c) >= 0) {
			sb.WriteByte(c)
		} else {
			sb.WriteRune('�')
		}
	}
	return sb.String()
}

func decodeContractState(c *cursor) (any, error) {
	cs := &ContractState{}
	// data: ChargedState { state (inline Sp<StateValue>), charged_keys: RcMap }
	sv, err := decodeStateValue(c)
	if err != nil {
		return nil, err
	}
	cs.State = sv
	if cs.ChargedKeys, err = decodeRcMap(c); err != nil {
		return nil, err
	}
	// operations
	ops, err := decodeHashMap(c, kindEntryPoint, decodeEntryPoint, kindContractOp, decodeContractOperation)
	if err != nil {
		return nil, err
	}
	for _, e := range ops {
		op := e.value.(*Operation)
		cs.Operations = append(cs.Operations, Operation{Name: string(e.key.([]byte)), VerifierKey: op.VerifierKey, IR: op.IR})
	}
	sort.Slice(cs.Operations, func(i, j int) bool { return cs.Operations[i].Name < cs.Operations[j].Name })
	// maintenance_authority (storable base): its Serializable form, at the loader's depth
	if cs.Maintenance, err = readMaintenanceAuthority(&c.r, c.depth); err != nil {
		return nil, err
	}
	// balance
	bal, err := decodeHashMap(c, kindTokenType, decodeTokenType, kindU128, decodeU128)
	if err != nil {
		return nil, err
	}
	for _, e := range bal {
		cs.Balance = append(cs.Balance, Balance{Token: *e.key.(*TokenType), Amount: e.value.(*big.Int)})
	}
	sort.Slice(cs.Balance, func(i, j int) bool { return tokenLess(cs.Balance[i].Token, cs.Balance[j].Token) })
	return cs, nil
}

func tokenLess(a, b TokenType) bool {
	order := map[TokenKind]int{TokenUnshielded: 0, TokenShielded: 1, TokenDust: 2}
	if a.Kind != b.Kind {
		return order[a.Kind] < order[b.Kind]
	}
	return bytes.Compare(a.Raw[:], b.Raw[:]) < 0
}

// decodeRcMap decodes RcMap { rc_ge_1: Map<ArenaHash, u64>, rc_0: Map<ArenaKey, ChildRef> }, each Map a single child
// (its trie).
func decodeRcMap(c *cursor) (ChargedKeys, error) {
	var ck ChargedKeys
	ge1Any, err := c.child(kind("mpt-node("+kindU64+")"), decodeMPT(kindU64, decodeU64))
	if err != nil {
		return ck, err
	}
	ge1 := ge1Any.(*mptNode)
	if err := c.d.checkHashKeys(ge1); err != nil {
		return ck, err
	}
	rc0Any, err := c.child(kind("mpt-node("+kindChildRef+")"), decodeMPT(kindChildRef, decodeChildRef))
	if err != nil {
		return ck, err
	}
	rc0 := rc0Any.(*mptNode)
	g := c.d.g
	keyOf := func(v any) []byte { return toNibbles(g.arenaKey(v.(*childRef).node)) }
	if !storedUnderOwnKeys(rc0, c.d.heldAnchor, keyOf) {
		return ck, malformed("Map key does not decode")
	}
	ck.Referenced, ck.Unreferenced = ge1.size, rc0.size
	return ck, nil
}

func decodeU64(c *cursor) (any, error) {
	v, err := c.r.scaleU64("u64")
	return v, err
}

func decodeU128(c *cursor) (any, error) { return c.r.scaleU128("u128") }

// childRef is ChildRef: a node with no data and exactly one child, which is loaded as Opaque.
type childRef struct{ node int }

func decodeChildRef(c *cursor) (any, error) {
	if c.r.left() != 0 || c.remainingChildren() != 1 {
		return nil, malformed("Ref should have exactly one child and no data")
	}
	idx, _ := c.nextChild()
	if _, err := c.d.get(c, idx, kindOpaque, decodeOpaque); err != nil {
		return nil, err
	}
	return &childRef{node: idx}, nil
}

// decodeOpaque is Opaque: any data, and every child loaded as Opaque.
func decodeOpaque(c *cursor) (any, error) {
	c.r.rest()
	for c.remainingChildren() > 0 {
		if _, err := c.child(kindOpaque, decodeOpaque); err != nil {
			return nil, err
		}
	}
	return struct{}{}, nil
}

// decodeEntryPoint is EntryPointBuf(Vec<u8>).
func decodeEntryPoint(c *cursor) (any, error) {
	if _, err := checkRec(c.depth); err != nil { // Vec<u8>::deserialize
		return nil, err
	}
	return c.r.vecBytes("entry point")
}

// decodeTokenType is TokenType { Unshielded([u8; 32]) = 0, Shielded([u8; 32]) = 1, Dust = 2 }.
func decodeTokenType(c *cursor) (any, error) {
	d, err := c.r.u8("token type")
	if err != nil {
		return nil, err
	}
	t := &TokenType{}
	switch d {
	case 0, 1:
		t.Kind = TokenUnshielded
		if d == 1 {
			t.Kind = TokenShielded
		}
		raw, err := c.r.take(32, "token type")
		if err != nil {
			return nil, err
		}
		copy(t.Raw[:], raw)
	case 2:
		t.Kind = TokenDust
	default:
		return nil, malformed("unrecognised token type discriminant %d", d)
	}
	return t, nil
}

// maxVerifierKeySize is VerifierKey's MAX_EXPECTED_SIZE.
const maxVerifierKeySize = 50_000

// decodeContractOperation is ContractOperation { v2: Option<old VerifierKey>, v3: Option<VerifierKey>,
// ir: Option<Sp<IrBuf>> } (storable base: its Serializable form at the loader's depth).
func decodeContractOperation(c *cursor) (any, error) {
	op := &Operation{}
	r := &c.r
	option := func(what string) (bool, uint32, error) {
		d, err := checkRec(c.depth)
		if err != nil {
			return false, 0, err
		}
		b, err := r.u8(what)
		if err != nil {
			return false, 0, err
		}
		switch b {
		case 0:
			return false, d, nil
		case 1:
			return true, d, nil
		}
		return false, 0, malformed("invalid discriminant %d for %s", b, what)
	}
	some, _, err := option("v2 verifier key option")
	if err != nil {
		return nil, err
	}
	if some {
		return nil, fmt.Errorf("%w: a legacy (v2, midnight-transient-crypto 2.x) verifier key", ErrUnsupported)
	}
	some, d, err := option("verifier key option")
	if err != nil {
		return nil, err
	}
	if some {
		if _, err := checkRec(d); err != nil { // Vec<u8>::deserialize
			return nil, err
		}
		vk, err := r.vecBytes("verifier key")
		if err != nil {
			return nil, err
		}
		if len(vk) > maxVerifierKeySize {
			return nil, malformed("declared vk size %d exceeded permitted limit of %d", len(vk), maxVerifierKeySize)
		}
		op.VerifierKey = bytes.Clone(vk)
	}
	some, d, err = option("ir option")
	if err != nil {
		return nil, err
	}
	if some {
		// Sp<IrBuf>::deserialize(reader, d): a nested storage graph of one IrBuf node
		g, err := readNodeList(r, d)
		if err != nil {
			return nil, err
		}
		v, err := decodeRoot(g, d, kindIrBuf, func(ic *cursor) (any, error) {
			if _, err := checkRec(ic.depth); err != nil {
				return nil, err
			}
			return ic.r.vecBytes("ir")
		})
		if err != nil {
			return nil, err
		}
		op.IR = bytes.Clone(v.([]byte))
	}
	return op, nil
}

// readMaintenanceAuthority is ContractMaintenanceAuthority { committee: Vec<ContractMaintenanceVerifyingKey>,
// threshold: u32, counter: u32 }, a key being Schnorr(VerifyingKey) = 0 or ECDSA(VerifyingKey) = 1.
func readMaintenanceAuthority(r *reader, depth uint32) (MaintenanceAuthority, error) {
	var ma MaintenanceAuthority
	if _, err := checkRec(depth); err != nil {
		return ma, err
	}
	n, err := r.scaleU32("committee size")
	if err != nil {
		return ma, err
	}
	for i := uint32(0); i < n; i++ {
		d, err := r.u8("committee key kind")
		if err != nil {
			return ma, err
		}
		switch d {
		case 0:
			k, err := r.take(32, "schnorr verifying key")
			if err != nil {
				return ma, err
			}
			if !validSchnorrKey(k) {
				return ma, malformed("Malformed Schnorr verifying key")
			}
			ma.Committee = append(ma.Committee, MaintenanceKey{Kind: SignatureSchnorr, Key: bytes.Clone(k)})
		case 1:
			k, err := r.take(33, "ECDSA verifying key")
			if err != nil {
				return ma, err
			}
			if !validECDSAKey(k) {
				return ma, malformed("Malformed ECDSA verifying key")
			}
			ma.Committee = append(ma.Committee, MaintenanceKey{Kind: SignatureECDSA, Key: bytes.Clone(k)})
		default:
			return ma, malformed("unrecognised discriminant %d for a maintenance verifying key", d)
		}
	}
	if ma.Threshold, err = r.scaleU32("maintenance threshold"); err != nil {
		return ma, err
	}
	if ma.Counter, err = r.scaleU32("maintenance counter"); err != nil {
		return ma, err
	}
	return ma, nil
}
