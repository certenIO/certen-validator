package mnstate

import (
	"bytes"
	"crypto/sha256"
	"sort"

	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// StateValue (onchain-state/src/state.rs, tag "impact-state-value[v2]") and what it is built from.

// Kind is the kind of a StateValue.
type Kind uint8

const (
	KindNull Kind = iota
	KindCell
	KindMap
	KindArray
	KindBoundedMerkleTree
)

func (k Kind) String() string {
	switch k {
	case KindNull:
		return "null"
	case KindCell:
		return "cell"
	case KindMap:
		return "map"
	case KindArray:
		return "array"
	case KindBoundedMerkleTree:
		return "boundedMerkleTree"
	}
	return "unknown"
}

// StateValue is a node of a contract's public state. Identical sub-values are shared (the storage graph is a DAG).
type StateValue struct {
	Kind  Kind
	Cell  *AlignedValue      // KindCell
	Map   []MapEntry         // KindMap, sorted by the key's encoding
	Array []*StateValue      // KindArray, in index order (at most 16)
	Tree  *BoundedMerkleTree // KindBoundedMerkleTree
	index map[string]*StateValue
}

// MapEntry is one entry of a StateValue map.
type MapEntry struct {
	Key   *AlignedValue
	Value *StateValue
}

// Get returns the map value under key (an AlignedValue's encoding), for a KindMap value.
func (s *StateValue) Get(keyEncoded []byte) (*StateValue, bool) {
	v, ok := s.index[string(keyEncoded)]
	return v, ok
}

// cellBound is CELL_BOUND: a cell's value serializes to at most 32 KiB.
const cellBound = 1 << 15

const (
	kindStateValue   kind = "impact-state-value[v2]"
	kindAlignedValue kind = "aligned-value"
	kindMTNode       kind = "merkle-tree-node[v1]"
	kindFr           kind = "fr-bls"
)

func decodeAlignedValueNode(c *cursor) (any, error) {
	// base_storable!(AlignedValue): Deserializable at the loader's depth
	return readAlignedValue(&c.r, c.depth)
}

func decodeStateValueNode(c *cursor) (any, error) { return decodeStateValue(c) }

// kv is the (Sp<K>, Sp<V>) leaf of a HashMap's trie: a node with no data and two children.
type kv struct {
	keyNode int
	key     any
	value   any
}

func decodeKV(kk kind, kdec func(*cursor) (any, error), vk kind, vdec func(*cursor) (any, error)) func(*cursor) (any, error) {
	return func(c *cursor) (any, error) {
		kidx, err := c.nextChild()
		if err != nil {
			return nil, err
		}
		k, err := c.d.get(c, kidx, kk, kdec)
		if err != nil {
			return nil, err
		}
		v, err := c.child(vk, vdec)
		if err != nil {
			return nil, err
		}
		return &kv{keyNode: kidx, key: k, value: v}, nil
	}
}

// decodeHashMap decodes a HashMap<K, V> stored inline: one child, the trie of a Map<ArenaHash, (Sp<K>, Sp<V>)>.
// Checks: every key is 32 bytes (Map key check) and every entry sits under sha256 of its key's serialization
// (HashMap::invariant). Returns the entries in trie order.
func decodeHashMap(c *cursor, kk kind, kdec func(*cursor) (any, error), vk kind, vdec func(*cursor) (any, error)) ([]*kv, error) {
	tk := kind("(" + string(kk) + "," + string(vk) + ")")
	rootAny, err := c.child(kind("mpt-node("+string(tk)+")"), decodeMPT(tk, decodeKV(kk, kdec, vk, vdec)))
	if err != nil {
		return nil, err
	}
	root := rootAny.(*mptNode)
	d := c.d
	if err := d.checkHashKeys(root); err != nil {
		return nil, err
	}
	// K::serialize of a decoded K is the K node's data (all encodings checked canonical), so the key hash is the
	// hash of that data.
	keyOf := func(v any) []byte {
		h := sha256.Sum256(d.g.nodes[v.(*kv).keyNode].data)
		return toNibbles(h[:])
	}
	if !storedUnderOwnKeys(root, d.hashedAnchor, keyOf) {
		return nil, malformed("hashmap key doesn't match serialized hash")
	}
	var out []*kv
	root.walk(nil, func(_ []byte, v any) { out = append(out, v.(*kv)) })
	if uint64(len(out)) != root.size {
		return nil, malformed("hashmap entry count does not match its size annotation")
	}
	return out, nil
}

// decodeStateValue ports StateValue::from_binary_repr (derived: a variant byte, then the variant's fields) and
// StateValue::invariant, reading from c (inline or as its own node).
func decodeStateValue(c *cursor) (*StateValue, error) {
	disc, err := c.r.u8("state value variant")
	if err != nil {
		return nil, err
	}
	switch disc {
	case 0:
		return &StateValue{Kind: KindNull}, nil
	case 1: // Cell(#[storable(child)] Sp<AlignedValue>)
		v, err := c.child(kindAlignedValue, decodeAlignedValueNode)
		if err != nil {
			return nil, err
		}
		av := v.(*AlignedValue)
		if len(av.Encoded) > cellBound {
			return nil, malformed("cell exceeded maximum bound of %d", cellBound)
		}
		return &StateValue{Kind: KindCell, Cell: av}, nil
	case 2: // Map(HashMap<AlignedValue, StateValue>)
		entries, err := decodeHashMap(c, kindAlignedValue, decodeAlignedValueNode, kindStateValue, decodeStateValueNode)
		if err != nil {
			return nil, err
		}
		s := &StateValue{Kind: KindMap, index: make(map[string]*StateValue, len(entries))}
		for _, e := range entries {
			k := e.key.(*AlignedValue)
			s.Map = append(s.Map, MapEntry{Key: k, Value: e.value.(*StateValue)})
			s.index[string(k.Encoded)] = e.value.(*StateValue)
		}
		sort.Slice(s.Map, func(i, j int) bool { return bytes.Compare(s.Map[i].Key.Encoded, s.Map[j].Key.Encoded) < 0 })
		return s, nil
	case 3: // Array(Array<StateValue>): one child, the trie
		rootAny, err := c.child(kind("mpt-node("+kindStateValue+")"), decodeMPT(kindStateValue, decodeStateValueNode))
		if err != nil {
			return nil, err
		}
		root := rootAny.(*mptNode)
		if err := c.d.checkArray(root); err != nil {
			return nil, err
		}
		if root.size > 16 {
			return nil, malformed("array exceeded maximum length of 16")
		}
		items := make([]*StateValue, root.size)
		root.walk(nil, func(path []byte, v any) { items[arrayIndex(path)] = v.(*StateValue) })
		for i, it := range items {
			if it == nil {
				return nil, malformed("array index %d missing", i)
			}
		}
		return &StateValue{Kind: KindArray, Array: items}, nil
	case 4: // BoundedMerkleTree(MerkleTree<()>): the root MerkleTreeNode inline
		n, err := decodeMTNode(c)
		if err != nil {
			return nil, err
		}
		if n.Height > 32 {
			return nil, malformed("BMT exceeded maximum height of 32")
		}
		if n.Height == 0 {
			return nil, malformed("BMT has invalid height of 0")
		}
		root, ok := n.root()
		if !ok {
			return nil, malformed("BMT must be rehashed")
		}
		return &StateValue{Kind: KindBoundedMerkleTree, Tree: &BoundedMerkleTree{Height: n.Height, Root: root, top: n}}, nil
	default:
		return nil, malformed("invalid StateValue variant %d", disc)
	}
}

// ---- bounded Merkle trees (transient-crypto/src/merkle_tree.rs) ----

// BoundedMerkleTree is a Merkle tree of height 1..32 (leaves at depth Height).
type BoundedMerkleTree struct {
	Height uint8
	Root   fr.Element // the tree's root hash (zero for an empty tree)
	top    *MerkleTreeNode
}

// MerkleTreeNodeKind is the variant of a MerkleTreeNode.
type MerkleTreeNodeKind uint8

const (
	MTLeaf MerkleTreeNodeKind = iota
	MTCollapsed
	MTStub
	MTNode
)

// MerkleTreeNode is a node of a bounded Merkle tree.
type MerkleTreeNode struct {
	Kind        MerkleTreeNodeKind
	LeafHash    [32]byte   // MTLeaf
	Hash        fr.Element // MTCollapsed; MTNode when HasHash
	HasHash     bool       // MTNode: the node has been rehashed
	Height      uint8
	Left, Right *MerkleTreeNode // MTNode
}

func (n *MerkleTreeNode) root() (fr.Element, bool) {
	switch n.Kind {
	case MTStub:
		return fr.Element{}, true
	case MTCollapsed:
		return n.Hash, true
	case MTNode:
		return n.Hash, n.HasHash
	default: // a leaf's root is its hash degraded to a field element; a leaf is never a tree's top (height 0)
		return fr.Element{}, true
	}
}

// MerkleEntry is a leaf, or a collapsed range of leaves, of a bounded Merkle tree.
type MerkleEntry struct {
	Collapsed bool
	Index     uint64   // a leaf: its index; a collapsed range: its first index
	End       uint64   // a collapsed range: its last index (inclusive)
	Hash      [32]byte // a leaf
}

// Entries visits the leaves and collapsed ranges in index order (MerkleTreeNode::leaves), until f returns false.
// Subtrees may be shared, so a small encoding can stand for very many entries: f decides when to stop.
func (t *BoundedMerkleTree) Entries(f func(MerkleEntry) bool) {
	t.top.entries(0, f)
}

func (n *MerkleTreeNode) entries(offset uint64, f func(MerkleEntry) bool) bool {
	switch n.Kind {
	case MTLeaf:
		return f(MerkleEntry{Index: offset, Hash: n.LeafHash})
	case MTCollapsed:
		return f(MerkleEntry{Collapsed: true, Index: offset, End: offset + (uint64(1) << n.Height) - 1})
	case MTNode:
		if !n.Left.entries(offset, f) {
			return false
		}
		return n.Right.entries(offset+uint64(1)<<n.Left.Height, f)
	}
	return true
}

func decodeMTNodeNode(c *cursor) (any, error) { return decodeMTNode(c) }

func decodeFrNode(c *cursor) (any, error) {
	e, err := readFr(&c.r)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// readFr reads a BLS12-381 scalar as Fr is serialized: a SCALE integer of at most 32 bytes, canonical (< modulus).
func readFr(r *reader) (fr.Element, error) {
	var e fr.Element
	v, err := r.scaleBigInt("field element")
	if err != nil {
		return e, err
	}
	if !scaleFits(v, 32) {
		return e, malformed("out of range for Fr")
	}
	var be [32]byte
	for i := 0; i < 32; i++ {
		be[31-i] = v[i]
	}
	if err := e.SetBytesCanonical(be[:]); err != nil {
		return e, malformed("out of range for Fr")
	}
	return e, nil
}

// decodeMTNode ports MerkleTreeNode::from_binary_repr (derived) and MerkleTreeNode::invariant.
//
//	Leaf { hash: HashOutput, aux: () } = 0 | Collapsed { hash: Fr, height: u8 } = 1 | Stub { height: u8 } = 2 |
//	Node { hash: Option<Sp<Fr>>, #[child] left, #[child] right, height: u8 } = 3
func decodeMTNode(c *cursor) (*MerkleTreeNode, error) {
	disc, err := c.r.u8("merkle tree node variant")
	if err != nil {
		return nil, err
	}
	n := &MerkleTreeNode{}
	switch disc {
	case 0:
		n.Kind = MTLeaf
		h, err := c.r.take(32, "merkle tree leaf hash")
		if err != nil {
			return nil, err
		}
		copy(n.LeafHash[:], h)
	case 1:
		n.Kind = MTCollapsed
		if n.Hash, err = readFr(&c.r); err != nil {
			return nil, err
		}
		if n.Height, err = c.r.u8("merkle tree height"); err != nil {
			return nil, err
		}
	case 2:
		n.Kind = MTStub
		if n.Height, err = c.r.u8("merkle tree height"); err != nil {
			return nil, err
		}
	case 3:
		n.Kind = MTNode
		// Option<Sp<Fr>> as Storable: 0 = Some (a child), 1 = None
		opt, err := c.r.u8("merkle tree node hash option")
		if err != nil {
			return nil, err
		}
		switch opt {
		case 0:
			h, err := c.child(kindFr, decodeFrNode)
			if err != nil {
				return nil, err
			}
			n.Hash, n.HasHash = *h.(*fr.Element), true
		case 1:
		default:
			return nil, malformed("unrecognised discriminant %d for Option<Sp<Fr>>", opt)
		}
		l, err := c.child(kindMTNode, decodeMTNodeNode)
		if err != nil {
			return nil, err
		}
		r, err := c.child(kindMTNode, decodeMTNodeNode)
		if err != nil {
			return nil, err
		}
		n.Left, n.Right = l.(*MerkleTreeNode), r.(*MerkleTreeNode)
		if n.Height, err = c.r.u8("merkle tree height"); err != nil {
			return nil, err
		}
		if n.Height == 0 || n.Height-1 != n.Left.Height || n.Height-1 != n.Right.Height {
			return nil, malformed("MerkleTree inconsistent height on deserialization")
		}
		if n.HasHash {
			if _, ok := n.Left.root(); !ok {
				return nil, malformed("MerkleTree children not rehashed, but parent claiming to be")
			}
			if _, ok := n.Right.root(); !ok {
				return nil, malformed("MerkleTree children not rehashed, but parent claiming to be")
			}
		}
	default:
		return nil, malformed("invalid MerkleTreeNode variant %d", disc)
	}
	return n, nil
}
