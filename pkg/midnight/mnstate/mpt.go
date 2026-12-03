package mnstate

import (
	"bytes"
	"math/bits"
)

// Merkle Patricia tries (storage/src/merkle_patricia_trie.rs) and the maps built on them (storage/src/storage.rs).

type mptKind uint8

const (
	mptEmpty mptKind = iota
	mptLeaf
	mptBranch
	mptExtension
	mptMidBranchLeaf
)

// mptNode is a decoded Node<T, D, SizeAnn>.
type mptNode struct {
	idx      int // graph node: identity for the memoized folds
	kind     mptKind
	size     uint64 // the SizeAnn annotation: the number of values below
	path     []byte // Extension: nibbles
	children [16]*mptNode
	child    *mptNode // Extension, MidBranchLeaf
	value    any      // Leaf, MidBranchLeaf
}

// decodeMPT returns the decoder of an MPT node whose values are decoded at kind vk by vdec.
func decodeMPT(vk kind, vdec func(*cursor) (any, error)) func(*cursor) (any, error) {
	nk := "mpt-node(" + vk + ")"
	var self func(*cursor) (any, error)
	self = func(c *cursor) (any, error) {
		n := &mptNode{idx: c.node}
		disc, err := c.r.u8("mpt node discriminant")
		if err != nil {
			return nil, err
		}
		if disc > 4 {
			return nil, malformed("unrecognised MPT node discriminant %d", disc)
		}
		n.kind = mptKind(disc)
		if n.kind != mptEmpty {
			if n.size, err = c.r.scaleU64("mpt size annotation"); err != nil {
				return nil, err
			}
		}
		switch n.kind {
		case mptLeaf:
			if n.value, err = c.child(vk, vdec); err != nil {
				return nil, err
			}
		case mptBranch:
			for i := 0; i < 16; i++ {
				ch, err := c.child(nk, self)
				if err != nil {
					return nil, err
				}
				n.children[i] = ch.(*mptNode)
			}
		case mptExtension:
			l, err := c.r.u8("extension path length")
			if err != nil {
				return nil, err
			}
			packed, err := c.r.vecBytes("extension path")
			if err != nil {
				return nil, err
			}
			if len(packed) != (int(l)+1)/2 {
				return nil, malformed("inferred nibble byte length %d did not match actual data length of %d", (int(l)+1)/2, len(packed))
			}
			n.path = make([]byte, l)
			for i := range n.path {
				if i%2 == 0 {
					n.path[i] = packed[i/2] >> 4
				} else {
					n.path[i] = packed[i/2] & 0x0f
				}
			}
			// compress_nibbles writes a zero low nibble after an odd-length path; anything else does not
			// re-serialize to the same node (normal-form check).
			if l%2 == 1 && packed[len(packed)-1]&0x0f != 0 {
				return nil, malformed("extension path padding nibble is not zero")
			}
			ch, err := c.child(nk, self)
			if err != nil {
				return nil, err
			}
			n.child = ch.(*mptNode)
		case mptMidBranchLeaf:
			if n.value, err = c.child(vk, vdec); err != nil {
				return nil, err
			}
			ch, err := c.child(nk, self)
			if err != nil {
				return nil, err
			}
			n.child = ch.(*mptNode)
		}
		if err := n.checkInvariant(); err != nil {
			return nil, err
		}
		return n, nil
	}
	return self
}

// checkInvariant ports Node::check_invariant (with ALLOW_SHORT_EXTENSION_CHAINS unset).
func (n *mptNode) checkInvariant() error {
	var trueSize uint64
	switch n.kind {
	case mptEmpty:
		return nil
	case mptLeaf:
		trueSize = 1
	case mptBranch:
		nonEmpty := 0
		for _, ch := range n.children {
			if ch.kind != mptEmpty {
				nonEmpty++
			}
			var carry uint64
			trueSize, carry = bits.Add64(trueSize, ch.size, 0)
			if carry != 0 {
				return malformed("MPT size overflows u64")
			}
		}
		if nonEmpty < 2 {
			return malformed("fewer than 2 non-empty children in Node::Branch")
		}
	case mptExtension:
		if len(n.path) == 0 {
			return malformed("Node::Extension path must be non-empty")
		}
		switch n.child.kind {
		case mptEmpty:
			return malformed("Node::Extension child must not be Node::Empty")
		case mptExtension:
			if len(n.path) != 255 {
				return malformed("Node::Extension path must be of length 255 when having another Node::Extension child")
			}
		}
		trueSize = n.child.size
	case mptMidBranchLeaf:
		if n.child.kind != mptBranch && n.child.kind != mptExtension {
			return malformed("Node::MidBranchLeaf may only have Node::Branch or Node::Extension children")
		}
		if n.child.size == ^uint64(0) {
			return malformed("MPT size overflows u64")
		}
		trueSize = n.child.size + 1
	}
	if n.size != trueSize {
		return malformed("MPT annotation isn't correctly calculated")
	}
	return nil
}

// walk visits every (path, value) of the trie, in nibble order. Only for tries whose checks bound the number of
// paths by the number of distinct values (HashMap, Array).
func (n *mptNode) walk(prefix []byte, f func(path []byte, v any)) {
	switch n.kind {
	case mptLeaf:
		f(prefix, n.value)
	case mptBranch:
		for i, ch := range n.children {
			if ch.kind != mptEmpty {
				ch.walk(append(bytes.Clone(prefix), byte(i)), f)
			}
		}
	case mptExtension:
		n.child.walk(append(bytes.Clone(prefix), n.path...), f)
	case mptMidBranchLeaf:
		f(prefix, n.value)
		n.child.walk(prefix, f)
	}
}

// ---- Map<ArenaHash, _> key shape (ByShape for ArenaHash, keys_decode): every value 32 bytes = 64 nibbles deep ----

type shapeKey struct {
	node int
	pos  int
}

const hashNibbles = 64

func (d *decoder) keysAreHashes(n *mptNode, pos int) bool {
	if pos > hashNibbles {
		// key_step admits one high nibble past the end (pos 65) but no complete byte; no value can be below.
		return n.kind == mptEmpty
	}
	k := shapeKey{n.idx, pos}
	if ok, done := d.shapeMemo[k]; done {
		return ok
	}
	var ok bool
	switch n.kind {
	case mptEmpty:
		ok = true
	case mptLeaf:
		ok = pos == hashNibbles
	case mptBranch:
		ok = true
		for _, ch := range n.children {
			if ch.kind != mptEmpty && !d.keysAreHashes(ch, pos+1) {
				ok = false
				break
			}
		}
	case mptExtension:
		ok = d.keysAreHashes(n.child, pos+len(n.path))
	case mptMidBranchLeaf:
		ok = pos == hashNibbles && d.keysAreHashes(n.child, pos)
	}
	d.shapeMemo[k] = ok
	return ok
}

func (d *decoder) checkHashKeys(root *mptNode) error {
	if !d.keysAreHashes(root, 0) {
		return malformed("Map key does not decode")
	}
	return nil
}

// ---- values stored under their own keys (stored_under_own_keys with the Anchor monoid) ----

type anchorKind uint8

const (
	anchorNone anchorKind = iota
	anchorAt
	anchorMisplaced
)

// anchor: no value below; or every key below agrees with key on its first depth nibbles and on the rest with the
// path from this node; or some value is misplaced.
type anchor struct {
	kind  anchorKind
	key   []byte
	depth int
}

func anchorUnder(path []byte, a anchor) anchor {
	switch a.kind {
	case anchorAt:
		if a.depth >= len(path) && bytes.Equal(a.key[a.depth-len(path):a.depth], path) {
			return anchor{kind: anchorAt, key: a.key, depth: a.depth - len(path)}
		}
		return anchor{kind: anchorMisplaced}
	case anchorNone:
		return a
	default:
		return anchor{kind: anchorMisplaced}
	}
}

func anchorAppend(x, y anchor) anchor {
	if x.kind == anchorNone {
		return y
	}
	if y.kind == anchorNone {
		return x
	}
	if x.kind == anchorAt && y.kind == anchorAt && x.depth == y.depth && bytes.Equal(x.key[:x.depth], y.key[:y.depth]) {
		return x
	}
	return anchor{kind: anchorMisplaced}
}

// foldAnchor ports Node::fold with the Anchor monoid, memoized per node.
func foldAnchor(n *mptNode, memo map[int]anchor, keyOf func(v any) []byte) anchor {
	if a, ok := memo[n.idx]; ok {
		return a
	}
	var a anchor
	leaf := func(v any) anchor {
		k := keyOf(v)
		return anchor{kind: anchorAt, key: k, depth: len(k)}
	}
	switch n.kind {
	case mptEmpty:
		a = anchor{kind: anchorNone}
	case mptLeaf:
		a = leaf(n.value)
	case mptExtension:
		a = anchorUnder(n.path, foldAnchor(n.child, memo, keyOf))
	case mptBranch:
		a = anchor{kind: anchorNone}
		for i, ch := range n.children {
			if ch.kind != mptEmpty {
				a = anchorAppend(a, anchorUnder([]byte{byte(i)}, foldAnchor(ch, memo, keyOf)))
			}
		}
	case mptMidBranchLeaf:
		a = anchorAppend(foldAnchor(n.child, memo, keyOf), leaf(n.value))
	}
	memo[n.idx] = a
	return a
}

func storedUnderOwnKeys(n *mptNode, memo map[int]anchor, keyOf func(v any) []byte) bool {
	a := foldAnchor(n, memo, keyOf)
	return a.kind == anchorNone || (a.kind == anchorAt && a.depth == 0)
}

func toNibbles(b []byte) []byte {
	out := make([]byte, 0, 2*len(b))
	for _, x := range b {
		out = append(out, x>>4, x&0x0f)
	}
	return out
}

// ---- Array (Array::invariant): no leading zero nibble, every index below the length ----

type maxIndexKind uint8

const (
	maxNone maxIndexKind = iota
	maxSome
	maxTooLong
)

type maxIndex struct {
	kind  maxIndexKind
	len   int
	value uint64
}

func maxUnder(path []byte, r maxIndex) maxIndex {
	if r.kind != maxSome {
		return r
	}
	if r.len+len(path) > 16 {
		return maxIndex{kind: maxTooLong}
	}
	var prefix uint64
	for _, nb := range path {
		prefix = prefix<<4 | uint64(nb)
	}
	shift := 4 * uint(r.len)
	var shifted uint64
	if shift < 64 { // u64::checked_shl(..).unwrap_or(0)
		shifted = prefix << shift
	}
	return maxIndex{kind: maxSome, len: r.len + len(path), value: shifted | r.value}
}

func maxAppend(x, y maxIndex) maxIndex {
	switch {
	case x.kind == maxTooLong || y.kind == maxTooLong:
		return maxIndex{kind: maxTooLong}
	case x.kind == maxNone:
		return y
	case y.kind == maxNone:
		return x
	case x.len > y.len || (x.len == y.len && x.value >= y.value):
		return x
	default:
		return y
	}
}

func (d *decoder) foldMaxIndex(n *mptNode) maxIndex {
	if m, ok := d.maxIndexMemo[n.idx]; ok {
		return m
	}
	var m maxIndex
	leaf := maxIndex{kind: maxSome}
	switch n.kind {
	case mptEmpty:
		m = maxIndex{kind: maxNone}
	case mptLeaf:
		m = leaf
	case mptExtension:
		m = maxUnder(n.path, d.foldMaxIndex(n.child))
	case mptBranch:
		m = maxIndex{kind: maxNone}
		for i, ch := range n.children {
			if ch.kind != mptEmpty {
				m = maxAppend(m, maxUnder([]byte{byte(i)}, d.foldMaxIndex(ch)))
			}
		}
	case mptMidBranchLeaf:
		m = maxAppend(d.foldMaxIndex(n.child), leaf)
	}
	d.maxIndexMemo[n.idx] = m
	return m
}

func (d *decoder) checkArray(root *mptNode) error {
	below := root
	if root.kind == mptMidBranchLeaf {
		below = root.child
	}
	switch below.kind {
	case mptBranch:
		if below.children[0].kind != mptEmpty {
			return malformed("nibbles in array should not have leading zeroes")
		}
	case mptExtension:
		if below.path[0] == 0 {
			return malformed("nibbles in array should not have leading zeroes")
		}
	}
	m := d.foldMaxIndex(root)
	switch {
	case m.kind == maxTooLong:
		return malformed("too long key for index in array")
	case m.kind == maxSome && m.value >= root.size:
		return malformed("index out of range for array on deserialization")
	}
	return nil
}

// arrayIndex reads an array path (big-endian nibbles, no leading zero) as an index.
func arrayIndex(path []byte) uint64 {
	var v uint64
	for _, nb := range path {
		v = v<<4 | uint64(nb)
	}
	return v
}
