package mnstate

// The typed walk over a storage graph: storage-core's IrLoader and Storable::from_binary_repr.
//
// Each node is decoded at a type. A type reads its node's data as a stream and takes its node's children in order;
// a type stored inline in another (a field without #[storable(child)]) reads from its parent's streams. A node must be
// consumed exactly: the Rust decoder re-serializes what it decoded and refuses the input unless it is reproduced
// byte for byte (the normal-form check of Arena::deserialize_sp), which with the canonical encodings checked below
// is the same as requiring every byte and every child of every node to be read.

// kind names the Rust type a node is decoded at (IrLoader memoizes by (hash, TypeId)).
type kind string

type memoKey struct {
	node int
	kind kind
}

type memoEntry struct {
	val    any
	height uint32
}

type decoder struct {
	g    *graph
	memo map[memoKey]*memoEntry

	// per-check memo tables (storage-core InvariantMemos): results depend only on the trie node
	shapeMemo    map[shapeKey]bool // Map<ArenaHash, _> key shape
	hashedAnchor map[int]anchor    // HashMap: values stored under sha256 of their key
	heldAnchor   map[int]anchor    // Map<ArenaKey, ChildRef>: values stored under their own key
	maxIndexMemo map[int]maxIndex  // Array: largest index
}

func newDecoder(g *graph) *decoder {
	return &decoder{
		g:            g,
		memo:         map[memoKey]*memoEntry{},
		shapeMemo:    map[shapeKey]bool{},
		hashedAnchor: map[int]anchor{},
		heldAnchor:   map[int]anchor{},
		maxIndexMemo: map[int]maxIndex{},
	}
}

// cursor is the loader state while one node is decoded: its data stream, its next child, its depth.
type cursor struct {
	d      *decoder
	node   int
	r      reader
	next   int
	depth  uint32 // IrLoader recursion_depth of this node's loader
	height uint32 // longest chain of children loaded below this node
}

// child loads the next child of this node at kind k (Loader::get_next).
func (c *cursor) child(k kind, decode func(*cursor) (any, error)) (any, error) {
	idx, err := c.nextChild()
	if err != nil {
		return nil, err
	}
	return c.d.get(c, idx, k, decode)
}

func (c *cursor) nextChild() (int, error) {
	ch := c.d.g.nodes[c.node].children
	if c.next >= len(ch) {
		return 0, malformed("node %d: a child was expected but the node has no more children", c.node)
	}
	idx := ch[c.next]
	c.next++
	return idx, nil
}

func (c *cursor) remainingChildren() int { return len(c.d.g.nodes[c.node].children) - c.next }

// get ports IrLoader::get: one level deeper (refused beyond the recursion limit), memoized per (node, kind), and a
// memoized value counts its height against the remaining depth as a fresh decode would.
func (d *decoder) get(parent *cursor, idx int, k kind, decode func(*cursor) (any, error)) (any, error) {
	if parent.depth+1 > recursionLimit {
		return nil, malformed("reached recursion limit")
	}
	if e, ok := d.memo[memoKey{idx, k}]; ok {
		if uint64(parent.depth)+uint64(e.height)+1 > recursionLimit {
			return nil, malformed("reached recursion limit")
		}
		parent.height = max(parent.height, e.height+1)
		return e.val, nil
	}
	c := &cursor{d: d, node: idx, r: reader{b: d.g.nodes[idx].data}, depth: parent.depth + 1}
	v, err := decode(c)
	if err != nil {
		return nil, err
	}
	if c.r.left() != 0 {
		return nil, malformed("node %d (%s): %d bytes of its data not part of the value", idx, k, c.r.left())
	}
	if c.remainingChildren() != 0 {
		return nil, malformed("node %d (%s): %d children not part of the value", idx, k, c.remainingChildren())
	}
	d.memo[memoKey{idx, k}] = &memoEntry{val: v, height: c.height}
	parent.height = max(parent.height, c.height+1)
	return v, nil
}

// decodeRoot decodes the root of g at kind k, from a loader at depth (IrLoader::recursion_depth).
func decodeRoot(g *graph, depth uint32, k kind, decode func(*cursor) (any, error)) (any, error) {
	d := newDecoder(g)
	top := &cursor{d: d, node: -1, depth: depth}
	return d.get(top, g.root(), k, decode)
}
