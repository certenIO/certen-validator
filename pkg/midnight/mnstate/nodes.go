package mnstate

import (
	"crypto/sha256"
	"encoding/binary"
)

// The storage DAG (storage-core/src/arena.rs): a value is serialized as TopoSortedNodes, a list of nodes, each with
// the indices of its children (all earlier in the list) and its binary data; the last node is the root.

// node is one node of a deserialized storage graph.
type node struct {
	data     []byte
	children []int
	hash     [32]byte
	// arena key serialization, computed on demand (see arenaKey)
	keyBytes []byte
}

// graph is a deserialized TopoSortedNodes.
type graph struct {
	nodes []node
}

func (g *graph) root() int { return len(g.nodes) - 1 }

// readNodeList ports <TopoSortedNodes as Deserializable> and the structural half of Arena::deserialize_sp: child
// indices must point at earlier nodes, node hashes are computed, and the list must be in the normal form that
// serialize_to_node_list produces (no duplicate node, nothing unreachable, the exact topological order).
func readNodeList(r *reader, depth uint32) (*graph, error) {
	// Vec<TopoSortedNode>
	d1, err := checkRec(depth)
	if err != nil {
		return nil, err
	}
	n, err := r.scaleU32("node count")
	if err != nil {
		return nil, err
	}
	g := &graph{nodes: make([]node, 0, min(int(n), r.left()/2+1))}
	for i := uint32(0); i < n; i++ {
		// TopoSortedNode { child_indices: Vec<u64>, data: Vec<u8> }, each Vec one level deeper
		if _, err := checkRec(d1); err != nil {
			return nil, err
		}
		nc, err := r.scaleU32("child index count")
		if err != nil {
			return nil, err
		}
		if uint64(nc) > uint64(r.left()) {
			return nil, truncated("child indices")
		}
		children := make([]int, 0, nc)
		for j := uint32(0); j < nc; j++ {
			ci, err := r.scaleU64("child index")
			if err != nil {
				return nil, err
			}
			if ci >= uint64(i) {
				return nil, malformed("child node index %d out of range of processed nodes %d", ci, i)
			}
			children = append(children, int(ci))
		}
		data, err := r.vecBytes("node data")
		if err != nil {
			return nil, err
		}
		nd := node{data: data, children: children}
		h := sha256.New()
		var l [4]byte
		binary.LittleEndian.PutUint32(l[:], uint32(len(data)))
		h.Write(l[:])
		h.Write(data)
		for _, c := range children {
			h.Write(g.nodes[c].hash[:])
		}
		copy(nd.hash[:], h.Sum(nil))
		g.nodes = append(g.nodes, nd)
	}
	if len(g.nodes) == 0 {
		return nil, malformed("no nodes")
	}
	if err := g.checkNormalForm(); err != nil {
		return nil, err
	}
	return g, nil
}

// checkNormalForm ports the final check of Arena::deserialize_sp (`nodes == res.serialize_to_node_list()`): the
// list must be exactly what Sp::serialize_to_node_list (Kahn's algorithm from the root, children in order, a stack
// of ready nodes, indices reversed) writes for this graph. Node identity is the node hash, so two equal nodes in the
// list are refused, as is any node the root does not reach.
func (g *graph) checkNormalForm() error {
	seen := make(map[[32]byte]int, len(g.nodes))
	for i := range g.nodes {
		if j, dup := seen[g.nodes[i].hash]; dup {
			return malformed("storage graph not in normal form: nodes %d and %d are the same node", j, i)
		}
		seen[g.nodes[i].hash] = i
	}
	root := g.root()
	// incoming edges, counted once per distinct parent
	incoming := make([]int, len(g.nodes))
	visited := make([]bool, len(g.nodes))
	frontier := []int{root}
	for len(frontier) > 0 {
		c := frontier[len(frontier)-1]
		frontier = frontier[:len(frontier)-1]
		if visited[c] {
			continue
		}
		visited[c] = true
		for _, ch := range g.nodes[c].children {
			incoming[ch]++
			frontier = append(frontier, ch)
		}
	}
	pos := make([]int, len(g.nodes))
	for i := range pos {
		pos[i] = -1
	}
	count := 0
	stack := []int{root}
	for len(stack) > 0 {
		c := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if pos[c] >= 0 {
			continue
		}
		pos[c] = count
		count++
		for _, ch := range g.nodes[c].children {
			incoming[ch]--
			if incoming[ch] == 0 {
				stack = append(stack, ch)
			}
		}
	}
	if count != len(g.nodes) {
		return malformed("storage graph not in normal form: %d of %d nodes reachable from the root", count, len(g.nodes))
	}
	for i := range g.nodes {
		if len(g.nodes)-1-pos[i] != i {
			return malformed("storage graph not in normal form: node %d out of topological order", i)
		}
	}
	return nil
}

// smallObjectLimit is SMALL_OBJECT_LIMIT (storage-core/src/storable.rs).
const smallObjectLimit = 1024

// arenaKey returns the serialization of the ArenaKey the Rust arena gives node i (child_from): a node whose data and
// child keys fit in SMALL_OBJECT_LIMIT is Direct (its data and child keys, inline), otherwise it is a Ref (its hash).
// This is what a Map<ArenaKey, ChildRef> (the charged-keys map) uses as the key of a child.
//
//	enum ArenaKey { Ref(ArenaHash) = 0, Direct(DirectChildNode { data: Vec<u8>, children: Vec<ArenaKey> }) = 1 }
func (g *graph) arenaKey(i int) []byte {
	nd := &g.nodes[i]
	if nd.keyBytes != nil {
		return nd.keyBytes
	}
	size := 2 + len(nd.data)
	direct := size <= smallObjectLimit
	if direct {
		for _, c := range nd.children {
			size += len(g.arenaKey(c))
			if size > smallObjectLimit {
				direct = false
				break
			}
		}
	}
	if !direct {
		nd.keyBytes = append([]byte{0}, nd.hash[:]...)
		return nd.keyBytes
	}
	k := []byte{1}
	k = append(k, scaleLenBytes(uint64(len(nd.data)))...)
	k = append(k, nd.data...)
	k = append(k, scaleLenBytes(uint64(len(nd.children)))...)
	for _, c := range nd.children {
		k = append(k, g.arenaKey(c)...)
	}
	nd.keyBytes = k
	return k
}
