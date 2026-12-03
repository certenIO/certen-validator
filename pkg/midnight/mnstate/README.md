# mnstate: decoding a Midnight ContractState in Go

This package decodes the bytes the Midnight indexer returns as `contractAction { state }`. That is a serialized
`ContractState` with the tag `midnight:contract-state[v8]:`. The package can also read that state as the public
ledger of a CERTEN account contract (`certen_account.compact`).

It is a port of Midnight's Rust deserializer: ledger repository, branch `ledger-9`, commit
`b3a2d07ce3029198fd97566f22350394279c491b`. It accepts exactly what that deserializer accepts. Every byte is read and
checked. An input the Rust code would refuse gets an error here, and any trailing byte is refused.

## API

```go
func Decode(b []byte) (*ContractState, error)
func DecodeAccount(b []byte) (*Account, error)          // Decode + AccountFromState
func AccountFromState(cs *ContractState) (*Account, error)

type ContractState struct {
    State       *StateValue          // the public ledger (ChargedState.state)
    ChargedKeys ChargedKeys          // RcMap entry counts {Referenced, Unreferenced}
    Operations  []Operation          // sorted by name; (*ContractState).Operation(name)
    Maintenance MaintenanceAuthority // {Committee []MaintenanceKey{Kind schnorr|ecdsa, Key}, Threshold, Counter}
    Balance     []Balance            // {Token TokenType{Kind unshielded|shielded|dust, Raw [32]byte}, Amount *big.Int}
}
type Operation struct { Name string; VerifierKey []byte; IR []byte } // TaggedVerifierKey() = "midnight:verifier-key[v7]:" + scale(len) + key

type StateValue struct {             // Kind: KindNull, KindCell, KindMap, KindArray, KindBoundedMerkleTree
    Kind  Kind
    Cell  *AlignedValue              // {Value []ValueAtom; Alignment Alignment; Encoded []byte}
    Map   []MapEntry                 // {Key *AlignedValue; Value *StateValue}; Get(key.Encoded)
    Array []*StateValue
    Tree  *BoundedMerkleTree         // {Height uint8; Root fr.Element}; Entries(func(MerkleEntry) bool)
}

type Account struct {
    ChainID       uint64
    ADIHash       [32]byte
    GoverningBook [32]byte
    Epoch         uint32
    Validators    [8]twistededwards.PointAffine // gnark-crypto bls12-381 (JubJub); an empty slot is (0, 1)
    Powers        [8]uint16
    Threshold     uint32
}
func (a *Account) Consumed(leaf [32]byte) bool
func (a *Account) ConsumedLeaves() [][32]byte     // sorted
```

Errors wrap one of these sentinels: `ErrTag`, `ErrVersion`, `ErrTruncated`, `ErrTrailing`, `ErrMalformed`,
`ErrUnsupported` and `ErrNotAccount`.

## What it decodes

| Rust file (ledger @ b3a2d07) | Ported here |
|---|---|
| `serialize/src/{tagged,serializable,deserializable,util}.rs` | tagged header; SCALE compact integers, refusing non-canonical forms; Vec, Option and enum layout; the recursion limit (250) |
| `storage-core/src/{arena,storable}.rs`, `storage-macros` | `TopoSortedNodes` (child indices before the node, the root last, sha256 node hashes, normal form: Kahn order, no duplicate nodes, everything reachable); the IrLoader's depth rules and memoisation; ArenaKey (direct keys up to 1024 bytes); inline versus `#[storable(child)]` fields |
| `storage/src/merkle_patricia_trie.rs`, `storage/src/storage.rs` | MPT nodes (Empty, Leaf, Branch, Extension, MidBranchLeaf) with every invariant and size annotation; Map, HashMap and Array key checks (hash-keyed, stored under own keys, array indices below the size) |
| `storage/src/delta_tracking/rcmap.rs` | RcMap (`rc_ge_1: Map<ArenaHash, u64>`, `rc_0: Map<ArenaKey, ChildRef>`) |
| `onchain-state/src/state.rs` | ContractState, ChargedState, StateValue (impact-state-value[v2]: Cell at most 32768 bytes, Array at most 16 items, BoundedMerkleTree height 1..32), ContractOperation (v6), ContractMaintenanceAuthority, EntryPointBuf |
| `base-crypto/src/fab/{serialize,encoding}.rs` | AlignedValue: flagged integers, ValueAtom normal form, Value, Alignment (bytes, field, compress, option), `fits` |
| `transient-crypto/src/merkle_tree.rs`, `curve.rs` | MerkleTreeNode (Leaf, Collapsed, Stub, Node) and its height and hash invariants; canonical BLS12-381 Fr |
| `coin-structure/src/coin.rs` | TokenType |
| `base-crypto/src/{schnorr,ecdsa}.rs` | maintenance keys: BIP-340 x-only and compressed SEC1 keys, each checked to be on secp256k1 |

`DecodeAccount` also checks the account's ledger shape. The state must be an array of 8 cells, plus the consumed map.
Each field must have exactly the alignment the compiled contract writes. Validator coordinates must be canonical Fr
and must lie on the JubJub curve. Consumed keys must be `Bytes<32>` with null values.

## What it refuses

- **A wrong tag** (`ErrTag`) or another contract-state version (`ErrVersion`).
- **Truncated input** (`ErrTruncated`) or trailing bytes (`ErrTrailing`).
- **Anything else Midnight refuses** (`ErrMalformed`). Examples:
  - non-canonical integers
  - nodes out of order, duplicated or unreachable
  - unconsumed node data or children
  - broken MPT invariants or keys
  - values that do not fit their alignment
  - nesting past the recursion limit
  - an unknown discriminant
  - an invalid key
- **A legacy v2 verifier key** (`ErrUnsupported`). This is a key from `midnight-transient-crypto` 2.x. Its format
  lives outside the ledger repository, so the key cannot be checked here, and it is refused rather than skipped.

## Vectors and tests

`testdata/state_vectors.json` is written by `scripts/state-vectors.mjs` in the CERTEN midnight repository, using
compact-runtime 0.21.0 and onchain-runtime 4.0.2. Every state in it is serialized by Midnight's runtime. Every
expected value is read back by that same runtime, from the deserialized bytes.

The states cover:

- account states: fresh, after executes, after rotation, the maximum values, and with verifier keys, balances and a
  maintenance committee
- clearance-contract states
- synthetic StateValue shapes: cells, arrays, maps, bounded Merkle trees and deep nesting
- real on-chain states from the local network

The file also records the runtime's verdict on two kinds of corrupted input:

- `mutations`: bit flips, truncations, deleted bytes and inserted bytes
- `probes`: states nested around the recursion limit

The tests check that `Decode` reaches the same verdict on every one.

To regenerate the vectors (the local indexer must be running to include on-chain states):

```sh
cd <certen>/midnight
node scripts/state-vectors.mjs <validator>/pkg/midnight/mnstate/testdata/state_vectors.json \
    [--indexer http://127.0.0.1:8088/api/v4/graphql] [--onchain <address>]... [--no-onchain]
```

To run the tests:

```sh
GOWORK=off go test ./pkg/midnight/mnstate/
GOWORK=off go test -run '^$' -fuzz FuzzDecode -fuzztime 60s ./pkg/midnight/mnstate/
```
