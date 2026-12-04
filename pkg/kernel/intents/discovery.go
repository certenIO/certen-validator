// Package intents finds kernel intents on Accumulate and turns each into its legs and leaves
// (INTENT_WIRE.md sections 1-3, DERIVATION_V1.md). It runs beside the legacy CERTEN_INTENT path and shares nothing
// with it but the block entries discovery already reads.
package intents

import (
	"encoding/hex"
	"strings"
	"sync"
)

// Memo is the discovery hint a kernel intent's header carries. It is never proof of anything (INTENT_WIRE 1).
const Memo = "CERTEN_KERNEL_V1"

// Entry is one block entry as discovery read it (accumulate.BlockEntry without the import): the v3 chain-entry
// record and the partition block it was read from.
type Entry struct {
	Data           map[string]interface{}
	Partition      string // partition URL, acc://bvn-BVN1.acme
	PartitionBlock int64
	PartitionTime  int64 // unix seconds of that block, 0 when unknown
}

// Candidate is an executed WriteData that may be a kernel intent. Nothing in it is trusted: the observer re-reads
// every fact from the validator's own node.
type Candidate struct {
	TxHash          [32]byte
	Principal       string // the header's principal as the entry states it
	Partition       string // BVN name ("bvn1"), from the partition the entry was read on; "" if not a BVN
	PartitionBlock  int64
	ViaMemo         bool
	ViaKnownAccount bool
	ViaIndex        bool // the entry's first item begins with the index magic (DERIVATION_V1 section 4)
}

// indexMagicHex is word 0 of a kernel index: "CERTEN-KERNEL-INDEX" then 13 zero bytes, as lower-case hex. A write sent
// through a path that sets no memo (the gateway's governance write_data) is still found by its own first item.
var indexMagicHex = hex.EncodeToString(append([]byte("CERTEN-KERNEL-INDEX"), make([]byte, 13)...))

// startsWithIndexMagic reports whether the WriteData body's first entry item, as the v3 API renders it (hex), begins
// with the index magic. A hint like the memo: the observer re-reads and checks everything.
func startsWithIndexMagic(body map[string]interface{}) bool {
	entry, _ := body["entry"].(map[string]interface{})
	items, _ := entry["data"].([]interface{})
	if len(items) == 0 {
		return false
	}
	first, _ := items[0].(string)
	return len(first) >= len(indexMagicHex) && strings.EqualFold(first[:len(indexMagicHex)], indexMagicHex)
}

// Recognizer picks kernel intent candidates out of block entries: a main-chain transaction entry whose body is a
// WriteData and whose principal is a known kernel data account, whose header memo is CERTEN_KERNEL_V1, or whose first
// entry item begins with the index magic.
type Recognizer struct {
	mu       sync.RWMutex
	accounts map[string]bool
}

// NewRecognizer watches the given kernel data-account URLs.
func NewRecognizer(accounts []string) *Recognizer {
	r := &Recognizer{accounts: map[string]bool{}}
	for _, a := range accounts {
		r.accounts[normAccount(a)] = true
	}
	return r
}

func normAccount(u string) string {
	u = strings.ToLower(strings.TrimSpace(u))
	if !strings.HasPrefix(u, "acc://") {
		u = "acc://" + u
	}
	return strings.TrimSuffix(u, "/")
}

// Recognize returns the candidate an entry names, if any.
func (r *Recognizer) Recognize(e Entry) (*Candidate, bool) {
	d := e.Data
	if d == nil {
		return nil, false
	}
	// Only the principal's main chain carries the transaction as executed; signature and synthetic chains, and
	// signature messages, are not candidates.
	if name, ok := d["name"].(string); ok && name != "main" {
		return nil, false
	}
	if t, ok := d["type"].(string); ok && t != "transaction" {
		return nil, false
	}
	value, _ := d["value"].(map[string]interface{})
	msg, _ := value["message"].(map[string]interface{})
	if mt, ok := msg["type"].(string); ok && mt != "transaction" {
		return nil, false
	}
	tx, _ := msg["transaction"].(map[string]interface{})
	header, _ := tx["header"].(map[string]interface{})
	body, _ := tx["body"].(map[string]interface{})
	if bt, _ := body["type"].(string); bt != "writeData" {
		return nil, false
	}
	principal, _ := header["principal"].(string)
	if principal == "" {
		return nil, false
	}
	memo, _ := header["memo"].(string)
	c := &Candidate{
		Principal:      principal,
		PartitionBlock: e.PartitionBlock,
		Partition:      bvnName(e.Partition),
		ViaMemo:        memo == Memo,
		ViaIndex:       startsWithIndexMagic(body),
	}
	r.mu.RLock()
	c.ViaKnownAccount = r.accounts[normAccount(principal)]
	if acct, ok := d["account"].(string); ok && r.accounts[normAccount(acct)] {
		c.ViaKnownAccount = true
	}
	r.mu.RUnlock()
	if !c.ViaMemo && !c.ViaKnownAccount && !c.ViaIndex {
		return nil, false
	}
	h, ok := entryHash(d, value)
	if !ok {
		return nil, false
	}
	c.TxHash = h
	return c, true
}

// entryHash is the main-chain entry (the transaction hash). When the record also names the message id, the two
// must agree.
func entryHash(d, value map[string]interface{}) ([32]byte, bool) {
	var out [32]byte
	s, _ := d["entry"].(string)
	if s == "" {
		if id, ok := value["id"].(string); ok {
			s = idHash(id)
		}
	} else if id, ok := value["id"].(string); ok && idHash(id) != "" && !strings.EqualFold(idHash(id), s) {
		return out, false
	}
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil || len(b) != 32 {
		return out, false
	}
	copy(out[:], b)
	return out, true
}

// idHash reads the hash of a message id "acc://<hash>@<account>".
func idHash(id string) string {
	id = strings.TrimPrefix(id, "acc://")
	if i := strings.IndexByte(id, '@'); i == 64 {
		return id[:64]
	}
	return ""
}

func bvnName(partitionURL string) string {
	u := strings.ToLower(strings.TrimSpace(partitionURL))
	if !strings.HasPrefix(u, "acc://bvn-") || !strings.HasSuffix(u, ".acme") {
		return ""
	}
	id := strings.TrimSuffix(strings.TrimPrefix(u, "acc://bvn-"), ".acme")
	if id == "" || strings.ContainsAny(id, "/.@") {
		return ""
	}
	return id
}

// Dedup remembers candidates already taken, so a block searched twice (discovery retries a block whose search
// failed) does not start a second certification.
type Dedup struct {
	mu   sync.Mutex
	seen map[[32]byte]bool
}

func NewDedup() *Dedup { return &Dedup{seen: map[[32]byte]bool{}} }

// First reports whether h is new, and records it.
func (d *Dedup) First(h [32]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[h] {
		return false
	}
	d.seen[h] = true
	return true
}

// Forget lets h be taken again (after a transient failure).
func (d *Dedup) Forget(h [32]byte) {
	d.mu.Lock()
	delete(d.seen, h)
	d.mu.Unlock()
}
