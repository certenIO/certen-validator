package mnstate

import (
	"bytes"
	"fmt"
	"strings"
)

// Field-aligned binary values (base-crypto/src/fab: serialize.rs, encoding.rs).

// AtomKind is the kind of an AlignmentAtom.
type AtomKind uint8

const (
	// AtomBytes is Bytes { length }: an atom of at most Length bytes.
	AtomBytes AtomKind = iota
	// AtomField is a field element of at most 64 bytes.
	AtomField
	// AtomCompress is an atom that is compressed (hashed) when encoded to field elements.
	AtomCompress
)

// AlignmentAtom is one atom of an alignment.
type AlignmentAtom struct {
	Kind   AtomKind
	Length uint32 // for AtomBytes
}

// AlignmentSegment is an atom, or an option: a 2-byte discriminant atom choosing one of the Options.
type AlignmentSegment struct {
	IsOption bool
	Atom     AlignmentAtom // when !IsOption
	Options  []Alignment   // when IsOption
}

// Alignment describes how a value's atoms are to be read.
type Alignment []AlignmentSegment

// ValueAtom is a little-endian byte string in normal form (no trailing zero byte; zero is the empty atom).
type ValueAtom []byte

// AlignedValue is a value with its alignment: the content of a Cell, and a Map key.
type AlignedValue struct {
	Value     []ValueAtom
	Alignment Alignment
	// Encoded is the canonical serialization the value was read from.
	Encoded []byte
}

// fieldByteLimit is FIELD_BYTE_LIMIT.
const fieldByteLimit = 64

// Flagged ints (write_flagged_int / read_flagged_int).
func readFlaggedInt(r *reader) (x, y bool, v uint32, err error) {
	b, err := r.u8("flagged int")
	if err != nil {
		return false, false, 0, err
	}
	x = b&0x80 != 0
	y = b&0x40 != 0
	a := uint32(b % 0x20)
	if b&0x20 == 0 {
		return x, y, a, nil
	}
	b, err = r.u8("flagged int")
	if err != nil {
		return false, false, 0, err
	}
	bb := uint32(b % 0x80)
	if b&0x80 == 0 {
		if bb == 0 {
			return false, false, 0, malformed("use of longer encoding than necessary for flagged int")
		}
		return x, y, a | bb<<5, nil
	}
	b, err = r.u8("flagged int")
	if err != nil {
		return false, false, 0, err
	}
	c := uint32(b % 0x80)
	if b&0x80 != 0 {
		return false, false, 0, malformed("use of reserved flag in three-byte flagged int encoding")
	}
	if c == 0 {
		return false, false, 0, malformed("use of longer encoding than necessary for flagged int")
	}
	return x, y, a | bb<<5 | c<<12, nil
}

func valueAtomWithFlaggedInt(x, y bool, n uint32, r *reader) (ValueAtom, error) {
	if x {
		return nil, malformed("x-flag may not be 1 for value atom")
	}
	if y {
		b, err := r.take(int(n), "value atom")
		if err != nil {
			return nil, err
		}
		if n > 0 && b[n-1] == 0 {
			return nil, malformed("ValueAtom ended with zero byte")
		}
		if n == 1 && b[0] < 32 {
			return nil, malformed("ValueAtom fitting into single-byte form encoded as multiple bytes")
		}
		return ValueAtom(bytes.Clone(b)), nil
	}
	if n > 0 && n < 32 {
		return ValueAtom{byte(n)}, nil
	}
	return nil, malformed("singleton ValueAtom out of range: %d", n)
}

func readValueAtom(r *reader) (ValueAtom, error) {
	x, y, n, err := readFlaggedInt(r)
	if err != nil {
		return nil, err
	}
	return valueAtomWithFlaggedInt(x, y, n, r)
}

// readValue ports Value::deserialize.
func readValue(r *reader, depth uint32) ([]ValueAtom, error) {
	depth, err := checkRec(depth)
	if err != nil {
		return nil, err
	}
	_ = depth
	x, y, n, err := readFlaggedInt(r)
	if err != nil {
		return nil, err
	}
	switch {
	case !x:
		a, err := valueAtomWithFlaggedInt(x, y, n, r)
		if err != nil {
			return nil, err
		}
		return []ValueAtom{a}, nil
	case x && !y:
		if n == 1 {
			return nil, malformed("singleton value encoded as multi-entry value")
		}
		res := make([]ValueAtom, 0, min(int(n), r.left()))
		for i := uint32(0); i < n; i++ {
			a, err := readValueAtom(r)
			if err != nil {
				return nil, err
			}
			res = append(res, a)
		}
		return res, nil
	default:
		return nil, malformed("attempted to decode Value with reserved flags '11'")
	}
}

func alignmentAtomWithFlaggedInt(x, y bool, n uint32) (AlignmentAtom, error) {
	switch {
	case !x && !y:
		return AlignmentAtom{Kind: AtomBytes, Length: n}, nil
	case !x && y && n == 0:
		return AlignmentAtom{Kind: AtomCompress}, nil
	case !x && y && n == 1:
		return AlignmentAtom{Kind: AtomField}, nil
	default:
		return AlignmentAtom{}, malformed("illegal value for alignment atom")
	}
}

// readAlignment ports Alignment::deserialize (with its check_rec).
func readAlignment(r *reader, depth uint32) (Alignment, error) {
	depth, err := checkRec(depth)
	if err != nil {
		return nil, err
	}
	x, y, n, err := readFlaggedInt(r)
	if err != nil {
		return nil, err
	}
	return alignmentWithFlaggedInt(x, y, n, r, depth)
}

func alignmentWithFlaggedInt(x, y bool, n uint32, r *reader, depth uint32) (Alignment, error) {
	if x && y {
		if n == 1 {
			return nil, malformed("singleton alignment encoded as multi-entry alignment")
		}
		res := make(Alignment, 0, min(int(n), r.left()))
		for i := uint32(0); i < n; i++ {
			s, err := readAlignmentSegment(r, depth)
			if err != nil {
				return nil, err
			}
			res = append(res, s)
		}
		return res, nil
	}
	s, err := alignmentSegmentWithFlaggedInt(x, y, n, r, depth)
	if err != nil {
		return nil, err
	}
	return Alignment{s}, nil
}

// readAlignmentSegment ports AlignmentSegment::deserialize (with its check_rec).
func readAlignmentSegment(r *reader, depth uint32) (AlignmentSegment, error) {
	depth, err := checkRec(depth)
	if err != nil {
		return AlignmentSegment{}, err
	}
	x, y, n, err := readFlaggedInt(r)
	if err != nil {
		return AlignmentSegment{}, err
	}
	return alignmentSegmentWithFlaggedInt(x, y, n, r, depth)
}

func alignmentSegmentWithFlaggedInt(x, y bool, n uint32, r *reader, depth uint32) (AlignmentSegment, error) {
	switch {
	case !x:
		a, err := alignmentAtomWithFlaggedInt(x, y, n)
		if err != nil {
			return AlignmentSegment{}, err
		}
		return AlignmentSegment{Atom: a}, nil
	case x && !y:
		branches := make([]Alignment, 0, min(int(n), r.left()))
		for i := uint32(0); i < n; i++ {
			b, err := readAlignment(r, depth)
			if err != nil {
				return AlignmentSegment{}, err
			}
			branches = append(branches, b)
		}
		return AlignmentSegment{IsOption: true, Options: branches}, nil
	default:
		return AlignmentSegment{}, malformed("use of reserved flag '11' in AlignmentSegment")
	}
}

// readAlignedValue ports AlignedValue::deserialize: value, alignment, and the value must fit the alignment.
func readAlignedValue(r *reader, depth uint32) (*AlignedValue, error) {
	start := r.off
	depth, err := checkRec(depth)
	if err != nil {
		return nil, err
	}
	v, err := readValue(r, depth)
	if err != nil {
		return nil, err
	}
	a, err := readAlignment(r, depth)
	if err != nil {
		return nil, err
	}
	if !a.Fits(v) {
		return nil, malformed("deserialized AlignedValue is not aligned")
	}
	return &AlignedValue{Value: v, Alignment: a, Encoded: bytes.Clone(r.b[start:r.off])}, nil
}

func (v ValueAtom) normal() bool { return len(v) == 0 || v[len(v)-1] != 0 }

// fits ports AlignmentAtom::fits (no extra field check: the ledger's StateValue is the unchecked kind).
func (a AlignmentAtom) fits(v ValueAtom) bool {
	switch a.Kind {
	case AtomCompress:
		return true
	case AtomBytes:
		return uint64(a.Length) >= uint64(len(v)) && v.normal()
	case AtomField:
		return len(v) <= fieldByteLimit && v.normal()
	}
	return false
}

// Fits ports Alignment::fits: the alignment consumes the value exactly.
func (a Alignment) Fits(v []ValueAtom) bool {
	rest, ok := a.consume(v)
	return ok && len(rest) == 0
}

func (a Alignment) consume(v []ValueAtom) ([]ValueAtom, bool) {
	for _, s := range a {
		if !s.IsOption {
			if len(v) == 0 || !s.Atom.fits(v[0]) {
				return nil, false
			}
			v = v[1:]
			continue
		}
		if len(v) == 0 || !(AlignmentAtom{Kind: AtomBytes, Length: 2}).fits(v[0]) {
			return nil, false
		}
		branch := 0
		for i := len(v[0]) - 1; i >= 0; i-- {
			branch = branch<<8 | int(v[0][i])
		}
		v = v[1:]
		if branch >= len(s.Options) {
			return nil, false
		}
		rest, ok := s.Options[branch].consume(v)
		if !ok {
			return nil, false
		}
		v = rest
	}
	return v, true
}

// String renders an alignment compactly, e.g. "[b32]", "[f,f]", "[c]", "[opt([b4]|[c,f])]".
func (a Alignment) String() string {
	parts := make([]string, len(a))
	for i, s := range a {
		parts[i] = s.String()
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func (s AlignmentSegment) String() string {
	if !s.IsOption {
		switch s.Atom.Kind {
		case AtomField:
			return "f"
		case AtomCompress:
			return "c"
		default:
			return fmt.Sprintf("b%d", s.Atom.Length)
		}
	}
	parts := make([]string, len(s.Options))
	for i, o := range s.Options {
		parts[i] = o.String()
	}
	return "opt(" + strings.Join(parts, "|") + ")"
}
