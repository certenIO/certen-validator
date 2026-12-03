package mnstate

import (
	"math/big"
)

// recursionLimit is serialize::RECURSION_LIMIT in a release build (the runtime the network and the JS packages run).
const recursionLimit = 250

// checkRec ports serialize::Deserializable::check_rec: one more level, refused beyond the limit.
func checkRec(depth uint32) (uint32, error) {
	depth++
	if depth > recursionLimit {
		return depth, malformed("exceeded recursion depth deserializing")
	}
	return depth, nil
}

// reader is a cursor over a byte slice. Every read checks the length; nothing reads past the end.
type reader struct {
	b   []byte
	off int
}

func (r *reader) left() int { return len(r.b) - r.off }

func (r *reader) u8(what string) (byte, error) {
	if r.off >= len(r.b) {
		return 0, truncated(what)
	}
	v := r.b[r.off]
	r.off++
	return v, nil
}

func (r *reader) take(n int, what string) ([]byte, error) {
	if n < 0 || n > r.left() {
		return nil, truncated(what)
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v, nil
}

// rest consumes and returns everything left (Read::read_to_end).
func (r *reader) rest() []byte {
	v := r.b[r.off:]
	r.off = len(r.b)
	return v
}

// scaleMaxBytes is SCALE_MAX_BYTES (serialize/src/util.rs).
const scaleMaxBytes = 67

// scaleBigInt ports ScaleBigInt::deserialize: the SCALE compact integer, little-endian, refusing every
// non-canonical (longer than necessary) encoding.
func (r *reader) scaleBigInt(what string) ([scaleMaxBytes]byte, error) {
	var res [scaleMaxBytes]byte
	first, err := r.u8(what)
	if err != nil {
		return res, err
	}
	top6 := func(b byte) byte { return (b & 0xfc) >> 2 }
	bot2 := func(b byte) byte { return (b & 0x03) << 6 }
	switch first & 0x03 {
	case 0: // one byte
		res[0] = top6(first)
	case 1: // two bytes
		second, err := r.u8(what)
		if err != nil {
			return res, err
		}
		if second == 0 {
			return res, malformed("non-canonical scale encoding of %s", what)
		}
		res[0] = top6(first) | bot2(second)
		res[1] = top6(second)
	case 2: // four bytes
		b, err := r.take(3, what)
		if err != nil {
			return res, err
		}
		second, third, fourth := b[0], b[1], b[2]
		if third == 0 && fourth == 0 {
			return res, malformed("non-canonical scale encoding of %s", what)
		}
		res[0] = top6(first) | bot2(second)
		res[1] = top6(second) | bot2(third)
		res[2] = top6(third) | bot2(fourth)
		res[3] = top6(fourth)
	case 3: // n bytes follow
		n := int(top6(first)) + 4
		b, err := r.take(n, what)
		if err != nil {
			return res, err
		}
		copy(res[:n], b)
		if res[n-1] == 0 || (n == 4 && res[3] < 64) {
			return res, malformed("non-canonical scale encoding of %s", what)
		}
	}
	return res, nil
}

func scaleFits(v [scaleMaxBytes]byte, n int) bool {
	for _, b := range v[n:] {
		if b != 0 {
			return false
		}
	}
	return true
}

func (r *reader) scaleU32(what string) (uint32, error) {
	v, err := r.scaleBigInt(what)
	if err != nil {
		return 0, err
	}
	if !scaleFits(v, 4) {
		return 0, malformed("%s out of range for u32", what)
	}
	return uint32(v[0]) | uint32(v[1])<<8 | uint32(v[2])<<16 | uint32(v[3])<<24, nil
}

func (r *reader) scaleU64(what string) (uint64, error) {
	v, err := r.scaleBigInt(what)
	if err != nil {
		return 0, err
	}
	if !scaleFits(v, 8) {
		return 0, malformed("%s out of range for u64", what)
	}
	var x uint64
	for i := 7; i >= 0; i-- {
		x = x<<8 | uint64(v[i])
	}
	return x, nil
}

func (r *reader) scaleU128(what string) (*big.Int, error) {
	v, err := r.scaleBigInt(what)
	if err != nil {
		return nil, err
	}
	if !scaleFits(v, 16) {
		return nil, malformed("%s out of range for u128", what)
	}
	be := make([]byte, 16)
	for i := 0; i < 16; i++ {
		be[15-i] = v[i]
	}
	return new(big.Int).SetBytes(be), nil
}

// vecBytes reads a Vec<u8>: a u32 SCALE length, then the bytes.
func (r *reader) vecBytes(what string) ([]byte, error) {
	n, err := r.scaleU32(what + " length")
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(r.left()) {
		return nil, truncated(what)
	}
	return r.take(int(n), what)
}

// scaleLenBytes is the SCALE encoding of a length (as Serializable for u32/u64 writes it), for re-deriving keys.
func scaleLenBytes(n uint64) []byte {
	switch {
	case n < 1<<6:
		return []byte{byte(n << 2)}
	case n < 1<<14:
		return []byte{byte(n<<2) | 1, byte(n >> 6)}
	case n < 1<<30:
		return []byte{byte(n<<2) | 2, byte(n >> 6), byte(n >> 14), byte(n >> 22)}
	default:
		var le []byte
		for x := n; x > 0; x >>= 8 {
			le = append(le, byte(x))
		}
		return append([]byte{byte(len(le)-4)<<2 | 3}, le...)
	}
}
