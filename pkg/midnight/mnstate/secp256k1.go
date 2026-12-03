package mnstate

import "math/big"

// Validation of the maintenance committee's keys, as k256 parses them: a BIP-340 x-only Schnorr key must be the x
// of a secp256k1 point (x < p and x^3 + 7 a square mod p); an ECDSA key is a compressed SEC1 point (02/03, then x
// with the same condition). The bytes are kept as they are, which is also how they re-serialize.

var (
	secpP    = mustHex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
	secpPm1h = new(big.Int).Rsh(new(big.Int).Sub(secpP, big.NewInt(1)), 1)
	bigSeven = big.NewInt(7)
	bigOne   = big.NewInt(1)
)

func mustHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("bad constant")
	}
	return v
}

// secpXOnCurve reports whether the 32-byte big-endian x is below p and the x of a curve point.
func secpXOnCurve(x []byte) bool {
	xi := new(big.Int).SetBytes(x)
	if xi.Cmp(secpP) >= 0 {
		return false
	}
	rhs := new(big.Int).Exp(xi, big.NewInt(3), secpP)
	rhs.Add(rhs, bigSeven).Mod(rhs, secpP)
	if rhs.Sign() == 0 {
		return true
	}
	// Euler's criterion
	return new(big.Int).Exp(rhs, secpPm1h, secpP).Cmp(bigOne) == 0
}

func validSchnorrKey(b []byte) bool { return len(b) == 32 && secpXOnCurve(b) }

func validECDSAKey(b []byte) bool {
	return len(b) == 33 && (b[0] == 2 || b[0] == 3) && secpXOnCurve(b[1:])
}
