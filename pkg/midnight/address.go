// Copyright 2026 Certen Protocol

package midnight

import (
	"errors"
	"fmt"
	"strings"
)

// Midnight writes an unshielded address as Bech32m (BIP-350) with the human-readable part "mn_addr_<network>"
// ("mn_addr" alone on mainnet) over the 32-byte user address (wallet-sdk-address-format UnshieldedAddress). The
// indexer reports output owners this way. Midnight addresses may exceed BIP-173's 90-character limit, so no overall
// length limit is applied; the payload must be exactly 32 bytes.

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
const bech32mConst = 0x2bc830a3

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		b := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, 2*len(hrp)+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

// decodeBech32m returns the human-readable part and the 8-bit payload of a Bech32m string.
func decodeBech32m(s string) (string, []byte, error) {
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return "", nil, errors.New("bech32m: mixed case")
	}
	s = strings.ToLower(s)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || sep+7 > len(s) {
		return "", nil, errors.New("bech32m: no separator or too short")
	}
	hrp := s[:sep]
	for i := 0; i < len(hrp); i++ {
		if hrp[i] < 33 || hrp[i] > 126 {
			return "", nil, errors.New("bech32m: bad character in the human-readable part")
		}
	}
	data := make([]byte, 0, len(s)-sep-1)
	for _, c := range s[sep+1:] {
		v := strings.IndexRune(bech32Charset, c)
		if v < 0 {
			return "", nil, fmt.Errorf("bech32m: bad character %q", c)
		}
		data = append(data, byte(v))
	}
	if bech32Polymod(append(hrpExpand(hrp), data...)) != bech32mConst {
		return "", nil, errors.New("bech32m: bad checksum")
	}
	data = data[:len(data)-6]
	// 5-bit groups to bytes; leftover bits must be fewer than 5 and zero.
	var acc, bits uint32
	out := make([]byte, 0, len(data)*5/8)
	for _, v := range data {
		acc = acc<<5 | uint32(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	if bits >= 5 || acc&(1<<bits-1) != 0 {
		return "", nil, errors.New("bech32m: bad padding")
	}
	return hrp, out, nil
}

// ParseUnshieldedAddress reads an "mn_addr..." address as its 32 bytes and network ("" for mainnet).
func ParseUnshieldedAddress(s string) ([32]byte, string, error) {
	var out [32]byte
	hrp, data, err := decodeBech32m(s)
	if err != nil {
		return out, "", err
	}
	network := ""
	switch {
	case hrp == "mn_addr":
	case strings.HasPrefix(hrp, "mn_addr_") && len(hrp) > len("mn_addr_"):
		network = hrp[len("mn_addr_"):]
	default:
		return out, "", fmt.Errorf("not an unshielded address: %q", hrp)
	}
	if len(data) != 32 {
		return out, "", fmt.Errorf("unshielded address payload is %d bytes, want 32", len(data))
	}
	copy(out[:], data)
	return out, network, nil
}

// ParseShieldedAddress reads a Midnight shielded address (mn_shield-addr1… on mainnet, mn_shield-addr_<network>1…
// elsewhere): 64 bytes, the coin public key then the encryption public key (wallet-sdk-address-format ShieldedAddress).
func ParseShieldedAddress(s string) (ShieldedRecipient, string, error) {
	var out ShieldedRecipient
	hrp, data, err := decodeBech32m(s)
	if err != nil {
		return out, "", err
	}
	network := ""
	switch {
	case hrp == "mn_shield-addr":
	case strings.HasPrefix(hrp, "mn_shield-addr_") && len(hrp) > len("mn_shield-addr_"):
		network = hrp[len("mn_shield-addr_"):]
	default:
		return out, "", fmt.Errorf("not a shielded address: %q", hrp)
	}
	if len(data) != 64 {
		return out, "", fmt.Errorf("shielded address payload is %d bytes, want 64", len(data))
	}
	copy(out.CoinKey[:], data[:32])
	copy(out.EncryptionKey[:], data[32:])
	var zero [32]byte
	if out.CoinKey == zero || out.EncryptionKey == zero {
		return out, "", errShieldedRecipient
	}
	return out, network, nil
}
