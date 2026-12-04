package v1set

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"

	bls "github.com/consensys/gnark-crypto/ecc/bls12-381"

	"github.com/certen/independant-validator/pkg/kernel/kernelsign"
)

// Key is this validator's V1 BLS secret: separate from every other validator key (INTENT_WIRE section 3). Its only
// outputs are the public key, the proof of possession and signatures. It prints as a fixed placeholder whatever
// verb formats it, so a log line that names it by mistake shows nothing.
type Key struct {
	sk  *kernelsign.SecretKey
	pub bls.G2Affine
}

const redacted = "kernel-v1-key(redacted)"

func (k *Key) String() string   { return redacted }
func (k *Key) GoString() string { return redacted }
func (k *Key) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(redacted))
}

// PublicKey is s·G2.
func (k *Key) PublicKey() bls.G2Affine { return k.pub }

// Sign signs a 32-byte kernel message.
func (k *Key) Sign(msg [32]byte) (bls.G1Affine, error) { return k.sk.Sign(msg) }

// ProofOfPossession is the signature over the EIP-2537 public key under the PoP domain.
func (k *Key) ProofOfPossession() (bls.G1Affine, error) { return k.sk.ProofOfPossession() }

// KeyFileMode is the only mode the key file may have (owner read/write; group and others nothing).
const KeyFileMode fs.FileMode = 0o600

// ErrKeyFileMode is returned when the key file is readable or writable by anyone but its owner.
var ErrKeyFileMode = errors.New("kernel V1 key file must be mode 0600 (no group or other access)")

// CheckKeyFileMode refuses a mode with any group or other permission bit.
func CheckKeyFileMode(m fs.FileMode) error {
	if m.Perm()&0o077 != 0 {
		return fmt.Errorf("%w: it is %#o", ErrKeyFileMode, m.Perm())
	}
	return nil
}

// LoadOptions changes how LoadKey treats the file. Zero is the production behaviour.
type LoadOptions struct {
	// SkipModeCheck is for Windows, where POSIX modes do not describe access: the file's ACL is the operator's
	// responsibility there. On every other system it is ignored and the mode is always checked.
	SkipModeCheck bool
}

// LoadKey reads the V1 secret from path: 32 bytes as 64 hex characters (optional 0x, surrounding whitespace). The
// file must be mode 0600. The secret is never returned in an error.
func LoadKey(path string, opt LoadOptions) (*Key, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("kernel V1 key file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("kernel V1 key file is not a regular file")
	}
	if !(opt.SkipModeCheck && runtime.GOOS == "windows") {
		if err := CheckKeyFileMode(st.Mode()); err != nil {
			return nil, err
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kernel V1 key file: %w", err)
	}
	defer wipe(raw)
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"))
	if err != nil || len(b) != 32 {
		// Deliberately no detail: the content is secret.
		return nil, errors.New("kernel V1 key file does not hold 32 bytes as hex")
	}
	defer wipe(b)
	return NewKeyFromBytes(b)
}

// NewKeyFromBytes makes a key from 32 secret bytes (reduced modulo the group order; zero refused). The caller wipes b.
func NewKeyFromBytes(b []byte) (*Key, error) {
	sk, err := kernelsign.SecretKeyFromBytes(b)
	if err != nil {
		return nil, err
	}
	return &Key{sk: sk, pub: sk.PublicKey()}, nil
}

// GenerateKeyFile writes a new random V1 secret to path, which must not exist, with mode 0600, and returns the
// key. It never writes the secret anywhere else.
func GenerateKeyFile(path string) (*Key, error) {
	b := make([]byte, 32)
	defer wipe(b)
	for {
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		k, err := NewKeyFromBytes(b)
		if err == nil {
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, KeyFileMode)
			if err != nil {
				return nil, fmt.Errorf("kernel V1 key file: %w", err)
			}
			enc := []byte(hex.EncodeToString(b) + "\n")
			_, werr := f.Write(enc)
			wipe(enc)
			cerr := f.Close()
			if werr != nil || cerr != nil {
				_ = os.Remove(path)
				return nil, fmt.Errorf("kernel V1 key file: write failed")
			}
			return k, nil
		}
	}
}

// MatchesSet checks that the loaded key is the set's key for validator id and returns its index.
func (k *Key) MatchesSet(s *Set, id string) (int, error) {
	i := s.IndexOf(id)
	if i < 0 {
		return -1, fmt.Errorf("validator %q is not in the kernel V1 set", id)
	}
	if !s.Validators[i].Key.Equal(&k.pub) {
		return -1, fmt.Errorf("the kernel V1 key file does not hold validator %q's key in the set", id)
	}
	return i, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
