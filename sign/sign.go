// Package sign wraps ML-DSA-65 (FIPS 204) detached signatures with the key
// and signature encodings used by Woodhouse. Every use of a key supplies its
// own FIPS 204 context string, so a signature made for one purpose (OS update
// manifests, the client catalogue) never verifies for another.
//
// Keys are stored as base64 text: the public key in its FIPS 204 encoding,
// the private key as its 32-byte seed. Signatures are detached base64 text.
// The switch from circl to the standard library's crypto/mldsa happens here.
package sign

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// PublicKey and PrivateKey are the circl key types, re-exported so callers
// need not import circl.
type (
	PublicKey  = mldsa65.PublicKey
	PrivateKey = mldsa65.PrivateKey
)

// ErrBadSignature is returned (wrapped) when a signature is malformed or does
// not verify.
var ErrBadSignature = errors.New("signature does not verify")

// GenerateKey returns a new key pair as key-file contents.
func GenerateKey() (pub, priv []byte, err error) {
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	pb, err := pk.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return encode(pb), encode(seed[:]), nil
}

func encode(b []byte) []byte { return []byte(base64.StdEncoding.EncodeToString(b) + "\n") }

func decode(b []byte) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
}

// ParsePublicKey parses public key file contents.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	raw, err := decode(b)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	return &pk, nil
}

// ParsePrivateKey parses private key file contents (a base64 seed).
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	raw, err := decode(b)
	if err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	if len(raw) != mldsa65.SeedSize {
		return nil, fmt.Errorf("private key: want a %d-byte seed, got %d bytes", mldsa65.SeedSize, len(raw))
	}
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], raw)
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	return sk, nil
}

// LoadPublicKey reads and parses a public key file.
func LoadPublicKey(path string) (*PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePublicKey(b)
}

// LoadPrivateKey reads and parses a private key file.
func LoadPrivateKey(path string) (*PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(b)
}

// Fingerprint is the hex SHA-256 of the public key's FIPS 204 encoding, for
// showing a key to a person.
func Fingerprint(pk *PublicKey) string {
	b, err := pk.MarshalBinary()
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Sign returns a randomized detached signature over body as base64 text.
func Sign(sk *PrivateKey, context, body []byte) ([]byte, error) {
	raw := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, body, context, true, raw); err != nil {
		return nil, err
	}
	return encode(raw), nil
}

// Verify checks a detached base64 signature over body under one key.
func Verify(pk *PublicKey, context, body, sigText []byte) error {
	return VerifyAny([]*PublicKey{pk}, context, body, sigText)
}

// VerifyAny accepts a signature made by any key in pks (current and next,
// for key rotation).
func VerifyAny(pks []*PublicKey, context, body, sigText []byte) error {
	raw, err := decode(sigText)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if len(raw) != mldsa65.SignatureSize {
		return fmt.Errorf("%w: wrong length", ErrBadSignature)
	}
	for _, pk := range pks {
		if pk != nil && mldsa65.Verify(pk, body, context, raw) {
			return nil
		}
	}
	return ErrBadSignature
}
