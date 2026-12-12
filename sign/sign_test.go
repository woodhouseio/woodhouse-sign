package sign

import (
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// The context the OS agent uses; the new package must stay interoperable.
var osContext = []byte("woodhouse-os manifest v1")

func keys(t *testing.T) (*PublicKey, *PrivateKey, []byte, []byte) {
	t.Helper()
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := ParsePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pk, sk, pub, priv
}

func TestRoundTrip(t *testing.T) {
	pk, sk, _, _ := keys(t)
	body := []byte("hello")
	sig, err := Sign(sk, []byte("ctx"), body)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(pk, []byte("ctx"), body, sig); err != nil {
		t.Fatal(err)
	}
}

func TestKeyEncoding(t *testing.T) {
	_, _, pub, priv := keys(t)
	for _, b := range [][]byte{pub, priv} {
		if !strings.HasSuffix(string(b), "\n") || strings.Count(string(b), "\n") != 1 {
			t.Fatalf("key file must be one base64 line: %q", b)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(string(priv)))
	if len(raw) != 32 {
		t.Fatalf("private key is %d bytes, want 32-byte seed", len(raw))
	}
	raw, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(string(pub)))
	if len(raw) != mldsa65.PublicKeySize {
		t.Fatalf("public key is %d bytes", len(raw))
	}
}

func TestTamperAndContext(t *testing.T) {
	pk, sk, _, _ := keys(t)
	body := []byte("body")
	sig, _ := Sign(sk, []byte("a"), body)
	if err := Verify(pk, []byte("a"), []byte("body2"), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered body: %v", err)
	}
	if err := Verify(pk, []byte("b"), body, sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("wrong context: %v", err)
	}
	if err := Verify(pk, []byte("a"), body, []byte("!!notbase64")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("garbage signature: %v", err)
	}
	if err := Verify(pk, []byte("a"), body, []byte("AAAA\n")); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("short signature: %v", err)
	}
}

func TestVerifyAny(t *testing.T) {
	pk1, sk1, _, _ := keys(t)
	pk2, sk2, _, _ := keys(t)
	pk3, _, _, _ := keys(t)
	body := []byte("x")
	s1, _ := Sign(sk1, osContext, body)
	s2, _ := Sign(sk2, osContext, body)
	set := []*PublicKey{pk1, pk2}
	if err := VerifyAny(set, osContext, body, s1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAny(set, osContext, body, s2); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAny([]*PublicKey{pk3}, osContext, body, s1); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("unknown key: %v", err)
	}
	if err := VerifyAny(nil, osContext, body, s1); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("no keys: %v", err)
	}
}

// Signature made here verifies with circl directly under the OS context, and
// a signature made with circl exactly as the OS agent does verifies here.
func TestOSCompat(t *testing.T) {
	pk, sk, _, _ := keys(t)
	body := []byte("{\"channel\":\"stable\"}\n")

	sig, err := Sign(sk, osContext, body)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil {
		t.Fatal(err)
	}
	if !mldsa65.Verify(pk, body, osContext, raw) {
		t.Fatal("circl rejects a signature from this package")
	}

	// OS-agent style: circl signing with the seed-derived key.
	osRaw := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, body, osContext, true, osRaw); err != nil {
		t.Fatal(err)
	}
	osSig := []byte(base64.StdEncoding.EncodeToString(osRaw) + "\n")
	if err := Verify(pk, osContext, body, osSig); err != nil {
		t.Fatalf("this package rejects an OS-style signature: %v", err)
	}
}

func TestLoad(t *testing.T) {
	_, _, pub, priv := keys(t)
	dir := t.TempDir()
	pp, kp := filepath.Join(dir, "a.pub"), filepath.Join(dir, "a.key")
	os.WriteFile(pp, pub, 0o644)
	os.WriteFile(kp, priv, 0o600)
	pk, err := LoadPublicKey(pp)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := LoadPrivateKey(kp)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := Sign(sk, []byte("c"), []byte("b"))
	if err := Verify(pk, []byte("c"), []byte("b"), sig); err != nil {
		t.Fatal(err)
	}
	if len(Fingerprint(pk)) != 64 {
		t.Fatal("fingerprint length")
	}
	if _, err := ParsePrivateKey([]byte("AAAA\n")); err == nil {
		t.Fatal("short seed accepted")
	}
	if _, err := ParsePublicKey([]byte("AAAA\n")); err == nil {
		t.Fatal("short public key accepted")
	}
}
