package rsa

import (
	"crypto"
	"crypto/rand"
	cryptorsa "crypto/rsa"
	cryptosha256 "crypto/sha256"
	"testing"

	"tls13/crypto/sha256"
)

func hash32(v []byte) [32]byte {
	var h [32]byte
	copy(h[:], v)
	return h
}

// -- real-world vectors, transcribed mechanically from
// zeitlos-main/sw/apps/web/tests/rsa_vectors.h (see vectors_test.go) --

func TestPKCS1Valid(t *testing.T) {
	cases := []struct {
		name string
		n, e []byte
		sig  []byte
		h    []byte
	}{
		{"k2048", K2048N, K2048E, K2048Sig15, K2048H},
		{"k3072", K3072N, K3072E, K3072Sig15, K3072H},
		{"e3", E3N, E3E, E3Sig15, E3H},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !VerifyPKCS1SHA256(c.n, c.e, c.sig, hash32(c.h)) {
				t.Fatalf("valid PKCS#1 v1.5 signature (%s) rejected", c.name)
			}
		})
	}
}

func TestPSSValid(t *testing.T) {
	cases := []struct {
		name string
		n, e []byte
		sig  []byte
		h    []byte
	}{
		{"k2048", K2048N, K2048E, K2048Sigpss, K2048H},
		// 3072 is not redundant: the PSS masked-bit handling was wrong
		// in a way that passed at 2048 and failed here.
		{"k3072", K3072N, K3072E, K3072Sigpss, K3072H},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !VerifyPSSSHA256(c.n, c.e, c.sig, hash32(c.h)) {
				t.Fatalf("valid PSS signature (%s) rejected", c.name)
			}
		})
	}
}

func TestForgeriesAndMistakes(t *testing.T) {
	badHash := hash32(K2048H)
	badHash[31] ^= 1

	if VerifyPKCS1SHA256(K2048N, K2048E, K2048Sig15, badHash) {
		t.Error("pkcs1 accepted a one-bit-wrong hash")
	}
	if VerifyPSSSHA256(K2048N, K2048E, K2048Sigpss, badHash) {
		t.Error("pss accepted a one-bit-wrong hash")
	}

	tamperedPKCS1 := append([]byte(nil), K2048Sig15...)
	tamperedPKCS1[100] ^= 0x40
	if VerifyPKCS1SHA256(K2048N, K2048E, tamperedPKCS1, hash32(K2048H)) {
		t.Error("pkcs1 accepted a tampered signature")
	}

	tamperedPSS := append([]byte(nil), K2048Sigpss...)
	tamperedPSS[10] ^= 0x08
	if VerifyPSSSHA256(K2048N, K2048E, tamperedPSS, hash32(K2048H)) {
		t.Error("pss accepted a tampered signature")
	}

	if VerifyPKCS1SHA256(K2048N, K2048E, K2048Sig15[:len(K2048Sig15)-1], hash32(K2048H)) {
		t.Error("pkcs1 accepted a short signature")
	}

	if VerifyPKCS1SHA256(K2048N, K2048E, K2048Sigpss, hash32(K2048H)) {
		t.Error("pkcs1 accepted a pss signature")
	}
	if VerifyPSSSHA256(K2048N, K2048E, K2048Sig15, hash32(K2048H)) {
		t.Error("pss accepted a pkcs1 signature")
	}

	if VerifyPKCS1SHA256(K3072N, K3072E, K2048Sig15, hash32(K2048H)) {
		t.Error("pkcs1 accepted a signature made by another key")
	}
	if VerifyPKCS1SHA256(E3N, E3E, K2048Sig15, hash32(K2048H)) {
		t.Error("pkcs1 accepted a signature under a different modulus")
	}

	zero := make([]byte, 256)
	if VerifyPKCS1SHA256(K2048N, K2048E, zero, hash32(K2048H)) {
		t.Error("pkcs1 accepted an all-zero signature")
	}
	if VerifyPSSSHA256(K2048N, K2048E, zero, hash32(K2048H)) {
		t.Error("pss accepted an all-zero signature")
	}
}

// -- cross-checks against Go stdlib crypto/rsa, test-only --

func TestCrossCheckAgainstStdlib(t *testing.T) {
	for _, bits := range []int{1024, 2048, 3072} {
		key, err := cryptorsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatalf("GenerateKey(%d): %v", bits, err)
		}
		msg := []byte("tls13 go port cross-check message")
		digest := cryptosha256.Sum256(msg)

		nBytes := key.PublicKey.N.Bytes()
		eBytes := bigEndianExponent(key.PublicKey.E)

		// PKCS#1 v1.5
		sig, err := cryptorsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatalf("SignPKCS1v15(%d): %v", bits, err)
		}
		if !VerifyPKCS1SHA256(nBytes, eBytes, sig, digest) {
			t.Errorf("bits=%d: our VerifyPKCS1SHA256 rejected a stdlib-made signature", bits)
		}
		badDigest := digest
		badDigest[0] ^= 1
		if VerifyPKCS1SHA256(nBytes, eBytes, sig, badDigest) {
			t.Errorf("bits=%d: our VerifyPKCS1SHA256 accepted a signature over the wrong hash", bits)
		}

		// PSS, salt length == hash length (32), as TLS 1.3 requires.
		pssSig, err := cryptorsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:],
			&cryptorsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256})
		if err != nil {
			t.Fatalf("SignPSS(%d): %v", bits, err)
		}
		if !VerifyPSSSHA256(nBytes, eBytes, pssSig, digest) {
			t.Errorf("bits=%d: our VerifyPSSSHA256 rejected a stdlib-made signature", bits)
		}
		if VerifyPSSSHA256(nBytes, eBytes, pssSig, badDigest) {
			t.Errorf("bits=%d: our VerifyPSSSHA256 accepted a signature over the wrong hash", bits)
		}

		// stdlib should also accept our interpretation: verify that
		// stdlib's own Verify agrees our inputs were well-formed.
		err = cryptorsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig)
		if err != nil {
			t.Errorf("bits=%d: stdlib rejected its own PKCS1v15 signature: %v", bits, err)
		}
	}
}

func bigEndianExponent(e int) []byte {
	if e <= 0xFF {
		return []byte{byte(e)}
	}
	if e <= 0xFFFF {
		return []byte{byte(e >> 8), byte(e)}
	}
	return []byte{byte(e >> 16), byte(e >> 8), byte(e)}
}

// sanity check that this package's sha256 port and stdlib crypto/sha256 agree, since rsa.go
// depends on it for MGF1 and H'.
func TestSHA256Sanity(t *testing.T) {
	msg := []byte("abc")
	got := sha256.Sum256(msg)
	want := cryptosha256.Sum256(msg)
	if got != want {
		t.Fatalf("this port's sha256 disagrees with stdlib crypto/sha256: got %x want %x", got, want)
	}
}
