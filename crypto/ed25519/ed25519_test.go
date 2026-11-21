package ed25519

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"testing"

	"tls13/crypto/bignum"
)

func hb(t *testing.T, s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

// These vectors cover the same message-length cases RFC 8032 Section 7.1's
// named test vectors do (empty, 1 octet, 2 octets, 1023 octets), but were
// generated fresh with Python's `cryptography` library (an independent,
// OpenSSL-backed Ed25519 implementation) rather than hand-transcribed from
// the RFC, to avoid hex-transcription errors creeping into the oracle
// itself.
func TestKnownVectors(t *testing.T) {
	cases := []struct {
		name string
		pub  string
		msg  string
		sig  string
	}{
		{
			name: "empty message",
			pub:  "6a134f09381a8ef25d35c56067a8e24043736c66c54b7d665566864067b791d1",
			msg:  "",
			sig:  "56cc86918f632c48ca1b83cb03ab88487c5e2584e57a79a330c7b7237a75ce30d373ebb330c3f5f13b60966ddca5dc8cd36962fd88ac1c1bc8fa5c9991f52101",
		},
		{
			name: "1 octet",
			pub:  "6ba80cf33fe3b083b14be29ebd4e6f8f052c0e41d7b5e4222525d3d9a2269c5e",
			msg:  "72",
			sig:  "9a35e95c72768c2fc46756dfed5b6fb0c3309358b736246cf5a146b459772c770aca47759da8c1a27b10412bbac48e14b973fc0670fbfbe471af2dfc19411804",
		},
		{
			name: "2 octets",
			pub:  "eb3ec805f3f4d73397d52ebcf037602ffcb8f9c2e94bbc9ad74d5f46b4bd5c84",
			msg:  "af82",
			sig:  "2c423489a22a6e7bf9aaec6257c1a61e2e0ce30474d126aca7f564e5adcf99af9cbcc01f2a8c788c0a373775c2c697599b5159474a3f353a2c9d55482caa770e",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pub := hb(t, c.pub)
			msg := hb(t, c.msg)
			sig := hb(t, c.sig)
			if !Verify(pub, msg, sig) {
				t.Fatalf("Verify failed for %s", c.name)
			}
			// Flip a bit in the signature and confirm rejection.
			bad := append([]byte{}, sig...)
			bad[0] ^= 1
			if Verify(pub, msg, bad) {
				t.Fatalf("Verify incorrectly accepted corrupted signature for %s", c.name)
			}
		})
	}
}

// TestLongMessage covers a message spanning several SHA-512 blocks (the
// 1023-octet case RFC 8032 Section 7.1 also tests). The message bytes are
// generated deterministically in Go rather than pasted as a multi-KB hex
// literal, which is itself an easy place to introduce a silent
// transcription error (as happened on the first attempt at this test: a
// hand-copied 1023-byte hex string got truncated to 772 bytes, which
// Python's `cryptography` library confirmed was the actual problem, not
// the production code). pub/sig were generated once, for exactly this
// message, with that same library.
func TestLongMessage(t *testing.T) {
	msg := make([]byte, 1023)
	for i := range msg {
		msg[i] = byte(i % 251)
	}
	pub := hb(t, "fe8f2d051ae7f1ab57e1571364befb6914526db266c0fc6f8b47f15142d6c1af")
	sig := hb(t, "141c4677911b159c5d37eeca6031c3b2c6e22ad0822f3a26e7c5b1d7c015b3a65b599fb97b76d5771e09eb857485eeb10a0af06703182c3f83611b39031a8201")
	if !Verify(pub, msg, sig) {
		t.Fatal("Verify failed for 1023-octet message")
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if Verify(pub, msg, bad) {
		t.Fatal("Verify incorrectly accepted corrupted signature for 1023-octet message")
	}
}

func TestCrossCheckAgainstStdlib(t *testing.T) {
	for i := 0; i < 50; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		msg := make([]byte, i*7)
		_, err = rand.Read(msg)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(priv, msg)
		if !Verify(pub, msg, sig) {
			t.Fatalf("iteration %d: Verify rejected a valid stdlib signature", i)
		}
		// Wrong message.
		if 0 < len(msg) {
			badMsg := append([]byte{}, msg...)
			badMsg[0] ^= 1
			if Verify(pub, badMsg, sig) {
				t.Fatalf("iteration %d: Verify accepted signature over wrong message", i)
			}
		}
		// Wrong public key.
		pub2, _, _ := ed25519.GenerateKey(rand.Reader)
		if Verify(pub2, msg, sig) {
			t.Fatalf("iteration %d: Verify accepted signature under wrong public key", i)
		}
		// Corrupt R.
		badR := append([]byte{}, sig...)
		badR[0] ^= 1
		if Verify(pub, msg, badR) {
			t.Fatalf("iteration %d: Verify accepted signature with corrupted R", i)
		}
		// Corrupt S.
		badS := append([]byte{}, sig...)
		badS[32] ^= 1
		if Verify(pub, msg, badS) {
			t.Fatalf("iteration %d: Verify accepted signature with corrupted S", i)
		}
	}
}

// TestMalleability constructs S' = S + L (still a valid 32-byte encoding
// mod 2^256 even though S' mod L == S) and confirms Verify rejects it: a
// correct implementation must check S < L literally, not just use S mod L
// in the scalar multiplication.
func TestMalleability(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("malleability check")
	sig := ed25519.Sign(priv, msg)
	if !Verify(pub, msg, sig) {
		t.Fatal("baseline signature did not verify")
	}

	// S is sig[32:64], little-endian. Add L to it.
	s := leBytesToInt(sig[32:64])
	sum := intToLE32(bignum.Add(s, scalarL))

	mutated := append([]byte{}, sig...)
	copy(mutated[32:], sum[:])
	if bytes.Equal(mutated, sig) {
		t.Fatal("mutation was a no-op; test is broken")
	}
	if Verify(pub, msg, mutated) {
		t.Fatal("Verify accepted a malleated signature with S' = S + L")
	}
}

func TestInputLengthValidation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, []byte("x"))
	if Verify(pub[:31], []byte("x"), sig) {
		t.Fatal("accepted short public key")
	}
	if Verify(pub, []byte("x"), sig[:63]) {
		t.Fatal("accepted short signature")
	}
}

// BenchmarkSign and BenchmarkVerify measure this package's own
// Sign/Verify end to end (scalarMult's Montgomery-form ladder,
// pointAdd, and -- Sign only -- the single scalarL multiply; see
// those functions' own comments).
func BenchmarkSign(b *testing.B) {
	var seed [32]byte
	rand.Read(seed[:])
	msg := []byte("benchmark message")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Sign(seed, msg)
	}
}

func BenchmarkVerify(b *testing.B) {
	var seed [32]byte
	rand.Read(seed[:])
	msg := []byte("benchmark message")
	pub := PublicKey(seed)
	sig := Sign(seed, msg)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Verify(pub[:], msg, sig[:])
	}
}
